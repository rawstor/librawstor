#include "object.hpp"

#include "chunk.hpp"
#include "target.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>

#include <algorithm>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>

#include <cerrno>
#include <cstddef>

namespace rawstor {

// One operation of a ChunkHandle in `barrier`, finished by the destructor.
class ChunkHandle::Ticket final {
private:
    std::shared_ptr<rawstd::OrderedBarrier> _barrier;
    unsigned int _ticket;

public:
    explicit Ticket(std::shared_ptr<rawstd::OrderedBarrier> barrier) noexcept :
        _barrier(std::move(barrier)),
        _ticket(_barrier->issue()) {}
    Ticket(const Ticket&) = delete;
    Ticket(Ticket&&) = delete;
    Ticket& operator=(const Ticket&) = delete;
    Ticket& operator=(Ticket&&) = delete;

    ~Ticket() { _barrier->finish(_ticket); }
};

ChunkHandle::ChunkHandle() :
    _writes(std::make_shared<rawstd::OrderedBarrier>()),
    _operations(std::make_shared<rawstd::OrderedBarrier>()) {
}
ChunkHandle::ChunkHandle(ChunkHandle&&) noexcept = default;
ChunkHandle::~ChunkHandle() = default;
ChunkHandle& ChunkHandle::operator=(ChunkHandle&&) noexcept = default;

void ChunkHandle::set(std::unique_ptr<Chunk> chunk) {
    std::shared_ptr<Generation> generation = std::make_shared<Generation>();
    generation->chunk = std::move(chunk);
    _current = std::move(generation);
}

Chunk* ChunkHandle::get() const noexcept {
    return _current ? _current->chunk.get() : nullptr;
}

// Closes a Chunk that was replaced: nothing waits on its outcome.
static rawstd::Task<void> close_superseded(Chunk& chunk) {
    try {
        co_await chunk.close(true);
    } catch (const std::exception& e) {
        rawstd_warning("Closing a superseded chunk: %s\n", e.what());
    }
}

// Opens the chunk anew and puts it in place of a superseded one, once for all
// the operations that wait for it. A chunk that cannot be opened stays: its
// writes keep failing, and the next one tries again.
rawstd::Task<void> ChunkHandle::_reopen(rawio::Queue& queue) {
    if (_reopening.running()) {
        co_await _reopening.settle();
        co_return;
    }
    std::shared_ptr<Generation> stale = _current;
    if (!stale->chunk->superseded() || !stale->chunk->mds()) {
        co_return;
    }

    _reopening.begin();
    bool replaced = false;
    try {
        set(co_await Target::open_chunk(
            queue, *stale->chunk->mds(), stale->chunk->id(),
            stale->chunk->offset()
        ));
        replaced = true;
        // What was written through the stale Chunk is flushed by this one.
        _current->chunk->owe_flush();
    } catch (const std::exception& e) {
        rawstd_warning("Opening the chunk anew: %s\n", e.what());
    }
    const bool idle = stale->users == 0;
    _reopening.end();
    if (replaced && idle) {
        co_await close_superseded(*stale->chunk);
    }
}

template <class Op>
rawstd::Task<size_t> ChunkHandle::run(rawio::Queue& queue, Op op) {
    Ticket operation(_operations);
    co_return co_await _repeat(queue, std::move(op));
}

template <class Op>
rawstd::Task<size_t> ChunkHandle::write(rawio::Queue& queue, Op op) {
    Ticket operation(_operations);
    Ticket written(_writes);
    const size_t result = co_await _repeat(queue, std::move(op));
    co_return result;
}

template <class Op>
rawstd::Task<size_t> ChunkHandle::_repeat(rawio::Queue& queue, Op op) {
    // A membership that changes faster than the chunk can be opened ends the
    // repeats.
    for (unsigned int attempt = 0;; ++attempt) {
        if (_current->chunk->superseded()) {
            co_await _reopen(queue);
        }
        std::shared_ptr<Generation> generation = _current;
        ++generation->users;
        size_t result = 0;
        std::exception_ptr error;
        try {
            result = co_await op(*generation->chunk);
        } catch (...) {
            error = std::current_exception();
        }
        const bool superseded = generation->chunk->superseded();
        // A write may succeed on a Chunk that was replaced meanwhile.
        if (!error && generation != _current) {
            _current->chunk->owe_flush();
        }
        if (--generation->users == 0 && generation != _current) {
            co_await close_superseded(*generation->chunk);
        }
        if (!error) {
            co_return result;
        }
        if (!superseded || attempt == 4) {
            std::rethrow_exception(error);
        }
        co_await _reopen(queue);
        if (_current == generation) {
            std::rethrow_exception(error);
        }
    }
}

rawstd::Task<void> ChunkHandle::flush(rawio::Queue& queue) {
    Ticket operation(_operations);
    co_await _writes->settled();
    auto op = [](Chunk& chunk) -> rawstd::Task<size_t> {
        // A superseded Chunk cannot make anything durable any more.
        if (chunk.superseded()) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        co_await chunk.flush();
        co_return 0;
    };
    co_await _repeat(queue, op);
}

rawstd::Task<void> ChunkHandle::close(rawio::Queue& queue, bool clean) {
    co_await _operations->settled();
    // A superseded Chunk flushes nothing: the one that replaces it does.
    if (clean && _current->chunk->superseded()) {
        co_await _reopen(queue);
    }
    const bool unflushed = clean && _current->chunk->superseded();
    co_await _current->chunk->close(clean);
    _current.reset();
    if (unflushed) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

SingleChunkObject::SingleChunkObject(
    rawio::Queue& queue, const RawstdUUID& id, const RawstdUUID& version_id,
    uint64_t size, std::unique_ptr<Chunk> chunk
) :
    Object(queue, id, version_id, size) {
    _chunk.set(std::move(chunk));
}

SingleChunkObject::~SingleChunkObject() = default;

rawstd::Task<size_t>
SingleChunkObject::pread(void* buf, size_t size, uint64_t offset) {
    _check_range(offset, size);
    auto op = [=](Chunk& chunk) { return chunk.pread(buf, size, offset); };
    co_return co_await _chunk.run(_queue, op);
}

rawstd::Task<size_t> SingleChunkObject::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset
) {
    _check_range(offset, size);
    auto op = [=](Chunk& chunk) {
        return chunk.preadv(iov, niov, size, offset);
    };
    co_return co_await _chunk.run(_queue, op);
}

rawstd::Task<size_t> SingleChunkObject::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    auto op = [=](Chunk& chunk) {
        return chunk.pwrite(buf, size, offset, sync);
    };
    co_return co_await _chunk.write(_queue, op);
}

rawstd::Task<size_t> SingleChunkObject::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    auto op = [=](Chunk& chunk) {
        return chunk.pwritev(iov, niov, size, offset, sync);
    };
    co_return co_await _chunk.write(_queue, op);
}

rawstd::Task<size_t> SingleChunkObject::discard(size_t size, uint64_t offset) {
    _check_range(offset, size);
    auto op = [=](Chunk& chunk) { return chunk.discard(size, offset); };
    co_return co_await _chunk.run(_queue, op);
}

rawstd::Task<size_t> SingleChunkObject::write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync
) {
    _check_range(offset, size);
    auto op = [=](Chunk& chunk) {
        return chunk.write_zeroes(size, offset, unmap, sync);
    };
    co_return co_await _chunk.write(_queue, op);
}

rawstd::Task<void> SingleChunkObject::flush() {
    co_await _chunk.flush(_queue);
}

rawstd::Task<void> SingleChunkObject::close(bool clean) {
    co_await _chunk.close(_queue, clean);
}

MultiChunkObject::MultiChunkObject(
    rawio::Queue& queue, const RawstdUUID& id, const RawstdUUID& version_id,
    uint64_t size, uint64_t chunk_size, int flags,
    std::vector<std::vector<rawstd::URI>> chunk_locations,
    std::unique_ptr<Chunk> last_chunk, std::optional<rawstd::URI> mds,
    std::vector<RawstdUUID> revisions
) :
    Object(queue, id, version_id, size),
    _chunk_size(chunk_size),
    _flags(flags),
    _mds(std::move(mds)),
    _revisions(std::move(revisions)) {
    _chunks.resize(chunk_locations.size());
    for (size_t i = 0; i < chunk_locations.size(); ++i) {
        _chunks[i].locations = std::move(chunk_locations[i]);
    }
    _chunks.back().chunk.set(std::move(last_chunk));
}

MultiChunkObject::~MultiChunkObject() = default;

std::vector<ChunkHandle*> MultiChunkObject::_open_chunks() {
    std::vector<ChunkHandle*> ret;
    for (ChunkEntry& entry : _chunks) {
        if (entry.chunk.get() != nullptr) {
            ret.push_back(&entry.chunk);
        }
    }
    return ret;
}

rawstd::Task<ChunkHandle*> MultiChunkObject::_chunk(uint32_t index) {
    ChunkEntry& entry = _chunks.at(index);

    if (entry.chunk.get() != nullptr) {
        co_return &entry.chunk;
    }

    if (entry.gate.running()) {
        co_await entry.gate.settle();
        if (entry.chunk.get() == nullptr) {
            RAWSTD_THROW_SYSTEM_ERROR(
                entry.open_errno != 0 ? entry.open_errno : EIO
            );
        }
        co_return &entry.chunk;
    }

    entry.gate.begin();
    std::exception_ptr error;
    try {
        uint64_t offset = static_cast<uint64_t>(index) * _chunk_size;
        entry.chunk.set(
            co_await Chunk::create(
                _queue, entry.locations, _id, offset, _flags, _version_id, _mds,
                static_cast<size_t>(index) < _revisions.size()
                    ? _revisions[index]
                    : RawstdUUID{}
            )
        );
    } catch (const std::system_error& e) {
        entry.open_errno = e.code().value();
        error = std::current_exception();
    } catch (...) {
        entry.open_errno = EIO;
        error = std::current_exception();
    }
    entry.gate.end();

    if (error) {
        std::rethrow_exception(error);
    }
    co_return &entry.chunk;
}

std::vector<MultiChunkObject::ObjectSegment>
MultiChunkObject::_segments(uint64_t offset, size_t size) const {
    std::vector<ObjectSegment> ret;

    uint64_t at = offset;
    size_t left = size;
    size_t buf_offset = 0;

    while (left > 0) {
        uint64_t index = at / _chunk_size;
        uint64_t chunk_offset = at % _chunk_size;
        size_t take = static_cast<size_t>(
            std::min<uint64_t>(left, _chunk_size - chunk_offset)
        );

        ret.push_back(
            ObjectSegment{
                static_cast<uint32_t>(index),
                chunk_offset,
                take,
                buf_offset,
            }
        );

        at += take;
        buf_offset += take;
        left -= take;
    }

    return ret;
}

bool MultiChunkObject::_single_segment(
    uint64_t offset, size_t size, uint32_t& index, uint64_t& chunk_offset
) const noexcept {
    // A zero-length request at an exact chunk boundary (e.g. offset ==
    // the object's own total size, itself a multiple of _chunk_size)
    // would otherwise compute an out-of-range chunk index -- routing it
    // through _segments()/_rw_segments() instead, whose own while
    // (left > 0) loop already handles size == 0 correctly (no segments,
    // no chunk ever touched, a plain 0 returned).
    if (size == 0) {
        return false;
    }

    uint64_t at = offset;
    uint64_t idx = at / _chunk_size;
    uint64_t co = at % _chunk_size;
    if (co + size > _chunk_size) {
        return false;
    }
    index = static_cast<uint32_t>(idx);
    chunk_offset = co;
    return true;
}

rawstd::Task<size_t> MultiChunkObject::_rw_segments(
    const std::vector<ObjectSegment>& segments, bool write, bool sync, void* buf
) {
    auto rw_one = [this, write, sync,
                   buf](ObjectSegment segment) -> rawstd::Task<size_t> {
        ChunkHandle* chunk = co_await _chunk(segment.index);
        char* at = static_cast<char*>(buf) + segment.buf_offset;
        if (write) {
            auto op = [=](Chunk& c) {
                return c.pwrite(at, segment.size, segment.chunk_offset, sync);
            };
            co_return co_await chunk->write(_queue, op);
        }
        auto op = [=](Chunk& c) {
            return c.pread(at, segment.size, segment.chunk_offset);
        };
        co_return co_await chunk->run(_queue, op);
    };

    std::vector<size_t> results =
        co_await rawstd::gather(segments.size(), [&](size_t i) {
            return rw_one(segments[i]);
        });
    size_t total = 0;
    for (size_t r : results) {
        total += r;
    }
    co_return total;
}

rawstd::Task<size_t> MultiChunkObject::_rwv_segments(
    const std::vector<ObjectSegment>& segments, bool write, bool sync,
    const iovec* iov, unsigned int niov, size_t total_size
) {
    auto rwv_one = [this, write, sync, iov, niov,
                    total_size](ObjectSegment segment) -> rawstd::Task<size_t> {
        ChunkHandle* chunk = co_await _chunk(segment.index);

        // A private, per-segment copy of the iovec metadata (not the
        // data it points to): discard_front()/_back() below mutate it
        // in place to carve out just this segment's own byte range,
        // still pointing straight into the caller's original buffers --
        // no I/O data ever moves between buffers to make this split
        // possible.
        std::vector<iovec> seg_iov(iov, iov + niov);
        iovec* p = seg_iov.data();
        unsigned int n = static_cast<unsigned int>(seg_iov.size());
        rawstd_iovec_discard_front(&p, &n, segment.buf_offset);
        rawstd_iovec_discard_back(
            &p, &n, total_size - segment.buf_offset - segment.size
        );

        if (write) {
            auto op = [=](Chunk& c) {
                return c.pwritev(
                    p, n, segment.size, segment.chunk_offset, sync
                );
            };
            co_return co_await chunk->write(_queue, op);
        }
        auto op = [=](Chunk& c) {
            return c.preadv(p, n, segment.size, segment.chunk_offset);
        };
        co_return co_await chunk->run(_queue, op);
    };

    std::vector<size_t> results =
        co_await rawstd::gather(segments.size(), [&](size_t i) {
            return rwv_one(segments[i]);
        });
    size_t total = 0;
    for (size_t r : results) {
        total += r;
    }
    co_return total;
}

rawstd::Task<size_t>
MultiChunkObject::pread(void* buf, size_t size, uint64_t offset) {
    _check_range(offset, size);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkHandle* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) { return c.pread(buf, size, chunk_offset); };
        co_return co_await chunk->run(_queue, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rw_segments(segments, false, /*sync=*/false, buf);
}

rawstd::Task<size_t> MultiChunkObject::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkHandle* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.pwrite(buf, size, chunk_offset, sync);
        };
        co_return co_await chunk->write(_queue, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rw_segments(
        segments, true, sync, const_cast<void*>(buf)
    );
}

rawstd::Task<size_t> MultiChunkObject::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset
) {
    _check_range(offset, size);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkHandle* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.preadv(iov, niov, size, chunk_offset);
        };
        co_return co_await chunk->run(_queue, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rwv_segments(segments, false, false, iov, niov, size);
}

rawstd::Task<size_t> MultiChunkObject::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkHandle* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.pwritev(iov, niov, size, chunk_offset, sync);
        };
        co_return co_await chunk->write(_queue, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rwv_segments(segments, true, sync, iov, niov, size);
}

rawstd::Task<size_t> MultiChunkObject::discard(size_t size, uint64_t offset) {
    _check_range(offset, size);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkHandle* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) { return c.discard(size, chunk_offset); };
        co_return co_await chunk->run(_queue, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);

    auto discard_one = [this](ObjectSegment s) -> rawstd::Task<size_t> {
        ChunkHandle* chunk = co_await _chunk(s.index);
        auto op = [=](Chunk& c) { return c.discard(s.size, s.chunk_offset); };
        co_return co_await chunk->run(_queue, op);
    };

    std::vector<size_t> results =
        co_await rawstd::gather(segments.size(), [&](size_t i) {
            return discard_one(segments[i]);
        });
    size_t total = 0;
    for (size_t r : results) {
        total += r;
    }
    co_return total;
}

rawstd::Task<size_t> MultiChunkObject::write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync
) {
    _check_range(offset, size);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkHandle* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.write_zeroes(size, chunk_offset, unmap, sync);
        };
        co_return co_await chunk->write(_queue, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);

    auto write_zeroes_one = [this, unmap,
                             sync](ObjectSegment s) -> rawstd::Task<size_t> {
        ChunkHandle* chunk = co_await _chunk(s.index);
        auto op = [=](Chunk& c) {
            return c.write_zeroes(s.size, s.chunk_offset, unmap, sync);
        };
        co_return co_await chunk->write(_queue, op);
    };

    std::vector<size_t> results =
        co_await rawstd::gather(segments.size(), [&](size_t i) {
            return write_zeroes_one(segments[i]);
        });
    size_t total = 0;
    for (size_t r : results) {
        total += r;
    }
    co_return total;
}

rawstd::Task<void> MultiChunkObject::flush() {
    std::vector<ChunkHandle*> chunks = _open_chunks();
    co_await rawstd::gather(chunks.size(), [&](size_t i) {
        return chunks[i]->flush(_queue);
    });
}

rawstd::Task<void> MultiChunkObject::close(bool clean) {
    std::vector<ChunkHandle*> chunks = _open_chunks();
    co_await rawstd::gather(chunks.size(), [&](size_t i) {
        return chunks[i]->close(_queue, clean);
    });
}

} // namespace rawstor

namespace {

// C ABI adapters for the I/O group (rawstor_object_pread/_preadv/_pwrite/
// _pwritev): launch a detached coroutine that co_await's the
// already-submitted rawstd::Task, catches every exception, and invokes
// the originally-passed completion callback with the translated result --
// the same one-layer-up shape as librawio/src/rawio.cpp's
// launch_size_op_coro(). A negative return from the C callback throws --
// see the non-coroutine launch_io_op() wrapper below (not this function)
// for how that's actually delivered back out; see rawstd::DetachedTask's
// own doc comment for why the indirection exists.
rawstd::DetachedTask launch_io_op_coro(
    rawstd::Task<size_t> t, int (*cb)(size_t result, int error, void* data),
    void* data
) {
    size_t result = 0;
    int error = 0;
    try {
        result = co_await t;
    } catch (const std::system_error& e) {
        error = e.code().value();
    } catch (const std::bad_alloc&) {
        error = ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        error = EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        error = EINVAL;
    }
    int res = cb(result, error, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

void launch_io_op(
    rawstd::Task<size_t> t, int (*cb)(size_t result, int error, void* data),
    void* data
) {
    launch_io_op_coro(std::move(t), cb, data);
    rawstd::DetachedTask::rethrow_if_pending();
}

// C ABI adapter for rawstor_object_flush(): same launch pattern as
// launch_io_op_coro() above, but flush()'s own callback shape collapses
// onto a single ssize_t result (negative -> -errno, zero -> success --
// there's nothing else to report) rather than the I/O group's separate
// result/error pair.
rawstd::DetachedTask launch_flush_op_coro(
    rawstd::Task<void> t, int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        co_await t;
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

void launch_flush_op(
    rawstd::Task<void> t, int (*cb)(ssize_t result, void* data), void* data
) {
    launch_flush_op_coro(std::move(t), cb, data);
    rawstd::DetachedTask::rethrow_if_pending();
}

// C ABI adapter for rawstor_object_close(): same shape as
// launch_flush_op_coro(), but unlike every other adapter here, `object`
// is deleted once its close() Task completes (successfully or not),
// before `cb` is invoked. `object` is not passed to `cb` at all: by the
// time `cb` runs, it no longer identifies anything usable, and the caller
// already knows which close this is (it's the one they just called
// rawstor_object_close() for).
rawstd::DetachedTask launch_close_op_coro(
    RawstorObject* object, rawstd::Task<void> t,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        co_await t;
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    delete static_cast<rawstor::Object*>(object);
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

void launch_close_op(
    RawstorObject* object, rawstd::Task<void> t,
    int (*cb)(ssize_t result, void* data), void* data
) {
    launch_close_op_coro(object, std::move(t), cb, data);
    rawstd::DetachedTask::rethrow_if_pending();
}

} // namespace

int rawstor_object_close(
    RawstorObject* object, int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        launch_close_op(
            object, static_cast<rawstor::Object*>(object)->close(), cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_abandon(
    RawstorObject* object, int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        launch_close_op(
            object, static_cast<rawstor::Object*>(object)->close(false), cb,
            data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_pread(
    RawstorObject* object, void* buf, size_t size, uint64_t offset,
    int (*cb)(size_t result, int error, void* data), void* data
) noexcept {
    try {
        launch_io_op(
            static_cast<rawstor::Object*>(object)->pread(buf, size, offset), cb,
            data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_preadv(
    RawstorObject* object, iovec* iov, unsigned int niov, size_t size,
    uint64_t offset, int (*cb)(size_t result, int error, void* data), void* data
) noexcept {
    try {
        launch_io_op(
            static_cast<rawstor::Object*>(object)->preadv(
                iov, niov, size, offset
            ),
            cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_pwrite(
    RawstorObject* object, const void* buf, size_t size, uint64_t offset,
    bool sync, int (*cb)(size_t result, int error, void* data), void* data
) noexcept {
    try {
        launch_io_op(
            static_cast<rawstor::Object*>(object)->pwrite(
                buf, size, offset, sync
            ),
            cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_pwritev(
    RawstorObject* object, const iovec* iov, unsigned int niov, size_t size,
    uint64_t offset, bool sync, int (*cb)(size_t result, int error, void* data),
    void* data
) noexcept {
    try {
        launch_io_op(
            static_cast<rawstor::Object*>(object)->pwritev(
                iov, niov, size, offset, sync
            ),
            cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_discard(
    RawstorObject* object, size_t size, uint64_t offset,
    int (*cb)(size_t result, int error, void* data), void* data
) noexcept {
    try {
        launch_io_op(
            static_cast<rawstor::Object*>(object)->discard(size, offset), cb,
            data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_write_zeroes(
    RawstorObject* object, size_t size, uint64_t offset, bool unmap, bool sync,
    int (*cb)(size_t result, int error, void* data), void* data
) noexcept {
    try {
        launch_io_op(
            static_cast<rawstor::Object*>(object)->write_zeroes(
                size, offset, unmap, sync
            ),
            cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_object_flush(
    RawstorObject* object, int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        launch_flush_op(
            static_cast<rawstor::Object*>(object)->flush(), cb, data
        );
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}
