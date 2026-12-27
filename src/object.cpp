#include "object.hpp"

#include "chunk.hpp"
#include "opts.h"
#include "target.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>

#include <cerrno>
#include <cstddef>
#include <cstring>

namespace rawstor {

// Only close waits for all operations. A stalled read must not retain
// completion records for every operation that finishes ahead of it.
class Object::Operation final {
    std::shared_ptr<Operations> _state;

public:
    explicit Operation(const std::shared_ptr<Operations>& state) noexcept :
        _state(state) {
        if (!_state->active++) {
            _state->gate.begin();
        }
    }
    Operation(const Operation&) = delete;
    Operation& operator=(const Operation&) = delete;

    ~Operation() {
        if (!--_state->active) {
            _state->gate.end();
        }
    }
};

// One write of an Object in `barrier`, finished by the destructor.
class Object::Ticket final {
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

// How long a write waits for a superseded chunk that cannot be opened anew,
// and the pauses between the tries.
constexpr std::chrono::seconds reopen_patience{3};
constexpr unsigned int reopen_pause_min_us = 10 * 1000;
constexpr unsigned int reopen_pause_max_us = 500 * 1000;

// Replaces the members the MDS has no address for. What cannot be replaced now
// is left for the next open.
static rawstd::DetachedTask heal_object(
    rawio::Queue& queue, rawstd::URI mds, RawstdUUID id,
    std::shared_ptr<const bool> closing, std::function<void()> done
) {
    try {
        RawstdUUIDString name;
        rawstd_uuid_to_string(&id, &name);
        rawstd_info("Healing object %s\n", name);
        const Target target({rawstd::URI(mds, name)});
        const MigrateResult result = co_await target.heal(
            queue, rawstor_opts_reconfigure_parallel(),
            rawstor_opts_reconfigure_attempts(), [closing] { return *closing; }
        );
        if (!result.failed.empty()) {
            rawstd_warning(
                "Object %s: %zu chunks could not be healed\n", name,
                result.failed.size()
            );
        }
    } catch (const std::exception& e) {
        rawstd_warning("Healing the object: %s\n", e.what());
    }
    done();
}

void Object::_heal(const Chunk& chunk) {
    if (!_heals || _healing->started || _healing->closing || !chunk.mds()) {
        return;
    }
    const std::vector<rawstd::URI>& locations = chunk.locations();
    if (std::none_of(
            locations.begin(), locations.end(),
            [](const rawstd::URI& uri) { return uri.scheme() == "missing"; }
        )) {
        return;
    }
    _healing->started = true;
    _healing->gate.begin();
    heal_object(
        _queue, *chunk.mds(), _id,
        std::shared_ptr<const bool>(_healing, &_healing->closing),
        [healing = _healing] { healing->gate.end(); }
    );
}

// Closes a Chunk that was replaced: nothing waits on its outcome.
static rawstd::Task<void> close_superseded(Chunk& chunk) {
    try {
        co_await chunk.close(true, true);
    } catch (const std::exception& e) {
        rawstd_warning("Closing a superseded chunk: %s\n", e.what());
    }
}

// Opens the chunk anew and puts it in place of a superseded one, once for all
// the operations that wait for it. A chunk that cannot be opened stays: its
// writes keep failing, and the next one tries again.
rawstd::Task<void> Object::_reopen(ChunkRef& ref) {
    if (ref.reopening.running()) {
        co_await ref.reopening.settle();
        co_return;
    }
    std::shared_ptr<Chunk> stale = ref.chunk;
    if (!stale->superseded() || !stale->mds()) {
        co_return;
    }

    ref.reopening.begin();
    bool replaced = false;
    try {
        std::shared_ptr<Chunk> fresh = co_await stale->reopen();
        ref.chunk = std::move(fresh);
        replaced = true;
        // What was written through the stale Chunk is flushed by this one.
        ref.chunk->owe_flush();
        _heal(*ref.chunk);
    } catch (const std::exception& e) {
        rawstd_warning("Opening the chunk anew: %s\n", e.what());
    }
    const bool idle = replaced && stale.use_count() == 1;
    if (!idle) {
        stale.reset();
    }
    ref.reopening.end();
    if (idle) {
        co_await close_superseded(*stale);
    }
}

static bool _is_stale(const std::exception_ptr& error) noexcept {
    try {
        std::rethrow_exception(error);
    } catch (const std::system_error& e) {
        return e.code().value() == ESTALE;
    } catch (...) {
        return false;
    }
}

template <class Op>
rawstd::Task<size_t> Object::_run(ChunkRef& ref, IO io, Op op) {
    // A membership that changes faster than the chunk can be opened ends the
    // repeats.
    std::optional<std::chrono::steady_clock::time_point> give_up;
    unsigned int pause_us = reopen_pause_min_us;
    for (unsigned int attempt = 0;;) {
        bool fallback = false;
        if (ref.chunk->superseded()) {
            co_await _reopen(ref);
            // Only reads can fall back to the old members.
            fallback = ref.chunk->superseded();
            if (fallback && io != IO::Read) {
                // The change the chunk is to follow may still be under way:
                // the open is tried again for a while.
                const auto now = std::chrono::steady_clock::now();
                if (!give_up) {
                    give_up = now + reopen_patience;
                }
                if (io != IO::Write || !ref.chunk->mds() || now >= *give_up) {
                    RAWSTD_THROW_SYSTEM_ERROR(EIO);
                }
                co_await _queue.timeout(pause_us);
                pause_us = std::min(pause_us * 2, reopen_pause_max_us);
                continue;
            }
        }
        std::shared_ptr<Chunk> chunk = ref.chunk;
        size_t result = 0;
        std::exception_ptr error;
        try {
            result = co_await op(*chunk);
        } catch (...) {
            error = std::current_exception();
        }
        const bool superseded = chunk->superseded();
        if (chunk != ref.chunk) {
            // A write may succeed on a Chunk that was replaced meanwhile.
            if (!error && io == IO::Write) {
                ref.chunk->owe_flush();
            }
            if (chunk.use_count() == 1) {
                co_await close_superseded(*chunk);
            }
        }
        chunk.reset();
        if (!error) {
            co_return result;
        }
        // Only the runs refused as superseded count, not the tries to open
        // the chunk anew.
        if (fallback && io == IO::Read && ref.chunk->mds() &&
            _is_stale(error)) {
            // The members the read fell back to refuse it as stale: the
            // change the chunk is to follow is still under way, as for a
            // write.
            const auto now = std::chrono::steady_clock::now();
            if (!give_up) {
                give_up = now + reopen_patience;
            }
            if (!ref.chunk->superseded()) {
                // Opened anew meanwhile, by another operation.
                continue;
            }
            if (now < *give_up) {
                co_await _queue.timeout(pause_us);
                pause_us = std::min(pause_us * 2, reopen_pause_max_us);
                continue;
            }
        }
        if (fallback || !superseded || attempt++ == 4) {
            std::rethrow_exception(error);
        }
    }
}

template <class OpenChunks>
rawstd::Task<void> Object::_flush(OpenChunks open_chunks) {
    Operation operation(_operations);
    co_await _writes->settled();
    const auto refs = open_chunks();
    auto flush_one = [this](ChunkRef* ref) -> rawstd::Task<void> {
        auto op = [](Chunk& chunk) -> rawstd::Task<size_t> {
            co_await chunk.flush();
            co_return 0;
        };
        co_await _run(*ref, IO::Flush, op);
    };
    co_await rawstd::gather(refs.size(), [&](size_t i) {
        return flush_one(refs[i]);
    });
}

template <class OpenChunks>
rawstd::Task<void> Object::_close(OpenChunks open_chunks, bool clean) {
    _healing->closing = true;
    co_await _operations->gate.settle();
    co_await _healing->gate.settle();
    const auto refs = open_chunks();
    auto close_one = [this, clean](ChunkRef* ref) -> rawstd::Task<void> {
        std::exception_ptr error;
        // Only a chunk of an `mds` object moves. It is flushed as any request
        // is: a superseded Chunk, or one found to have moved only now, is
        // replaced by the one that flushes.
        if (clean && (ref->chunk->mds() || ref->chunk->superseded())) {
            auto op = [](Chunk& chunk) -> rawstd::Task<size_t> {
                co_await chunk.flush();
                co_return 0;
            };
            try {
                co_await _run(*ref, IO::Flush, op);
            } catch (const std::system_error& e) {
                // A writer fenced by another one's user data has nothing to
                // flush, and closing is no write of it.
                if (e.code().value() != ESTALE) {
                    error = std::current_exception();
                }
            } catch (...) {
                error = std::current_exception();
            }
        }
        co_await ref->chunk->close(clean);
        ref->chunk.reset();
        if (error) {
            std::rethrow_exception(error);
        }
    };
    co_await rawstd::gather(refs.size(), [&](size_t i) {
        return close_one(refs[i]);
    });
}

SingleChunkObject::SingleChunkObject(
    rawio::Queue& queue, const RawstdUUID& id, const RawstdUUID& version_id,
    uint64_t size, int flags, std::unique_ptr<Chunk> chunk
) :
    Object(queue, id, version_id, size, flags == 0) {
    _chunk.chunk = std::move(chunk);
    _heal(*_chunk.chunk);
}

SingleChunkObject::~SingleChunkObject() = default;

rawstd::Task<size_t>
SingleChunkObject::pread(void* buf, size_t size, uint64_t offset) {
    _check_range(offset, size);
    Operation operation(_operations);
    auto op = [=](Chunk& chunk) { return chunk.pread(buf, size, offset); };
    co_return co_await _run(_chunk, IO::Read, op);
}

rawstd::Task<size_t> SingleChunkObject::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset
) {
    _check_range(offset, size);
    Operation operation(_operations);
    auto op = [=](Chunk& chunk) {
        return chunk.preadv(iov, niov, size, offset);
    };
    co_return co_await _run(_chunk, IO::Read, op);
}

rawstd::Task<size_t> SingleChunkObject::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    Operation operation(_operations);
    Ticket written(_writes);
    auto op = [=](Chunk& chunk) {
        return chunk.pwrite(buf, size, offset, sync);
    };
    co_return co_await _run(_chunk, IO::Write, op);
}

rawstd::Task<size_t> SingleChunkObject::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    Operation operation(_operations);
    Ticket written(_writes);
    auto op = [=](Chunk& chunk) {
        return chunk.pwritev(iov, niov, size, offset, sync);
    };
    co_return co_await _run(_chunk, IO::Write, op);
}

rawstd::Task<size_t> SingleChunkObject::discard(size_t size, uint64_t offset) {
    _check_range(offset, size);
    Operation operation(_operations);
    auto op = [=](Chunk& chunk) { return chunk.discard(size, offset); };
    co_return co_await _run(_chunk, IO::Write, op);
}

rawstd::Task<size_t> SingleChunkObject::write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync
) {
    _check_range(offset, size);
    Operation operation(_operations);
    Ticket written(_writes);
    auto op = [=](Chunk& chunk) {
        return chunk.write_zeroes(size, offset, unmap, sync);
    };
    co_return co_await _run(_chunk, IO::Write, op);
}

rawstd::Task<void> SingleChunkObject::flush() {
    return _flush([this] { return std::array{&_chunk}; });
}

rawstd::Task<void>
SingleChunkObject::user_data(uint8_t* value, uint64_t* epoch) {
    Operation operation(_operations);
    auto op = [=](Chunk& chunk) -> rawstd::Task<size_t> {
        co_await chunk.user_data(value, epoch);
        co_return 0;
    };
    co_await _run(_chunk, IO::Write, op);
}

rawstd::Task<bool> SingleChunkObject::user_data_cas(
    const uint8_t* expected, const uint8_t* desired, uint8_t* current,
    uint64_t* epoch
) {
    Operation operation(_operations);
    auto op = [=](Chunk& chunk) -> rawstd::Task<size_t> {
        co_return co_await chunk.user_data_cas(
            expected, desired, current, epoch
        );
    };
    co_return co_await _run(_chunk, IO::Write, op) != 0;
}

rawstd::Task<void> SingleChunkObject::close(bool clean) {
    return _close([this] { return std::array{&_chunk}; }, clean);
}

MultiChunkObject::MultiChunkObject(
    rawio::Queue& queue, const RawstdUUID& id, const RawstdUUID& version_id,
    uint64_t size, uint64_t chunk_size, int flags,
    std::vector<std::vector<rawstd::URI>> chunk_locations,
    std::unique_ptr<Chunk> last_chunk, std::optional<rawstd::URI> mds,
    std::vector<RawstdUUID> revisions
) :
    Object(queue, id, version_id, size, flags == 0),
    _chunk_size(chunk_size),
    _flags(flags),
    _mds(std::move(mds)),
    _revisions(std::move(revisions)) {
    _chunks.resize(chunk_locations.size());
    for (size_t i = 0; i < chunk_locations.size(); ++i) {
        _chunks[i].locations = std::move(chunk_locations[i]);
    }
    _chunks.back().chunk.chunk = std::move(last_chunk);
    _heal(*_chunks.back().chunk.chunk);
}

MultiChunkObject::~MultiChunkObject() = default;

std::vector<Object::ChunkRef*> MultiChunkObject::_open_chunks() {
    std::vector<ChunkRef*> ret;
    for (ChunkEntry& entry : _chunks) {
        if (entry.chunk.chunk != nullptr) {
            ret.push_back(&entry.chunk);
        }
    }
    return ret;
}

rawstd::Task<Object::ChunkRef*> MultiChunkObject::_chunk(uint32_t index) {
    ChunkEntry& entry = _chunks.at(index);

    if (entry.chunk.chunk != nullptr) {
        co_return &entry.chunk;
    }

    if (entry.gate.running()) {
        co_await entry.gate.settle();
        if (entry.chunk.chunk == nullptr) {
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
        entry.chunk.chunk = co_await Chunk::create(
            _queue, entry.locations, _id, offset, _flags, _version_id, _mds,
            static_cast<size_t>(index) < _revisions.size() ? _revisions[index]
                                                           : RawstdUUID{}
        );
        _heal(*entry.chunk.chunk);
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
        ChunkRef* chunk = co_await _chunk(segment.index);
        char* at = static_cast<char*>(buf) + segment.buf_offset;
        if (write) {
            auto op = [=](Chunk& c) {
                return c.pwrite(at, segment.size, segment.chunk_offset, sync);
            };
            co_return co_await _run(*chunk, IO::Write, op);
        }
        auto op = [=](Chunk& c) {
            return c.pread(at, segment.size, segment.chunk_offset);
        };
        co_return co_await _run(*chunk, IO::Read, op);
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
        ChunkRef* chunk = co_await _chunk(segment.index);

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
            co_return co_await _run(*chunk, IO::Write, op);
        }
        auto op = [=](Chunk& c) {
            return c.preadv(p, n, segment.size, segment.chunk_offset);
        };
        co_return co_await _run(*chunk, IO::Read, op);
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
    Operation operation(_operations);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkRef* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) { return c.pread(buf, size, chunk_offset); };
        co_return co_await _run(*chunk, IO::Read, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rw_segments(segments, false, /*sync=*/false, buf);
}

rawstd::Task<size_t> MultiChunkObject::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    Operation operation(_operations);
    Ticket written(_writes);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkRef* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.pwrite(buf, size, chunk_offset, sync);
        };
        co_return co_await _run(*chunk, IO::Write, op);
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
    Operation operation(_operations);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkRef* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.preadv(iov, niov, size, chunk_offset);
        };
        co_return co_await _run(*chunk, IO::Read, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rwv_segments(segments, false, false, iov, niov, size);
}

rawstd::Task<size_t> MultiChunkObject::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    Operation operation(_operations);
    Ticket written(_writes);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkRef* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.pwritev(iov, niov, size, chunk_offset, sync);
        };
        co_return co_await _run(*chunk, IO::Write, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);
    co_return co_await _rwv_segments(segments, true, sync, iov, niov, size);
}

rawstd::Task<size_t> MultiChunkObject::discard(size_t size, uint64_t offset) {
    _check_range(offset, size);
    Operation operation(_operations);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkRef* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) { return c.discard(size, chunk_offset); };
        co_return co_await _run(*chunk, IO::Write, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);

    auto discard_one = [this](ObjectSegment s) -> rawstd::Task<size_t> {
        ChunkRef* chunk = co_await _chunk(s.index);
        auto op = [=](Chunk& c) { return c.discard(s.size, s.chunk_offset); };
        co_return co_await _run(*chunk, IO::Write, op);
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
    Operation operation(_operations);
    Ticket written(_writes);

    uint32_t index;
    uint64_t chunk_offset;
    if (_single_segment(offset, size, index, chunk_offset)) {
        ChunkRef* chunk = co_await _chunk(index);
        auto op = [=](Chunk& c) {
            return c.write_zeroes(size, chunk_offset, unmap, sync);
        };
        co_return co_await _run(*chunk, IO::Write, op);
    }

    std::vector<ObjectSegment> segments = _segments(offset, size);

    auto write_zeroes_one = [this, unmap,
                             sync](ObjectSegment s) -> rawstd::Task<size_t> {
        ChunkRef* chunk = co_await _chunk(s.index);
        auto op = [=](Chunk& c) {
            return c.write_zeroes(s.size, s.chunk_offset, unmap, sync);
        };
        co_return co_await _run(*chunk, IO::Write, op);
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
    return _flush([this] { return _open_chunks(); });
}

rawstd::Task<void>
MultiChunkObject::user_data(uint8_t* value, uint64_t* epoch) {
    Operation operation(_operations);
    ChunkRef* ref = co_await _chunk(0);
    auto op = [=](Chunk& chunk) -> rawstd::Task<size_t> {
        co_await chunk.user_data(value, epoch);
        co_return 0;
    };
    co_await _run(*ref, IO::Write, op);
}

rawstd::Task<bool> MultiChunkObject::user_data_cas(
    const uint8_t* expected, const uint8_t* desired, uint8_t* current,
    uint64_t* epoch
) {
    // Confirming a value this process holds on every chunk changes nothing,
    // so only the first chunk is asked. A process that does not hold it
    // there -- it never set it, or lost it on a chunk -- is not held to it
    // on the other chunks, and a confirmation is the swap that makes it so.
    if (memcmp(expected, desired, RAWSTOR_OBJECT_USER_DATA_SIZE) == 0) {
        Operation operation(_operations);
        std::vector<ChunkRef*> refs(_chunks.size());
        co_await rawstd::gather(
            refs.size(), [&](size_t i) -> rawstd::Task<void> {
                refs[i] = co_await _chunk(static_cast<uint32_t>(i));
            }
        );
        std::vector<uint64_t> offsets;
        for (ChunkRef* ref : refs) {
            offsets.push_back(ref->chunk->offset());
        }
        if (refs[0]->chunk->user_data_held(desired, offsets)) {
            auto op = [=](Chunk& chunk) -> rawstd::Task<size_t> {
                co_return co_await chunk.user_data_cas(
                    expected, desired, current, epoch
                );
            };
            const bool confirmed = co_await _run(*refs[0], IO::Write, op) != 0;
            // A change through one chunk alone may have run meanwhile.
            if (!confirmed ||
                refs[0]->chunk->user_data_held(desired, offsets)) {
                co_return confirmed;
            }
        }
    }
    co_return co_await _user_data_swap(expected, desired, current, epoch);
}

/*
 * One decision over the registers of every chunk. A writer that held the
 * previous value is refused on a chunk once that chunk's register has moved to
 * the new one, so the new value is set on all of them before the caller goes
 * on -- and set by one decision, not chunk after chunk: two proposers racing
 * each other would otherwise leave each chunk with whichever wrote last.
 *
 * With the transition lock of every chunk taken, in ascending order, so that
 * two swaps never wait for each other, the first phase prepares every
 * register, which also makes them refuse a lower ballot. The first chunk's
 * value decides: `expected`, or `desired` already, and the value goes on. The
 * second phase accepts `desired` under the ballots it prepared: on the first
 * chunk, and once that one has taken it, on the others. A swap another one has
 * overtaken is refused there, before it sets its value anywhere else. A
 * register that refuses has promised a higher ballot meanwhile:
 * another proposer is at work, and the swap starts over from what it left. So
 * it does over chunks opened anew when a membership changed under it.
 */
rawstd::Task<bool> MultiChunkObject::_user_data_swap(
    const uint8_t* expected, const uint8_t* desired, uint8_t* current,
    uint64_t* epoch
) {
    constexpr size_t size = RAWSTOR_OBJECT_USER_DATA_SIZE;
    const size_t n = _chunks.size();
    Operation operation(_operations);
    std::vector<ChunkRef*> refs(n);
    co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
        refs[i] = co_await _chunk(static_cast<uint32_t>(i));
    });

    using Value = std::array<uint8_t, size>;

    // `current` may be the caller's `expected` or `desired` buffer, and is
    // written before the swap ends.
    Value expected_value;
    Value desired_value;
    memcpy(expected_value.data(), expected, size);
    memcpy(desired_value.data(), desired, size);
    expected = expected_value.data();
    desired = desired_value.data();

    // A swap that ends without its value on every chunk leaves a holder of
    // another value without it, once any register may have taken it.
    struct End {
        ChunkRef* ref;
        const uint8_t* desired;
        bool begun = false;
        bool replaced = false;
        ~End() {
            if (begun) {
                ref->chunk->user_data_end(desired, replaced);
            }
        }
    } end{refs[0], desired};

    unsigned int pause_us = reopen_pause_min_us;
    for (size_t attempt = 0; attempt < 16; ++attempt) {
        co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
            if (refs[i]->chunk->superseded()) {
                co_await _reopen(*refs[i]);
            }
        });
        std::vector<std::shared_ptr<Chunk>> chunks(n);
        for (size_t i = 0; i < n; ++i) {
            chunks[i] = refs[i]->chunk;
        }
        size_t locked = 0;
        std::exception_ptr error;
        bool finished = false;
        bool swapped = false;
        try {
            for (; locked < n; ++locked) {
                co_await chunks[locked]->user_data_lock();
            }
            std::vector<Value> held(n);
            co_await rawstd::gather(n, [&](size_t i) {
                return chunks[i]->user_data_prepare(held[i].data());
            });
            Value decided{};
            uint64_t decided_epoch = 0;
            if (memcmp(held[0].data(), desired, size) != 0 &&
                memcmp(held[0].data(), expected, size) != 0) {
                // The answer is the first chunk's value, decided as it is.
                finished = co_await chunks[0]->user_data_accept(
                    nullptr, decided.data(), &decided_epoch
                );
            } else {
                std::vector<Value> values(n);
                std::vector<uint64_t> epochs(n);
                if (!end.begun) {
                    chunks[0]->user_data_begin(desired);
                    end.begun = true;
                }
                // The first chunk alone, before any other: a swap it refuses
                // has set nothing anywhere else.
                bool first = false;
                try {
                    first = co_await chunks[0]->user_data_accept(
                        desired, values[0].data(), &epochs[0]
                    );
                } catch (...) {
                    end.replaced = true;
                    throw;
                }
                end.replaced = end.replaced || first;
                std::vector<bool> accepted;
                if (first) {
                    accepted = co_await rawstd::gather(n - 1, [&](size_t i) {
                        return chunks[i + 1]->user_data_accept(
                            desired, values[i + 1].data(), &epochs[i + 1]
                        );
                    });
                }
                if (first &&
                    std::all_of(accepted.begin(), accepted.end(), [](bool ok) {
                        return ok;
                    })) {
                    std::vector<std::pair<uint64_t, uint64_t>> at;
                    for (size_t i = 0; i < n; ++i) {
                        at.emplace_back(chunks[i]->offset(), epochs[i]);
                    }
                    chunks[0]->user_data_commit(at, desired);
                    end.replaced = false;
                    decided = values[0];
                    decided_epoch = epochs[0];
                    swapped = true;
                    finished = true;
                }
            }
            if (finished) {
                memcpy(current, decided.data(), size);
                if (epoch != nullptr) {
                    *epoch = decided_epoch;
                }
            }
        } catch (...) {
            error = std::current_exception();
        }
        for (size_t i = locked; i-- > 0;) {
            try {
                co_await chunks[i]->user_data_unlock();
            } catch (...) {
                if (!error) {
                    error = std::current_exception();
                }
            }
        }
        bool superseded = false;
        for (size_t i = 0; i < n; ++i) {
            superseded = superseded || chunks[i]->superseded();
            if (chunks[i] != refs[i]->chunk && chunks[i].use_count() == 1) {
                co_await close_superseded(*chunks[i]);
            }
            chunks[i].reset();
        }
        if (finished && !error) {
            co_return swapped;
        }
        if (error) {
            if (!superseded || !_mds) {
                std::rethrow_exception(error);
            }
            // The change the chunk is to follow may still be under way.
            co_await _queue.timeout(pause_us);
            pause_us = std::min(pause_us * 2, reopen_pause_max_us);
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
}

rawstd::Task<void> MultiChunkObject::close(bool clean) {
    return _close([this] { return _open_chunks(); }, clean);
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

// C ABI adapter for rawstor_object_user_data_cas(): same launch pattern as
// launch_flush_op_coro(), reporting whether the value was swapped as 1 or 0
// instead of a plain zero.
rawstd::DetachedTask launch_swap_op_coro(
    rawstd::Task<bool> t, int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        result = co_await t ? 1 : 0;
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

void launch_swap_op(
    rawstd::Task<bool> t, int (*cb)(ssize_t result, void* data), void* data
) {
    launch_swap_op_coro(std::move(t), cb, data);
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

int rawstor_object_user_data(
    RawstorObject* object, uint8_t* value, uint64_t* epoch,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    if (value == nullptr) {
        return -EINVAL;
    }
    try {
        launch_flush_op(
            static_cast<rawstor::Object*>(object)->user_data(value, epoch), cb,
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

int rawstor_object_user_data_cas(
    RawstorObject* object, const uint8_t* expected, const uint8_t* desired,
    uint8_t* current, uint64_t* epoch, int (*cb)(ssize_t result, void* data),
    void* data
) noexcept {
    if (expected == nullptr || desired == nullptr || current == nullptr) {
        return -EINVAL;
    }
    try {
        launch_swap_op(
            static_cast<rawstor::Object*>(object)->user_data_cas(
                expected, desired, current, epoch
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
