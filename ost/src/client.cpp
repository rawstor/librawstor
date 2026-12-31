#include <atomic>
#include <ost/client.hpp>
#include <rawstor/pki.h>

#include <ost/server.hpp>

#include "opts.h"
#include "slot.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>
#include <rawstd/socket.h>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/rawstor.h>
#include <rawstor/target.h>

#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <ctime>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

#include <cerrno>
#include <cstdlib>
#include <cstring>

namespace {
// 4 KiB-aligned power-of-two buffer pool for OST read/write payloads.
// Eliminates per-request zero-fill and mmap/munmap page faults on large I/O.
class IoBufferPool {
private:
    static constexpr unsigned kMinShift = 12; // 4 KiB
    static constexpr unsigned kMaxShift = 21; // 2 MiB
    static constexpr size_t kMinSize = size_t{1} << kMinShift;
    static constexpr size_t kMaxSize = size_t{1} << kMaxShift;
    static constexpr size_t kNumClasses = kMaxShift - kMinShift + 1;
    static constexpr size_t kMaxPoolBytes = size_t{64} << 20;

    std::mutex _mu;
    std::array<std::vector<unsigned char*>, kNumClasses> _buckets;
    size_t _cached_bytes = 0;

public:
    ~IoBufferPool() {
        for (auto& bucket : _buckets) {
            for (unsigned char* p : bucket) {
                std::free(p);
            }
            bucket.clear();
        }
    }

    static size_t round_capacity(size_t n) noexcept {
        if (n == 0) {
            return 0;
        }
        if (n <= kMinSize) {
            return kMinSize;
        }
        if (n <= kMaxSize) {
            return std::bit_ceil(n);
        }
        return n;
    }

    unsigned char* acquire(size_t cap) {
        if (cap == 0) {
            return nullptr;
        }
        if (cap <= kMaxSize) {
            size_t cls = static_cast<size_t>(std::countr_zero(cap)) - kMinShift;
            std::lock_guard<std::mutex> lock(_mu);
            auto& bucket = _buckets[cls];
            if (!bucket.empty()) {
                unsigned char* p = bucket.back();
                bucket.pop_back();
                _cached_bytes -= cap;
                return p;
            }
        }
        void* raw_ptr = nullptr;
        int rc = ::posix_memalign(&raw_ptr, 4096, cap);
        if (rc != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(rc);
        }
        return static_cast<unsigned char*>(raw_ptr);
    }

    void release(unsigned char* p, size_t cap) noexcept {
        if (p == nullptr) {
            return;
        }
        if (cap >= kMinSize && cap <= kMaxSize && std::has_single_bit(cap)) {
            size_t cls = static_cast<size_t>(std::countr_zero(cap)) - kMinShift;
            std::lock_guard<std::mutex> lock(_mu);
            if (_cached_bytes + cap <= kMaxPoolBytes) {
                try {
                    _buckets[cls].push_back(p);
                    _cached_bytes += cap;
                    return;
                } catch (...) {
                    // Fall through to free() on allocation failure.
                }
            }
        }
        std::free(p);
    }
};

IoBufferPool& io_buffer_pool() {
    static IoBufferPool pool;
    return pool;
}

// A transfer invalidates cached ownership on every worker.
std::atomic<uint64_t> ownership_generation{1};

// How long a writer's session that ended without LEAVE waits for the
// writer's replacement connection before the copy is LOST. A writer opens
// the replacement as soon as it notices the connection go, which on a
// loaded server can be some time after the server noticed.
const std::chrono::milliseconds departure_grace{2000};

// The lease of a write barrier whose FREEZE named none, and the longest one
// a FREEZE may ask for.
const std::chrono::milliseconds default_freeze_lease{30000};
const uint64_t max_freeze_lease_ms = 600000;

int validate_result(int fd, size_t size, size_t result) noexcept {
    if (result == size) {
        return 0;
    }

    rawstd_error(
        "fd %d: Unexpected event size: %zu != %zu\n", fd, result, size
    );

    return EIO;
}

template <typename F>
rawstd::Task<void> with_slot(
    RawIOQueue* queue, const std::vector<rawstd::URI>& locations,
    std::shared_ptr<rawstor::MetaCache> meta_cache, F operation
) {
    if (locations.size() != 1) {
        RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
    }
    auto slot = co_await rawstor::Slot::create(
        *static_cast<rawio::Queue*>(queue), locations.front(),
        std::move(meta_cache)
    );
    std::exception_ptr error;
    try {
        co_await operation(*slot);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

void check_copy_range(uint64_t offset, size_t size, uint64_t capacity) {
    if (offset > capacity || size > capacity - offset) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
}

rawstd::Task<void> co_leave_slot(std::shared_ptr<rawstor::Slot> slot) {
    std::exception_ptr error;
    try {
        co_await slot->leave();
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

// rawio_close() reports zero or a negative errno through its callback.
int close_fd_trampoline(ssize_t result, void* data) {
    static_cast<rawstd::CallbackAwaitable<void>*>(data)->complete(result);
    return 0;
}

rawstd::Task<void> co_close_fd(RawIOQueue* queue, int fd) {
    rawstd::CallbackAwaitable<void> awaiter;
    int res = rawio_close(queue, fd, close_fd_trampoline, &awaiter);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
    co_await awaiter;
}

// Reads exactly `size` bytes of the next part of a request frame (its
// fixed head, a command's fixed-size payload, or WRITE's trailing raw
// payload) directly into `*dest` -- a stack-local wire struct in every
// case but WRITE's, which sizes a vector to the wire-declared length
// first -- and validates the length, letting _recv_pump()'s single
// switch (head.cmd) read each command's frame without repeating the
// "co_await, then check the size" boilerplate in every case. A length
// mismatch throws EPROTO for _recv_pump()'s shared catch block to handle,
// same as if stream->next() itself had thrown.
rawstd::Task<void> recv_frame(
    rawio::RecvStream* stream, void* dest, size_t size, int fd, const char* what
) {
    // Drain incrementally with next_some() so ring slots are returned as data
    // arrives: neither multi-MiB WRITE payloads (up to 64MiB) nor fragmented
    // TCP receives can exhaust the 16-slot ring with ENOBUFS.
    size_t offset = 0;
    while (offset < size) {
        rawio::RecvStream::Item item;
        try {
            item = co_await stream->next_some(size - offset);
        } catch (const std::system_error& e) {
            if (offset > 0 && e.code().value() != ECANCELED) {
                rawstd_error(
                    "fd %d: Unexpected %s size: %zu != %zu (stream ended: "
                    "%s)\n",
                    fd, what, offset, size, e.what()
                );
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            throw;
        }
        // The ring's buffers are only valid while the item is alive: this is
        // the one copy, straight into the awaiting coroutine's own destination.
        rawstd_iovec_to_buf(
            item.iov(), item.niov(), 0,
            static_cast<unsigned char*>(dest) + offset, item.size()
        );
        offset += item.size();
    }
}

} // namespace

namespace rawstor {
namespace ostserver {

rawstd::Task<std::shared_ptr<Client>> Client::create(
    RawIOQueue* queue, Server& server, int fd,
    std::unique_ptr<rawtls::Transport> transport
) {
    // _recv_pump() needs weak_from_this(), which isn't wired up yet while
    // the constructor itself is still running (enable_shared_from_this's
    // weak_ptr is only set by make_shared() right before returning) --
    // arm the recv here instead.
    std::shared_ptr<Client> client = std::make_shared<Client>(
        Private(), queue, server, fd, std::move(transport)
    );
    // A DetachedTask never throws directly -- it stashes a synchronous
    // failure (e.g. the transport rejecting the stream registration) for
    // this to surface immediately after.
    _recv_pump(client, fd);
    try {
        rawstd::DetachedTask::rethrow_if_pending();
    } catch (...) {
        // `fd` is always the caller's (Server::_add_client()'s) to close
        // on any failure here, never this Client's -- letting `client`'s
        // destructor run normally during unwinding (it's about to, once
        // this exception propagates out) would close `fd` out from under
        // the caller (a double-close once it does so itself). Clearing
        // _fd first heads that off; ~Client() already no-ops when
        // _fd == -1 (see there).
        client->_fd = -1;
        throw;
    }
    co_return client;
}

rawstd::Task<int> Client::_authorize(
    RawstorCommandType command, const uint8_t* object, uint64_t offset,
    const uint8_t* version, uint64_t flags
) {
    int error =
        _authorization.check(*_transport, command, object, version, flags);
    if (error || !_transport->peer() ||
        _transport->peer()->type() != rawtls::Type::account || !object) {
        co_return error;
    }
    bool bound = command == RAWSTOR_CMD_READ || command == RAWSTOR_CMD_WRITE ||
                 command == RAWSTOR_CMD_FLUSH || command == RAWSTOR_CMD_LEAVE ||
                 command == RAWSTOR_CMD_DISCARD ||
                 command == RAWSTOR_CMD_WRITE_ZEROES ||
                 command == RAWSTOR_CMD_EC_WRITE ||
                 command == RAWSTOR_CMD_EC_WRITE_XOR ||
                 command == RAWSTOR_CMD_EC_UNDO_QUERY ||
                 command == RAWSTOR_CMD_EC_ROLLBACK;
    uint64_t generation = ownership_generation.load();
    if (bound && _owner_generation == generation) {
        co_return 0;
    }
    auto bound_slot = _slot;
    RawstdUUID id{};
    memcpy(id.bytes, object, sizeof(id.bytes));
    try {
        co_await with_slot(
            _queue, _server.locations(), _server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                std::vector<RawstorObjectMeta> records;
                try {
                    records = co_await slot.meta(id, offset);
                } catch (const std::system_error& e) {
                    if (command == RAWSTOR_CMD_ALLOCATE &&
                        e.code().value() == ENOENT) {
                        co_return;
                    }
                    throw;
                }
                if (records.empty()) {
                    RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
                }
                for (const auto& record : records) {
                    if (record.state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
                        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
                    }
                    if (int denied = _authorization.owner(
                            *_transport, record.account_id
                        )) {
                        RAWSTD_THROW_SYSTEM_ERROR(denied);
                    }
                }
            }
        );
        if (bound && _slot == bound_slot) {
            _owner_generation = generation;
        }
    } catch (const std::system_error& e) {
        co_return e.code().value();
    }
    co_return 0;
}

Client::Client(
    Private, RawIOQueue* queue, Server& server, int fd,
    std::unique_ptr<rawtls::Transport> transport
) :
    _queue(queue),
    _server(server),
    _fd(fd),
    _transport(std::move(transport)),
    _slot(nullptr) {
    ++_server._live_clients;
}

Client::GateRef Client::_gate_ref() const {
    return GateRef{_member, static_cast<rawio::Queue*>(_queue)};
}

Client::IoTarget Client::_io_target() const {
    return {_slot, _size, _gate_ref()};
}

rawstd::Task<size_t> Client::_execute_io(
    const IoTarget& target, RawstorCommandType cmd, RawstorFrameIOPayload io,
    void* data, std::function<bool()> cancelled
) {
    if (!target.slot) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }
    check_copy_range(io.offset, io.len, target.size);
    if (cmd == RAWSTOR_CMD_READ) {
        co_return co_await target.slot->pread(
            data, io.len, io.offset, io.epoch
        );
    }

    FreezeAdmission admission;
    if (!admission.try_enter(*target.gate.member)) {
        co_await admission.wait(
            *target.gate.member, *target.gate.queue, std::move(cancelled)
        );
    }
    bool sync = (io.flags & RAWSTOR_FLAG_SYNC) != 0;
    if (io.flags & RAWSTOR_FLAG_RESYNC) {
        co_return co_await target.slot->resync_pwrite(
            data, io.len, io.offset, sync, io.epoch
        );
    }
    co_return co_await target.slot->pwrite(
        data, io.len, io.offset, sync, io.epoch
    );
}

rawstd::Task<int>
Client::_authorize_io(RawstorCommandType command, uint8_t flags) {
    return _authorize(
        command, _bound_object.bytes, _bound_offset, _bound_version.bytes, flags
    );
}

Client::~Client() noexcept {
#ifdef RAWSTOR_WITH_RDMA
    _release_rdma();
#endif
    // Fallback cleanup for whichever of _slot/_fd close() (see there)
    // didn't already get to -- each is cleared as it's closed, by either
    // one, so the two never redo each other's work; a caller that awaited
    // close() before letting this Client be destroyed finds nothing left
    // to do here at all (cancelling the receive stream again is a no-op).
    if (_slot) {
        _server._abandon_slot(std::move(_slot));
    }
    // Destroying the transport stops the receive stream, before the fd goes.
    _transport.reset();
    if (_fd != -1) {
        ::close(_fd);
    }
    --_server._live_clients;
}

rawstd::Task<void> Client::close() {
#ifdef RAWSTOR_WITH_RDMA
    _release_rdma();
#endif
    _transport->cancel_recv_multishot();

    // Tell the peer first: closing the slot persists the member's last state
    // and can take a while, and everything the peer has asked for waits on
    // this connection for all of it. What was admitted already cannot answer
    // any more, as if the peer had gone. ENOTCONN: it has.
    if (_fd != -1) {
        try {
            co_await static_cast<rawio::Queue*>(_queue)->shutdown(
                _fd, SHUT_RDWR
            );
        } catch (const std::system_error& e) {
            if (e.code().value() != ENOTCONN) {
                rawstd_warning(
                    "Failed to shut down fd %d: %s\n", _fd,
                    strerror(e.code().value())
                );
            }
        }
    }

    if (_slot != nullptr) {
        std::shared_ptr<rawstor::Slot> slot = std::move(_slot);
        try {
            co_await slot->close();
        } catch (const std::system_error& e) {
            rawstd_error(
                "Failed to close slot in client: %s\n",
                strerror(e.code().value())
            );
        }
    }

    if (_fd != -1) {
        int fd = _fd;
        _fd = -1;
        try {
            co_await co_close_fd(_queue, fd);
        } catch (const std::system_error& e) {
            rawstd_error(
                "Failed to close fd %d: %s\n", fd, strerror(e.code().value())
            );
        }
    }
}

rawstd::DetachedTask Client::_recv_pump(std::weak_ptr<Client> weak, int fd) {
    // The stream is a local of this coroutine: closing it, when the pump
    // ends, cancels the registration if it is still alive.
    std::shared_ptr<Client> first = weak.lock();
    if (first == nullptr) {
        co_return;
    }
    // 16 buffers of 1u<<15 (32KiB) each = 512KiB receive ring per connection.
    // recv_frame() drains incrementally via next_some(), releasing ring slots
    // as data arrives so requests up to the 64MiB protocol limit and
    // fragmented TCP receives do not hit ENOBUFS. A ring that runs out of
    // buffers is not an error: what does not fit waits in the socket, and the
    // ring is refilled as the requests are read. Every buffer of a ring ends
    // up touched, so its size is the ring memory a connection costs the
    // server.
    rawio::RecvStream stream_owner = first->_transport->recv_multishot(
        1u << 15, 16, sizeof(RawstorFrameHead), 0
    );
    rawio::RecvStream* stream = &stream_owner;
    first.reset();

    try {
        while (true) {
            // --- read and parse this request's frame head ---
            RawstorFrameHead head;
            co_await recv_frame(
                stream, &head, sizeof(head), fd, "request head"
            );

            std::shared_ptr<Client> client = weak.lock();
            if (client == nullptr) {
                co_return;
            }

            if (head.magic != RAWSTOR_MAGIC) {
                rawstd_error(
                    "fd %d: Unexpected magic number: %x != %x\n", fd,
                    head.magic, RAWSTOR_MAGIC
                );
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }

            rawstd_trace("head received: %d\n", head.cmd);

            // Nothing is served before the handshake. The request's payload
            // is not read: the connection ends here.
            if (!client->_handshaken && head.cmd != RAWSTOR_CMD_HANDSHAKE) {
                co_await client->_send_response(head.cmd, head.cid, -EPROTO, 0);
                rawstd_error(
                    "fd %d: Request %u before the handshake\n", fd, head.cmd
                );
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }

            // --- read this request's frame payload and dispatch it ---
            switch (head.cmd) {
            case RAWSTOR_CMD_HANDSHAKE: {
                RawstorFrameHandshakePayload handshake;
                co_await recv_frame(
                    stream, &handshake, sizeof(handshake), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (client->_handshaken) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -EPROTO, 0
                    );
                    rawstd_error("fd %d: A second handshake\n", fd);
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }
                client->_handshaken = true;
                _handshake(weak, head, handshake);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
#ifdef RAWSTOR_WITH_RDMA
            case RAWSTOR_CMD_RDMA_CONNECT: {
                RawstorFrameRdmaConnectPayload rdma_req;
                co_await recv_frame(
                    stream, &rdma_req, sizeof(rdma_req), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                _rdma_connect(weak, head, rdma_req);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
#endif
            case RAWSTOR_CMD_SET_OBJECT: {
                RawstorFrameSetObjectPayload set_object;
                co_await recv_frame(
                    stream, &set_object, sizeof(set_object), fd,
                    "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, set_object.object_id, set_object.offset,
                        set_object.version_id, set_object.val
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _set_object(weak, head, set_object);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_ALLOCATE: {
                RawstorFrameAllocatePayload spec;
                co_await recv_frame(
                    stream, &spec, sizeof(spec), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, spec.object_id, spec.chunk_offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                if (client->_transport->peer() &&
                    client->_transport->peer()->type() ==
                        rawtls::Type::account &&
                    client->_authorization.owner(
                        *client->_transport, spec.account_id
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -ENOENT, 0
                    );
                    break;
                }
                _allocate(weak, head, spec);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_RELEASE: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                // A bounded release carries a plan, not a version.
                const uint8_t live[16] = {};
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset,
                        basic.val ? live : basic.version_id, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _release(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_SET_OWNER: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _set_owner(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_CREATE_VERSION: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _create_version(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_COMMIT_VERSION: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _commit_version(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_FREEZE:
            case RAWSTOR_CMD_THAW: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _freeze_thaw(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_LIST: {
                RawstorFrameListPayload list_payload;
                co_await recv_frame(
                    stream, &list_payload, sizeof(list_payload), fd,
                    "request payload"
                );
                // The location that limits a listing is the MDS's: it is read
                // to keep the stream in step, and refused below.
                if (list_payload.held_by_len != 0) {
                    std::vector<char> held_by(list_payload.held_by_len);
                    co_await recv_frame(
                        stream, held_by.data(), held_by.size(), fd,
                        "request payload"
                    );
                }
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (list_payload.scope != RAWSTOR_LIST_SCOPE_ALL &&
                    list_payload.scope != RAWSTOR_LIST_SCOPE_ACCOUNT) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -EINVAL, 0
                    );
                    break;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, nullptr, 0, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                if (client->_transport->peer() &&
                    client->_transport->peer()->type() ==
                        rawtls::Type::account) {
                    RawstdUUID account{};
                    rawstd_uuid_from_string(
                        &account, client->_transport->peer()->cert_id().c_str()
                    );
                    if (list_payload.scope == RAWSTOR_LIST_SCOPE_ACCOUNT &&
                        client->_authorization.owner(
                            *client->_transport, list_payload.account_id
                        )) {
                        co_await client->_send_response(
                            head.cmd, head.cid, -ENOENT, 0
                        );
                        break;
                    }
                    // An account's client lists its own account, whatever it
                    // asked for.
                    list_payload.scope = RAWSTOR_LIST_SCOPE_ACCOUNT;
                    memcpy(
                        list_payload.account_id, account.bytes,
                        sizeof(account.bytes)
                    );
                }
                _list(weak, head, list_payload);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_META: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset,
                        basic.version_id, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _meta(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_LIST_VERSIONS: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, basic.object_id, basic.offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _list_versions(weak, head, basic);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_LOCATION_INFO: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, nullptr, 0, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _info(weak, head);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_FLUSH: {
                RawstorFrameBasicPayload basic;
                co_await recv_frame(
                    stream, &basic, sizeof(basic), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, client->_bound_object.bytes,
                        client->_bound_offset, client->_bound_version.bytes, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _flush(weak, head, basic.val);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_LEAVE: {
                RawstorFrameBasicPayload leave_payload;
                co_await recv_frame(
                    stream, &leave_payload, sizeof(leave_payload), fd,
                    "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                // A connection with no object bound -- a witness member's:
                // it only exchanges configuration records -- has no session
                // to leave, so there is no object to authorize against.
                if (client->_slot != nullptr) {
                    if (int error = co_await client->_authorize(
                            head.cmd, client->_bound_object.bytes,
                            client->_bound_offset, client->_bound_version.bytes,
                            0
                        )) {
                        co_await client->_send_response(
                            head.cmd, head.cid, -error, 0
                        );
                        break;
                    }
                }
                _leave(weak, head);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_SYNC_PREPARE:
            case RAWSTOR_CMD_SYNC_ACCEPT: {
                RawstorFrameSyncProposePayload propose_payload;
                co_await recv_frame(
                    stream, &propose_payload, sizeof(propose_payload), fd,
                    "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error = co_await client->_authorize(
                        head.cmd, propose_payload.object_id,
                        propose_payload.chunk_offset, nullptr, 0
                    )) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _sync(weak, head, propose_payload);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_READ: {
                RawstorFrameIOPayload io;
                co_await recv_frame(
                    stream, &io, sizeof(io), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error =
                        co_await client->_authorize_io(head.cmd, io.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _read(weak, head, io);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_DISCARD: {
                RawstorFrameIOPayload io;
                co_await recv_frame(
                    stream, &io, sizeof(io), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error =
                        co_await client->_authorize_io(head.cmd, io.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _discard(weak, head, io);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_WRITE_ZEROES: {
                RawstorFrameIOPayload io;
                co_await recv_frame(
                    stream, &io, sizeof(io), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error =
                        co_await client->_authorize_io(head.cmd, io.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _write_zeroes(weak, head, io);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_WRITE: {
                RawstorFrameIOPayload io;
                co_await recv_frame(
                    stream, &io, sizeof(io), fd, "request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }

                if (int error =
                        co_await client->_authorize_io(head.cmd, io.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    if (io.len) {
                        RAWSTD_THROW_SYSTEM_ERROR(error);
                    }
                    break;
                }

                // 64MB limit -- reject before committing to receive this
                // many bytes of payload off the wire at all, rather than
                // after already reading the whole (possibly much larger)
                // thing in full just to then reject it.
                if (io.len > (1ULL << 26)) {
                    rawstd_error(
                        "fd %d: WRITE len too large: %u\n", fd, io.len
                    );
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }

                // Always keeps reading -- Slot::pwrite()'s
                // underlying blk::Backend applies write-throttling
                // itself (see blk_backend.hpp's _throttle_acquire()), so
                // nothing here needs to pause the recv while a write
                // waits for a dispatch slot: _write() below only
                // dispatches, never awaits.
                IoBuffer write_data(io.len);
                if (io.len > 0) {
                    co_await recv_frame(
                        stream, write_data.data(), io.len, fd, "request data"
                    );
                    client = weak.lock();
                    if (client == nullptr) {
                        co_return;
                    }
                }

                if (int error =
                        co_await client->_authorize_io(head.cmd, io.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _write(weak, head, io, std::move(write_data));
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_EC_WRITE:
            case RAWSTOR_CMD_EC_WRITE_XOR: {
                RawstorFrameEcIOPayload io;
                co_await recv_frame(
                    stream, &io, sizeof(io), fd, "ec request payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                const bool is_zero = (head.cmd == RAWSTOR_CMD_EC_WRITE) &&
                                     ((io.flags & RAWSTOR_EC_FLAG_ZERO) != 0);
                const uint32_t wire_len = is_zero ? 0 : io.len;
                if (int error =
                        co_await client->_authorize_io(head.cmd, io.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    if (wire_len) {
                        RAWSTD_THROW_SYSTEM_ERROR(error);
                    }
                    break;
                }
                if (io.len > (1ULL << 26)) {
                    rawstd_error(
                        "fd %d: EC_WRITE len too large: %u\n", fd, io.len
                    );
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                IoBuffer write_data(wire_len);
                if (wire_len > 0) {
                    co_await recv_frame(
                        stream, write_data.data(), wire_len, fd,
                        "ec request data"
                    );
                    client = weak.lock();
                    if (client == nullptr) {
                        co_return;
                    }
                }
                _ec_write(weak, head, io, std::move(write_data));
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_EC_UNDO_QUERY: {
                RawstorFrameEcControlPayload ctrl;
                co_await recv_frame(
                    stream, &ctrl, sizeof(ctrl), fd, "ec undo query payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error =
                        co_await client->_authorize_io(head.cmd, ctrl.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _ec_undo_query(weak, head, ctrl);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            case RAWSTOR_CMD_EC_ROLLBACK: {
                RawstorFrameEcControlPayload ctrl;
                co_await recv_frame(
                    stream, &ctrl, sizeof(ctrl), fd, "ec rollback payload"
                );
                client = weak.lock();
                if (client == nullptr) {
                    co_return;
                }
                if (int error =
                        co_await client->_authorize_io(head.cmd, ctrl.flags)) {
                    co_await client->_send_response(
                        head.cmd, head.cid, -error, 0
                    );
                    break;
                }
                _ec_rollback(weak, head, ctrl);
                rawstd::DetachedTask::rethrow_if_pending();
                break;
            }
            default: {
                // Forward-compat with a newer client talking to this
                // (older, unaware-of-the-new-opcode) server: answer
                // -ENOSYS instead of a bare disconnect, so the client can
                // tell "unsupported" apart from a transport failure. This
                // still ends the connection right after --
                // RawstorFrameHead carries no length field, so there is
                // no way to know how many payload bytes this request's
                // body is, to skip past and resynchronize with whatever
                // request follows it on the wire.
                co_await client->_send_response(head.cmd, head.cid, -ENOSYS, 0);
                std::ostringstream oss;
                oss << "Unexpected command: " << head.cmd;
                throw std::runtime_error(oss.str());
            }
            }
        }
    } catch (const std::system_error& e) {
        // co_await isn't allowed inside a catch block, so del_client()
        // below has to run after leaving the handler.
        if (e.code().value() == ECANCELED) {
            co_return;
        }
        if (e.code().value() != EPIPE) {
            rawstd_error("%s\n", e.what());
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
    }

    std::shared_ptr<Client> client = weak.lock();
    if (client != nullptr) {
        co_await client->_server.del_client(fd);
    }
}

rawstd::Task<std::shared_ptr<Client>>
Client::_close_current_slot(std::weak_ptr<Client> weak) {
    std::shared_ptr<rawstor::Slot> slot;
    {
        std::shared_ptr<Client> client = weak.lock();
        if (client == nullptr) {
            co_return nullptr;
        }
#ifdef RAWSTOR_WITH_RDMA
        client->_release_rdma();
#endif
        slot = std::move(client->_slot);
    }

    if (slot != nullptr) {
        // co_await isn't allowed inside a catch block, so the del_client()
        // below has to run after leaving the handler.
        bool close_failed = false;
        try {
            co_await slot->close();
        } catch (const std::system_error& e) {
            rawstd_error(
                "Failed to close slot in client: %s\n",
                strerror(e.code().value())
            );
            close_failed = true;
        }
        if (close_failed) {
            std::shared_ptr<Client> client = weak.lock();
            if (client != nullptr) {
                co_await client->_server.del_client(client->_fd);
            }
            co_return nullptr;
        }
    }

    co_return weak.lock();
}

rawstd::DetachedTask Client::_handshake(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameHandshakePayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    // The capabilities both sides know.
    uint64_t supported = RAWSTOR_FEATURES_SUPPORTED | RAWSTOR_FEATURE_EC;
#ifdef RAWSTOR_WITH_RDMA
    if ((payload.features & RAWSTOR_FEATURE_RDMA) != 0 && rawstor_opts_rdma() &&
        client->_transport->peer() && rawrdma::provider() != nullptr) {
        supported |= RAWSTOR_FEATURE_RDMA;
        client->_rdma_negotiated = true;
    }
#endif
    RawstorFrameHandshakePayload reply{
        .features = payload.features & supported,
    };
    std::vector<unsigned char> data(sizeof(reply));
    memcpy(data.data(), &reply, sizeof(reply));

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_HANDSHAKE, head.cid, data.size(), 0, data
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

#ifdef RAWSTOR_WITH_RDMA
void Client::_release_rdma() noexcept {
    if (_rdma != nullptr) {
        auto session = std::move(_rdma);
        session->close(ECANCELED);
    }
}

rawstd::DetachedTask Client::_rdma_connect(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameRdmaConnectPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    int result = 0;
    std::vector<unsigned char> reply_bytes;
    if (!client->_rdma_negotiated || !client->_slot) {
        result = -EPROTO;
    } else if (client->_transport->peer_expiry() <=
               static_cast<uint64_t>(time(nullptr))) {
        result = -EACCES;
    } else if (payload.credits == 0) {
        client->_release_rdma();
    } else if (client->_rdma) {
        result = -EALREADY;
    } else {
        try {
            auto& sessions = client->_server._rdma_sessions;
            std::erase_if(sessions, [](const auto& s) { return s.expired(); });
            if (sessions.size() >= Server::max_rdma_sessions) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOSPC);
            }
            const rawrdma::Provider* provider = rawrdma::provider();
            if (provider == nullptr) {
                RAWSTD_THROW_SYSTEM_ERROR(ENODEV);
            }
            const char* name = rawstor_opts_rdma_device();
            auto session = provider->create_server(
                *static_cast<rawio::Queue*>(client->_queue), name ? name : "",
                [weak](const RawstorFrameIO& req, void* data) {
                    return _rdma_io(weak, req, data);
                },
                [weak](int error) {
                    if (error != ECANCELED) {
                        if (auto c = weak.lock()) {
                            ::shutdown(c->_fd, SHUT_RDWR);
                        }
                    }
                },
                payload.credits
            );
            auto reply = session->accept(payload);
            sessions.push_back(session);
            reply_bytes.resize(sizeof(reply));
            std::memcpy(reply_bytes.data(), &reply, sizeof(reply));
            result = sizeof(reply);
            client->_rdma = std::move(session);
        } catch (const std::system_error& error) {
            result = -error.code().value();
        } catch (const std::exception&) {
            result = -EIO;
        }
    }

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_RDMA_CONNECT, head.cid, result, 0, reply_bytes
        );
    } catch (const std::exception& error) {
        rawstd_error("%s\n", error.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::Task<size_t> Client::_rdma_io(
    std::weak_ptr<Client> weak, const RawstorFrameIO& req, void* data
) {
    auto client = weak.lock();
    if (!client || !client->_rdma) {
        RAWSTD_THROW_SYSTEM_ERROR(ECONNRESET);
    }
    auto session = client->_rdma;
    auto target = client->_io_target();
    if (int error =
            co_await client->_authorize_io(req.head.cmd, req.payload.flags)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    if (client->_rdma != session || client->_slot != target.slot) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }
    if (session->error()) {
        RAWSTD_THROW_SYSTEM_ERROR(session->error());
    }
    co_return co_await _execute_io(
        target, req.head.cmd, req.payload, data,
        [session = session.get()] { return session->error() != 0; }
    );
}
#endif

rawstd::DetachedTask Client::_list(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameListPayload payload
) {
    std::shared_ptr<Client> client = co_await _close_current_slot(weak);
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID token{};
    memcpy(token.bytes, payload.token_id, sizeof(token.bytes));
    std::optional<RawstdUUID> account;
    if (payload.scope == RAWSTOR_LIST_SCOPE_ACCOUNT) {
        account.emplace();
        memcpy(account->bytes, payload.account_id, sizeof(account->bytes));
    }
    std::vector<rawstor::ChunkGroup> groups;
    std::vector<unsigned char> data;
    int result = 0;
    try {
        // A topology entry names a location of an MDS, not of an OST.
        if (payload.held_by_len != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                co_await slot.list_chunks(
                    {}, payload.limit, groups, token, account
                );
            }
        );
        // Cap LIST responses at 64 MiB (matching the client wire limit) on ID
        // boundaries so large pages paginate cleanly via the resume cursor.
        constexpr size_t max_list_entries =
            (1ULL << 26) / sizeof(RawstorFrameListEntry) - 1;
        std::vector<RawstorFrameListEntry> entries;
        RawstdUUID last_id{};
        bool have_last = false;
        for (const auto& group : groups) {
            if (client->_transport->peer() &&
                client->_transport->peer()->type() == rawtls::Type::account &&
                !(client->_transport->peer()->permissions().mask(
                      group.id.bytes
                  ) &
                  RAWSTOR_PERM_READ)) {
                last_id = group.id;
                have_last = true;
                continue;
            }
            size_t group_rows =
                group.offsets.empty() ? 1 : group.offsets.size();
            if (group_rows > max_list_entries) {
                RAWSTD_THROW_SYSTEM_ERROR(EMSGSIZE);
            }
            if (entries.size() + group_rows > max_list_entries) {
                if (!have_last) {
                    RAWSTD_THROW_SYSTEM_ERROR(EMSGSIZE);
                }
                token = last_id;
                break;
            }
            RawstorFrameListEntry entry{};
            memcpy(entry.id, group.id.bytes, sizeof(entry.id));
            memcpy(
                entry.account_id, group.account.bytes, sizeof(entry.account_id)
            );
            if (group.offsets.empty()) {
                entry.type = RAWSTOR_LIST_ENTRY_OBJECT;
                entries.push_back(entry);
            } else {
                entry.type = RAWSTOR_LIST_ENTRY_CHUNK;
                for (uint64_t offset : group.offsets) {
                    entry.chunk_offset = offset;
                    entries.push_back(entry);
                }
            }
            last_id = group.id;
            have_last = true;
        }
        RawstorFrameListEntry cursor{};
        memcpy(cursor.id, token.bytes, sizeof(cursor.id));
        entries.push_back(cursor);
        data.resize(entries.size() * sizeof(RawstorFrameListEntry));
        memcpy(data.data(), entries.data(), data.size());
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_LIST, head.cid,
            result < 0 ? result : static_cast<int32_t>(data.size()), 0,
            result < 0 ? std::vector<unsigned char>{} : data
        );
    } catch (const std::exception& error) {
        rawstd_error("%s\n", error.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_allocate(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameAllocatePayload payload
) {
    std::shared_ptr<Client> client = co_await _close_current_slot(weak);
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    RawstdUUID account;
    memcpy(account.bytes, payload.account_id, sizeof(account.bytes));

    struct OwnershipChange {
        OwnershipChange() { ++ownership_generation; }
        ~OwnershipChange() { ++ownership_generation; }
    } ownership_change;
    int result = 0;
    try {
        RawstorObjectSpec spec{};
        RawstorMemberRole role{};
        if (int error = rawstor_frame_allocate_decode(&payload, &spec, &role)) {
            RAWSTD_THROW_SYSTEM_ERROR(error);
        }
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                co_await slot.create(
                    uuid, payload.chunk_offset, spec, role, account
                );
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }

    // Whatever the outcome: a failure may have changed something too.
    client->_server.members_changed();

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_ALLOCATE, head.cid, result, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_release(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    RawstdUUID version_id;
    memcpy(version_id.bytes, payload.version_id, sizeof(payload.version_id));

    struct OwnershipChange {
        OwnershipChange() { ++ownership_generation; }
        ~OwnershipChange() { ++ownership_generation; }
    } ownership_change;
    int result = 0;
    try {
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                if (payload.val) {
                    // Return a failed attempt to the caller so local writer
                    // sessions can adopt membership and close their handles.
                    co_await slot.release(
                        uuid, payload.offset, version_id, false
                    );
                } else if (rawstd_uuid_is_nil(&version_id)) {
                    co_await slot.remove(uuid, payload.offset);
                } else {
                    co_await slot.remove_version(
                        uuid, payload.offset, version_id
                    );
                }
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }

    // Whatever the outcome: a failure may have changed something too.
    client->_server.members_changed();

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_RELEASE, head.cid, result, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

// SET_OWNER of the member `payload` names (RAWSTOR_CMD_SET_OWNER).
rawstd::DetachedTask Client::_set_owner(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    RawstdUUID owner;
    memcpy(owner.bytes, payload.version_id, sizeof(payload.version_id));

    struct OwnershipChange {
        OwnershipChange() { ++ownership_generation; }
        ~OwnershipChange() { ++ownership_generation; }
    } ownership_change;
    int result = 0;
    try {
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                co_await slot.set_owner(uuid, payload.offset, owner);
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_SET_OWNER, head.cid, result, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

// COMMIT_VERSION of the version `payload` names.
rawstd::DetachedTask Client::_commit_version(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    RawstdUUID version_id;
    memcpy(version_id.bytes, payload.version_id, sizeof(payload.version_id));

    int result = 0;
    try {
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                co_await slot.commit_version(
                    uuid, payload.offset, version_id, payload.val
                );
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_COMMIT_VERSION, head.cid, result, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

// Create a native version of the one member served by this OST. The caller
// normally holds the member's write barrier already (FREEZE, with the version
// id as its token); a caller that does not gets the barrier for the length of
// this call, so a version never races a write either way. Requests for the same
// version take turns: one that answers success never has that version taken
// back by another.
rawstd::DetachedTask Client::_create_version(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    // payload.version_id is always a concrete, already-chosen id off the
    // wire (never nil -- a plain OST-local version always names an
    // exact version, client-generated like every object id).
    RawstdUUID version_id;
    memcpy(version_id.bytes, payload.version_id, sizeof(payload.version_id));

    std::shared_ptr<FreezeGate> gate = client->_server._gate;
    rawio::Queue& queue = *static_cast<rawio::Queue*>(client->_queue);
    bool own_freeze = false;
    // There before this request: not this one's to take back.
    bool existed = false;
    int result = 0;
    // Released before the response, after any removal below.
    std::optional<FreezeGate::VersionTurn> turn(std::in_place);
    try {
        if (rawstd_uuid_is_nil(&version_id)) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        co_await gate->take_version(
            queue, uuid, payload.offset, version_id, default_freeze_lease, *turn
        );
        if (!gate->held_by(uuid, payload.offset, version_id)) {
            co_await gate->freeze(
                queue, uuid, payload.offset, version_id, default_freeze_lease
            );
            own_freeze = true;
            co_await with_slot(
                client->_queue, client->_server.locations(),
                client->_server.meta_cache(),
                [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                    co_await slot.flush_member(uuid, payload.offset);
                }
            );
            co_await with_slot(
                client->_queue, client->_server.locations(),
                client->_server.meta_cache(),
                [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                    const std::vector<RawstdUUID> versions =
                        co_await slot.list_versions(uuid, payload.offset);
                    existed = std::any_of(
                        versions.begin(), versions.end(),
                        [&](const RawstdUUID& taken) {
                            return rawstd_uuid_cmp(&taken, &version_id) == 0;
                        }
                    );
                }
            );
        }
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                co_await slot.create_version(uuid, payload.offset, version_id);
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }
    if (own_freeze) {
        int thawed = gate->thaw(uuid, payload.offset, version_id);
        if (thawed != 0 && result == 0 && !existed) {
            // The lease ran out before the version existed, so writes were
            // let through meanwhile: not a consistent point. Take it back.
            result = -thawed;
            try {
                co_await with_slot(
                    client->_queue, client->_server.locations(),
                    client->_server.meta_cache(),
                    [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                        co_await slot.remove_version(
                            uuid, payload.offset, version_id
                        );
                    }
                );
            } catch (const std::exception& e) {
                rawstd_error("Failed to remove the version: %s\n", e.what());
            }
        }
    }

    turn.reset();

    // Whatever the outcome: a failure may have changed something too.
    client->_server.members_changed();

    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_CREATE_VERSION, head.cid, result, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

// FREEZE / THAW of the member `payload` names (RAWSTOR_CMD_FREEZE). FREEZE
// answers once the writes admitted before it are done and the member is
// flushed.
rawstd::DetachedTask Client::_freeze_thaw(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    RawstdUUID token;
    memcpy(token.bytes, payload.version_id, sizeof(payload.version_id));

    std::shared_ptr<FreezeGate> gate = client->_server._gate;
    rawio::Queue& queue = *static_cast<rawio::Queue*>(client->_queue);
    int result = 0;
    bool frozen = false;
    try {
        if (rawstd_uuid_is_nil(&token)) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        if (head.cmd == RAWSTOR_CMD_THAW) {
            result = -gate->thaw(uuid, payload.offset, token);
        } else {
            std::chrono::milliseconds lease = default_freeze_lease;
            if (payload.val != 0) {
                lease = std::chrono::milliseconds(
                    std::min(payload.val, max_freeze_lease_ms)
                );
            }
            co_await gate->freeze(queue, uuid, payload.offset, token, lease);
            frozen = true;
            co_await with_slot(
                client->_queue, client->_server.locations(),
                client->_server.meta_cache(),
                [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                    co_await slot.flush_member(uuid, payload.offset);
                }
            );
            // A flush that outlasts the lease let writers through: the
            // member is not quiet, so it must not be reported as frozen.
            if (!gate->held_by(uuid, payload.offset, token)) {
                RAWSTD_THROW_SYSTEM_ERROR(ETIMEDOUT);
            }
        }
    } catch (const std::system_error& error) {
        result = -error.code().value();
        if (frozen) {
            gate->thaw(uuid, payload.offset, token);
        }
    }

    bool send_failed = false;
    try {
        co_await client->_send_response(head.cmd, head.cid, result, 0);
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

// Read the member record, including an explicitly requested version.
rawstd::DetachedTask Client::_meta(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));

    RawstdUUID version_id;
    memcpy(version_id.bytes, payload.version_id, sizeof(payload.version_id));
    RawstorObjectMeta meta{};
    int result = 0;
    try {
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                auto records =
                    co_await slot.meta(uuid, payload.offset, version_id);
                for (const auto& record : records) {
                    if (record.state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
                        meta = record;
                        co_return;
                    }
                }
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }

    bool send_failed = false;
    try {
        if (result < 0) {
            co_await client->_send_response(
                RAWSTOR_CMD_META, head.cid, result, 0
            );
        } else {
            RawstorFrameMetaPayload body_out{};
            if (int error = rawstor_frame_meta_encode(&body_out, &meta)) {
                RAWSTD_THROW_SYSTEM_ERROR(error);
            }
            std::vector<unsigned char> data(sizeof(body_out));
            memcpy(data.data(), &body_out, sizeof(body_out));
            co_await client->_send_response(
                RAWSTOR_CMD_META, head.cid, data.size(), 0, data
            );
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

// List native versions held by this member.
rawstd::DetachedTask Client::_list_versions(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameBasicPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));

    std::vector<unsigned char> data;
    int result = 0;
    try {
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                auto versions =
                    co_await slot.list_versions(uuid, payload.offset);
                constexpr size_t max_list_versions_bytes = 1ULL << 26;
                if (versions.size() > max_list_versions_bytes /
                                          sizeof(RawstorFrameVersionEntry)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EMSGSIZE);
                }
                for (const auto& version : versions) {
                    RawstorFrameVersionEntry entry{};
                    memcpy(
                        entry.version_id, version.bytes,
                        sizeof(entry.version_id)
                    );
                    size_t offset = data.size();
                    data.resize(offset + sizeof(entry));
                    memcpy(data.data() + offset, &entry, sizeof(entry));
                }
            }
        );
    } catch (const std::system_error& error) {
        result = -error.code().value();
    }

    bool send_failed = false;
    try {
        if (result < 0) {
            co_await client->_send_response(
                RAWSTOR_CMD_LIST_VERSIONS, head.cid, result, 0
            );
        } else {
            co_await client->_send_response(
                RAWSTOR_CMD_LIST_VERSIONS, head.cid, data.size(), 0, data
            );
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_sync(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameSyncProposePayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstdUUID uuid;
    memcpy(uuid.bytes, payload.object_id, sizeof(payload.object_id));
    const auto locations = client->_server.locations();

    const RawstorObjectBallot ballot = payload.ballot;
    const RawstorObjectBallot next = payload.next;
    RawstorObjectConfig config{};

    // The request addresses the server's one local copy and carries its role.
    int result = 0;
    RawstorObjectMeta meta{};
    bool accepted = false;
    if (locations.size() != 1) {
        result = -ENOSYS;
    } else {
        try {
            if (int error =
                    rawstor_frame_config_decode(&payload.config, &config)) {
                RAWSTD_THROW_SYSTEM_ERROR(error);
            }
            rawio::Queue& queue = *static_cast<rawio::Queue*>(client->_queue);
            std::unique_ptr<rawstor::Slot> slot;
            slot = co_await rawstor::Slot::create(
                queue, locations.front(), client->_server.meta_cache()
            );
            std::exception_ptr error;
            try {
                if (head.cmd == RAWSTOR_CMD_SYNC_PREPARE) {
                    accepted = co_await slot->sync_prepare(
                        uuid, payload.chunk_offset, ballot, meta
                    );
                } else {
                    accepted = co_await slot->sync_accept(
                        uuid, payload.chunk_offset, 0, ballot, next, config,
                        meta
                    );
                }
            } catch (...) {
                error = std::current_exception();
            }
            co_await slot->close();
            if (error) {
                std::rethrow_exception(error);
            }
        } catch (const std::system_error& e) {
            result = -e.code().value();
        }
    }

    bool send_failed = false;
    try {
        if (result < 0) {
            co_await client->_send_response(head.cmd, head.cid, result, 0);
        } else {
            RawstorFrameSyncReplyPayload body_out{};
            body_out.ok = accepted;
            if (int error = rawstor_frame_meta_encode(&body_out.meta, &meta)) {
                RAWSTD_THROW_SYSTEM_ERROR(error);
            }
            std::vector<unsigned char> data(sizeof(body_out));
            memcpy(data.data(), &body_out, sizeof(body_out));
            co_await client->_send_response(
                head.cmd, head.cid, data.size(), 0, data
            );
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask
Client::_leave(std::weak_ptr<Client> weak, RawstorFrameHead head) {
    std::shared_ptr<rawstor::Slot> slot;
    {
        std::shared_ptr<Client> client = weak.lock();
        if (client == nullptr) {
            co_return;
        }
#ifdef RAWSTOR_WITH_RDMA
        client->_release_rdma();
#endif
        slot = std::move(client->_slot);
    }

    int result = 0;
    if (slot != nullptr) {
        try {
            co_await co_leave_slot(slot);
        } catch (const std::system_error& e) {
            result = -e.code().value();
        }
    }

    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(RAWSTOR_CMD_LEAVE, head.cid, result, 0);
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask
Client::_info(std::weak_ptr<Client> weak, RawstorFrameHead head) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    RawstorLocationInfo info{};
    int result = 0;
    try {
        co_await with_slot(
            client->_queue, client->_server.locations(),
            client->_server.meta_cache(),
            [&](rawstor::Slot& slot) -> rawstd::Task<void> {
                info = co_await slot.info();
            }
        );
    } catch (const std::system_error& e) {
        result = -e.code().value();
    }

    bool send_failed = false;
    try {
        if (result < 0) {
            co_await client->_send_response(
                RAWSTOR_CMD_LOCATION_INFO, head.cid, result, 0
            );
        } else {
            std::vector<unsigned char> data(sizeof(info));
            memcpy(data.data(), &info, sizeof(info));
            co_await client->_send_response(
                RAWSTOR_CMD_LOCATION_INFO, head.cid, data.size(), 0, data
            );
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_set_object(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameSetObjectPayload payload
) {
    RawIOQueue* queue;
    const bool* server_stopping;
    std::vector<rawstd::URI> locations;
    std::shared_ptr<rawstor::MetaCache> meta_cache;
    RawstdUUID id;
    memcpy(id.bytes, payload.object_id, sizeof(payload.object_id));
    RawstdUUID version_id;
    memcpy(version_id.bytes, payload.version_id, sizeof(payload.version_id));
    RawstdUUID session_id;
    memcpy(session_id.bytes, payload.session_id, sizeof(payload.session_id));
    {
        std::shared_ptr<Client> client = co_await _close_current_slot(weak);
        if (client == nullptr) {
            co_return;
        }
        queue = client->_queue;
        server_stopping = &client->_server._stop;
        locations = client->_server.locations();
        meta_cache = client->_server.meta_cache();
    }

    std::shared_ptr<rawstor::Slot> slot;
    int error = 0;
    uint64_t size = 0;
    try {
        if (locations.size() != 1) {
            RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
        }
        slot = co_await rawstor::Slot::create(
            *static_cast<rawio::Queue*>(queue), locations.front(), meta_cache
        );
        slot->set_departure_grace(departure_grace, [server_stopping]() {
            return *server_stopping;
        });
        RawstorObjectMeta meta = co_await slot->open(
            session_id, id, payload.offset, static_cast<int>(payload.val),
            version_id
        );
        size = meta.spec.size;
    } catch (const std::system_error& e) {
        error = e.code().value();
    }

    if (error && slot) {
        co_await slot->close();
        slot.reset();
    }
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        if (slot != nullptr) {
            try {
                co_await slot->close();
            } catch (const std::system_error& e) {
                rawstd_error(
                    "Failed to close slot after disconnect: %s\n", e.what()
                );
            }
        }
        co_return;
    }
    if (!error) {
        client->_slot = std::move(slot);
        client->_bound_object = id;
        client->_bound_offset = payload.offset;
        client->_bound_version = version_id;
        client->_size = size;
        client->_member = client->_server._gate->member(id, payload.offset);
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_SET_OBJECT, head.cid, error ? -error : 0, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_read(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameIOPayload payload
) {
    auto client = weak.lock();
    if (!client) {
        co_return;
    }
    auto target = client->_io_target();
    client.reset();

    IoBuffer data;
    size_t result = 0;
    int error = 0;
    try {
        if (!target.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        if (payload.len > (1ULL << 26)) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        data = IoBuffer(payload.len);
        result = co_await _execute_io(target, head.cmd, payload, data.data());
    } catch (const std::system_error& e) {
        error = e.code().value();
    }
    if (error) {
        rawstd_warning("%s\n", strerror(error));
    }
    size_t reply_len = error ? 0 : result;

    client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_READ, head.cid,
            error ? -error : static_cast<int32_t>(result),
            error ? 0 : rawstd_hash_scalar(data.data(), reply_len), data.data(),
            reply_len
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

Client::IoBuffer::IoBuffer(size_t n) :
    ptr(nullptr),
    size(n),
    capacity(IoBufferPool::round_capacity(n)) {
    if (capacity > 0) {
        ptr = io_buffer_pool().acquire(capacity);
    }
}

Client::IoBuffer::~IoBuffer() {
    if (ptr != nullptr) {
        io_buffer_pool().release(ptr, capacity);
    }
}

Client::IoBuffer::IoBuffer(IoBuffer&& other) noexcept :
    ptr(other.ptr),
    size(other.size),
    capacity(other.capacity) {
    other.ptr = nullptr;
    other.size = 0;
    other.capacity = 0;
}

Client::IoBuffer& Client::IoBuffer::operator=(IoBuffer&& other) noexcept {
    if (this != &other) {
        if (ptr != nullptr) {
            io_buffer_pool().release(ptr, capacity);
        }
        ptr = other.ptr;
        size = other.size;
        capacity = other.capacity;
        other.ptr = nullptr;
        other.size = 0;
        other.capacity = 0;
    }
    return *this;
}

rawstd::DetachedTask Client::_write(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameIOPayload payload, IoBuffer data
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }

    auto target = client->_io_target();
    client.reset();

    size_t result = 0;
    int error = 0;
    uint64_t hash = 0;
    try {
        if (!target.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        hash = rawstd_hash_scalar(data.data(), data.length());
        if (hash != payload.hash) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADMSG);
        }
        result = co_await _execute_io(target, head.cmd, payload, data.data());
    } catch (const std::system_error& e) {
        error = e.code().value();
        rawstd_warning("WRITE: %s\n", strerror(error));
    }
    client = weak.lock();
    if (!client) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_WRITE, head.cid,
            error ? -error : static_cast<int32_t>(result), error ? 0 : hash
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_flush(
    std::weak_ptr<Client> weak, RawstorFrameHead head, uint64_t epoch
) {
    std::shared_ptr<rawstor::Slot> slot;
    {
        std::shared_ptr<Client> client = weak.lock();
        if (client == nullptr) {
            co_return;
        }
        if (client->_slot == nullptr) {
            bool send_failed = false;
            try {
                co_await client->_send_response(
                    RAWSTOR_CMD_FLUSH, head.cid, -EBADF, 0
                );
            } catch (const std::exception& e) {
                rawstd_error("%s\n", e.what());
                send_failed = true;
            }
            if (send_failed) {
                co_await client->_server.del_client(client->_fd);
            }
            co_return;
        }
        slot = client->_slot;
    }

    int error = 0;
    try {
        if (slot == nullptr) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        co_await slot->flush(epoch);
    } catch (const std::system_error& e) {
        error = e.code().value();
    }
    if (error) {
        rawstd_warning("%s\n", strerror(error));
    }

    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_FLUSH, head.cid, error ? -error : 0, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_discard(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameIOPayload payload
) {
    std::shared_ptr<rawstor::Slot> slot;
    uint64_t capacity = 0;
    GateRef gate_ref;
    {
        std::shared_ptr<Client> client = weak.lock();
        if (client == nullptr) {
            co_return;
        }
        if (client->_slot == nullptr) {
            bool send_failed = false;
            try {
                co_await client->_send_response(
                    RAWSTOR_CMD_DISCARD, head.cid, -EBADF, 0
                );
            } catch (const std::exception& e) {
                rawstd_error("%s\n", e.what());
                send_failed = true;
            }
            if (send_failed) {
                co_await client->_server.del_client(client->_fd);
            }
            co_return;
        }
        slot = client->_slot;
        capacity = client->_size;
        gate_ref = client->_gate_ref();
    }

    size_t result = 0;
    int error = 0;
    try {
        if (slot == nullptr) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        check_copy_range(payload.offset, payload.len, capacity);
        FreezeAdmission admission;
        if (!admission.try_enter(*gate_ref.member)) {
            co_await admission.wait(*gate_ref.member, *gate_ref.queue);
        }
        result =
            co_await slot->discard(payload.len, payload.offset, payload.epoch);
    } catch (const std::system_error& e) {
        error = e.code().value();
    }
    if (error) {
        rawstd_warning("%s\n", strerror(error));
    }

    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_DISCARD, head.cid,
            error ? -error : static_cast<int32_t>(result), 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_write_zeroes(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameIOPayload payload
) {
    std::shared_ptr<rawstor::Slot> slot;
    uint64_t capacity = 0;
    GateRef gate_ref;
    {
        std::shared_ptr<Client> client = weak.lock();
        if (client == nullptr) {
            co_return;
        }
        if (client->_slot == nullptr) {
            bool send_failed = false;
            try {
                co_await client->_send_response(
                    RAWSTOR_CMD_WRITE_ZEROES, head.cid, -EBADF, 0
                );
            } catch (const std::exception& e) {
                rawstd_error("%s\n", e.what());
                send_failed = true;
            }
            if (send_failed) {
                co_await client->_server.del_client(client->_fd);
            }
            co_return;
        }
        slot = client->_slot;
        capacity = client->_size;
        gate_ref = client->_gate_ref();
    }

    bool unmap = (payload.flags & RAWSTOR_FLAG_UNMAP) != 0;
    bool sync = (payload.flags & RAWSTOR_FLAG_SYNC) != 0;

    size_t result = 0;
    int error = 0;
    try {
        if (slot == nullptr) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        check_copy_range(payload.offset, payload.len, capacity);
        FreezeAdmission admission;
        if (!admission.try_enter(*gate_ref.member)) {
            co_await admission.wait(*gate_ref.member, *gate_ref.queue);
        }
        if ((payload.flags & RAWSTOR_FLAG_RESYNC) != 0) {
            result = co_await slot->resync_write_zeroes(
                payload.len, payload.offset, unmap, sync, payload.epoch
            );
        } else {
            result = co_await slot->write_zeroes(
                payload.len, payload.offset, unmap, sync, payload.epoch
            );
        }
    } catch (const std::system_error& e) {
        error = e.code().value();
    }
    if (error) {
        rawstd_warning("%s\n", strerror(error));
    }

    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            RAWSTOR_CMD_WRITE_ZEROES, head.cid,
            error ? -error : static_cast<int32_t>(result), 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::Task<void> Client::_send_response(
    const RawstorCommandType& type, uint16_t cid, int32_t result, uint64_t hash
) {
    RawstorFrameResponse response{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = type,
                .cid = cid,
            },
        .body = {
            .hash = hash,
            .res = result,
        },
    };

    size_t sent = co_await _transport->send(
        &response, sizeof(response), RAWSTD_MSG_NOSIGNAL
    );
    int error = validate_result(_fd, sizeof(response), sent);
    if (error) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
}

rawstd::Task<void> Client::_send_response(
    const RawstorCommandType& type, uint16_t cid, int32_t result, uint64_t hash,
    const void* data, size_t size
) {
    RawstorFrameResponse response{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = type,
                .cid = cid,
            },
        .body = {
            .hash = hash,
            .res = result,
        },
    };

    iovec iov[2] = {
        {
            .iov_base = &response,
            .iov_len = sizeof(response),
        },
        {
            .iov_base = const_cast<void*>(data),
            .iov_len = size,
        },
    };

    msghdr msg{
        .msg_name = nullptr,
        .msg_namelen = 0,
        .msg_iov = iov,
        .msg_iovlen = static_cast<decltype(msghdr::msg_iovlen)>(size ? 2 : 1),
        .msg_control = nullptr,
        .msg_controllen = 0,
        .msg_flags = 0,
    };

    size_t sent = co_await _transport->sendmsg(&msg, RAWSTD_MSG_NOSIGNAL);
    int error = validate_result(_fd, sizeof(response) + size, sent);
    if (error) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
}

rawstd::Task<void> Client::_send_response(
    const RawstorCommandType& type, uint16_t cid, int32_t result, uint64_t hash,
    const std::vector<unsigned char>& data
) {
    co_await _send_response(type, cid, result, hash, data.data(), data.size());
}

rawstd::DetachedTask Client::_ec_write(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameEcIOPayload payload, IoBuffer data
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    auto target = client->_io_target();
    client.reset();

    size_t result = 0;
    int error = 0;
    uint64_t hash = 0;
    const bool swap_delta = (head.cmd == RAWSTOR_CMD_EC_WRITE) &&
                            ((payload.flags & RAWSTOR_EC_FLAG_SWAP_DELTA) != 0);
    IoBuffer delta_buf(swap_delta ? payload.len : 0);
    try {
        if (!target.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        FreezeAdmission admission;
        if (!admission.try_enter(*target.gate.member)) {
            co_await admission.wait(*target.gate.member, *target.gate.queue);
        }
        const bool is_zero = (head.cmd == RAWSTOR_CMD_EC_WRITE) &&
                             ((payload.flags & RAWSTOR_EC_FLAG_ZERO) != 0);
        if (!is_zero && data.length() > 0) {
            hash = rawstd_hash_scalar(data.data(), data.length());
            if (hash != payload.hash) {
                RAWSTD_THROW_SYSTEM_ERROR(EBADMSG);
            }
        }
        const bool sync = (payload.flags & RAWSTOR_FLAG_SYNC) != 0;
        if (head.cmd == RAWSTOR_CMD_EC_WRITE) {
            result = co_await target.slot->ec_write(
                is_zero ? nullptr : data.data(), payload.len, payload.offset,
                payload.epoch, payload.seq, payload.write_set,
                payload.trimmed_seq, payload.boot_id, sync, is_zero,
                swap_delta ? delta_buf.data() : nullptr
            );
            if (swap_delta && result > 0) {
                hash = rawstd_hash_scalar(delta_buf.data(), result);
            }
        } else {
            result = co_await target.slot->ec_write_xor(
                data.data(), payload.len, payload.offset, payload.epoch,
                payload.seq, payload.write_set, payload.trimmed_seq,
                payload.boot_id, sync
            );
        }
    } catch (const std::system_error& e) {
        error = e.code().value();
        rawstd_warning("EC_WRITE: %s\n", strerror(error));
    }
    client = weak.lock();
    if (!client) {
        co_return;
    }
    bool send_failed = false;
    try {
        if (!error && swap_delta && result > 0) {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(result), hash,
                delta_buf.data(), result
            );
        } else {
            co_await client->_send_response(
                head.cmd, head.cid,
                error ? -error : static_cast<int32_t>(result), error ? 0 : hash
            );
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_ec_undo_query(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameEcControlPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    auto target = client->_io_target();
    client.reset();

    int error = 0;
    std::vector<unsigned char> body;
    try {
        if (!target.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        auto rep = co_await target.slot->ec_undo_query(payload.epoch);
        RawstorFrameEcUndoHeader hdr{
            .boot_id = rep.boot_id,
            .trimmed_seq = rep.trimmed_seq,
            .fenced_epoch = rep.fenced_epoch,
            .entry_count = static_cast<uint32_t>(rep.entries.size()),
        };
        body.resize(
            sizeof(hdr) + rep.entries.size() * sizeof(RawstorFrameEcUndoEntry)
        );
        memcpy(body.data(), &hdr, sizeof(hdr));
        for (size_t i = 0; i < rep.entries.size(); ++i) {
            const auto& e = rep.entries[i];
            RawstorFrameEcUndoEntry wire{
                .seq = e.seq,
                .epoch = e.epoch,
                .write_set = e.write_set,
                .lba_au = e.lba_au,
                .len_aus = e.len_aus,
                .flags =
                    static_cast<uint8_t>(e.zero ? RAWSTOR_EC_FLAG_ZERO : 0),
                .reserved = 0,
            };
            memcpy(
                body.data() + sizeof(hdr) + i * sizeof(wire), &wire,
                sizeof(wire)
            );
        }
    } catch (const std::system_error& e) {
        error = e.code().value();
        rawstd_warning("EC_UNDO_QUERY: %s\n", strerror(error));
    }
    client = weak.lock();
    if (!client) {
        co_return;
    }
    bool send_failed = false;
    try {
        if (error) {
            co_await client->_send_response(head.cmd, head.cid, -error, 0);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(body.size()), 0, body
            );
        }
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

rawstd::DetachedTask Client::_ec_rollback(
    std::weak_ptr<Client> weak, RawstorFrameHead head,
    RawstorFrameEcControlPayload payload
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    auto target = client->_io_target();
    client.reset();

    int error = 0;
    try {
        if (!target.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(EBADF);
        }
        FreezeAdmission admission;
        if (!admission.try_enter(*target.gate.member)) {
            co_await admission.wait(*target.gate.member, *target.gate.queue);
        }
        co_await target.slot->ec_rollback(
            payload.epoch, payload.seq, payload.trimmed_seq,
            (payload.flags & RAWSTOR_FLAG_SYNC) != 0
        );
    } catch (const std::system_error& e) {
        error = e.code().value();
        rawstd_warning("EC_ROLLBACK: %s\n", strerror(error));
    }
    client = weak.lock();
    if (!client) {
        co_return;
    }
    bool send_failed = false;
    try {
        co_await client->_send_response(
            head.cmd, head.cid, error ? -error : 0, 0
        );
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        send_failed = true;
    }
    if (send_failed) {
        co_await client->_server.del_client(client->_fd);
    }
}

} // namespace ostserver
} // namespace rawstor
