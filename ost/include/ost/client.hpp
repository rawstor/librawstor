#ifndef RAWSTOR_OSTSERVER_CLIENT_HPP
#define RAWSTOR_OSTSERVER_CLIENT_HPP

#include "config.h"

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/rawio.h>

#ifdef RAWSTOR_WITH_RDMA
#include <rawrdma/provider.hpp>
#endif

#include <ost/freeze_gate.hpp>

#include <rawio/queue.hpp>

#include <rawtls/authorization.hpp>
#include <rawtls/transport.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <cstdint>
#include <memory>
#include <vector>

namespace rawstor {

class Slot;

namespace ostserver {

class Server;

class Client final : public std::enable_shared_from_this<Client> {
    friend class Server;

private:
    struct Private {
        explicit Private() = default;
    };

    RawIOQueue* _queue;
    Server& _server;
    int _fd;
    // The connection's bytes, plain or through TLS.
    std::unique_ptr<rawtls::Transport> _transport;
    // Set by HANDSHAKE, the first request: nothing is served before it.
    bool _handshaken = false;
#ifdef RAWSTOR_WITH_RDMA
    bool _rdma_negotiated = false;
    std::shared_ptr<rawrdma::Server> _rdma;
#endif
    rawtls::Authorization _authorization;
    RawstdUUID _bound_object{};
    RawstdUUID _bound_version{};
    uint64_t _bound_offset = 0;
    uint64_t _owner_generation = 0;
    std::shared_ptr<Slot> _slot;
    uint64_t _size = 0;
    // The write barrier of the chunk member `_slot` is bound to, looked up
    // once when it is bound so that a write does not have to.
    FreezeGate::MemberRef _member;

    // What a write needs to pass the write barrier of this client's member.
    struct GateRef {
        FreezeGate::MemberRef member;
        rawio::Queue* queue = nullptr;
    };
    GateRef _gate_ref() const;

    struct IoTarget {
        std::shared_ptr<Slot> slot;
        uint64_t size;
        GateRef gate;
    };
    IoTarget _io_target() const;
    static rawstd::Task<size_t> _execute_io(
        const IoTarget& target, RawstorCommandType cmd,
        RawstorFrameIOPayload io, void* data,
        std::function<bool()> cancelled = {}
    );

    rawstd::Task<int> _authorize(
        RawstorCommandType command, const uint8_t* object, uint64_t offset,
        const uint8_t* version, uint64_t flags = 0
    );
    rawstd::Task<int> _authorize_io(RawstorCommandType command, uint8_t flags);

    // Drives this Client's whole request-dispatch lifetime: registers the
    // multishot recv, then loops co_awaiting one length-prefixed frame at
    // a time (head, then a command-dependent body, then -- for WRITE --
    // the payload), dispatching each to the matching _list()/_read()/...
    // fire-and-forget launcher as soon as it's fully read, exactly like
    // the old synchronous _recv_head()/_recv_body()/_recv_data() state
    // machine did, but as ordinary sequential coroutine code instead of a
    // C-callback-driven one. `queue`/`fd` are taken explicitly (Client::
    // create() already has them on hand) rather than through a `weak.
    // lock()` at the top, so registration doesn't need a live Client at
    // all -- only actually reaching into one, via `weak`, once dispatch
    // begins. See the .cpp for why this can't just be a coroutine-local
    // recv stream the way ost/src/ost_backend.cpp's rawio::RecvStream is.
    static rawstd::DetachedTask _recv_pump(std::weak_ptr<Client> weak, int fd);

    // Every _*() below is `static` (no implicit `this`) and takes a
    // `weak_ptr<Client>` explicitly: each is a coroutine that may co_await
    // across a suspension the Client itself might not survive (e.g. the
    // peer disconnects and something else tears the client down while an
    // object close/open/I-O op this coroutine started is still in flight),
    // so nothing here may touch a Client through anything but a freshly
    // re-`lock()`-ed shared_ptr, immediately before use, never a captured
    // one held across a `co_await`. `static` makes that discipline the
    // only way to reach a Client at all, rather than relying on nobody
    // reaching for an implicit `this` by mistake.
    //
    // Each returns rawstd::DetachedTask (a fire-and-forget launch, not
    // something a caller holds/awaits) -- every call site must call
    // rawstd::DetachedTask::rethrow_if_pending() immediately after, per its
    // documentation.
    //
    // Closes `client->_slot` (if any) before the rest of a `_*()` runs --
    // shared by _list()/_allocate()/_set_object(). Returns the still-live
    // Client to continue with, or nullptr if the caller should co_return
    // immediately (either the Client was already gone, or the close failed
    // and this already tore the client down via Server::del_client(),
    // matching how a thrown exception elsewhere in the recv dispatch loop
    // is handled by _recv_pump()'s own catch blocks -- there's no such
    // enclosing catch by the time an async close's completion resumes
    // this, so it's handled directly instead).
    static rawstd::Task<std::shared_ptr<Client>>
    _close_current_slot(std::weak_ptr<Client> weak);

    static rawstd::DetachedTask _handshake(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameHandshakePayload payload
    );
#ifdef RAWSTOR_WITH_RDMA
    static rawstd::DetachedTask _rdma_connect(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameRdmaConnectPayload payload
    );
    static rawstd::Task<size_t>
    _rdma_io(std::weak_ptr<Client> weak, const RawstorFrameIO& req, void* data);
    void _release_rdma() noexcept;
#endif
    static rawstd::DetachedTask _list(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameListPayload payload
    );
    static rawstd::DetachedTask _allocate(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameAllocatePayload payload
    );
    // `payload.version_id` nil for the live version, non-nil for one
    // previously created (protocol.h's own doc comment on RELEASE).
    static rawstd::DetachedTask _release(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    // The account in `payload.version_id` becomes the owner of the member.
    static rawstd::DetachedTask _set_owner(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    static rawstd::DetachedTask _commit_version(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    static rawstd::DetachedTask _create_version(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    static rawstd::DetachedTask _freeze_thaw(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    static rawstd::DetachedTask _meta(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    static rawstd::DetachedTask _list_versions(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameBasicPayload payload
    );
    static rawstd::DetachedTask
    _info(std::weak_ptr<Client> weak, RawstorFrameHead head);
    static rawstd::DetachedTask _set_object(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameSetObjectPayload payload
    );
    // 4 KiB-aligned uninitialized I/O buffer backed by an internal pool to
    // avoid per-request zero-fill and mmap/munmap page faults on large I/O.
    struct IoBuffer {
        unsigned char* ptr = nullptr;
        size_t size = 0;
        size_t capacity = 0;

        IoBuffer() = default;
        explicit IoBuffer(size_t n);
        ~IoBuffer();
        IoBuffer(const IoBuffer&) = delete;
        IoBuffer& operator=(const IoBuffer&) = delete;
        IoBuffer(IoBuffer&& other) noexcept;
        IoBuffer& operator=(IoBuffer&& other) noexcept;

        unsigned char* data() noexcept { return ptr; }
        const unsigned char* data() const noexcept { return ptr; }
        size_t length() const noexcept { return size; }
    };

    static rawstd::DetachedTask _read(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameIOPayload payload
    );
    static rawstd::DetachedTask _write(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameIOPayload payload, IoBuffer data
    );
    static rawstd::DetachedTask _discard(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameIOPayload payload
    );
    static rawstd::DetachedTask _write_zeroes(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameIOPayload payload
    );
    static rawstd::DetachedTask
    _flush(std::weak_ptr<Client> weak, RawstorFrameHead head, uint64_t epoch);
    static rawstd::DetachedTask _ec_write(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameEcIOPayload payload, IoBuffer data
    );
    static rawstd::DetachedTask _ec_undo_query(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameEcControlPayload payload
    );
    static rawstd::DetachedTask _ec_rollback(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameEcControlPayload payload
    );
    // The session's clean departure: closes the object it set cleanly.
    static rawstd::DetachedTask
    _leave(std::weak_ptr<Client> weak, RawstorFrameHead head);
    // SYNC_PREPARE/SYNC_ACCEPT on the copy this server is.
    static rawstd::DetachedTask _sync(
        std::weak_ptr<Client> weak, RawstorFrameHead head,
        RawstorFrameSyncProposePayload payload
    );
    // Sends a response frame and awaits its actual completion (not just
    // submission) -- unlike every other rawio_*() bridge in the .cpp,
    // there's no separate fire-and-forget IOCallback anymore: a failure
    // here (submission *or* completion) throws uniformly, for the caller
    // (always one of the _*()s above) to tear the client down via
    // Server::del_client(), the same way it already handles any other
    // failure.
    rawstd::Task<void> _send_response(
        const RawstorCommandType& type, uint16_t cid, int32_t result,
        uint64_t hash
    );
    rawstd::Task<void> _send_response(
        const RawstorCommandType& type, uint16_t cid, int32_t result,
        uint64_t hash, const void* data, size_t size
    );
    rawstd::Task<void> _send_response(
        const RawstorCommandType& type, uint16_t cid, int32_t result,
        uint64_t hash, const std::vector<unsigned char>& data
    );

public:
    // `transport` is the connection on `fd`, after any TLS handshake.
    static rawstd::Task<std::shared_ptr<Client>> create(
        RawIOQueue* queue, Server& server, int fd,
        std::unique_ptr<rawtls::Transport> transport
    );

    Client(
        Private, RawIOQueue* queue, Server& server, int fd,
        std::unique_ptr<rawtls::Transport> transport
    );
    Client(const Client&) = delete;
    Client(Client&&) = delete;
    ~Client() noexcept;

    Client& operator=(const Client&) = delete;
    Client& operator=(Client&&) = delete;

    // Asynchronously closes this client's open object (if any), then its
    // connection fd, cancelling the still-armed recv registration first.
    // Never throws -- every failure along the way is logged and otherwise
    // ignored, same as ~Client()'s own (synchronous) cleanup. Not required
    // before destruction: ~Client() falls back to the same cleanup,
    // for whichever of _slot/_fd this didn't
    // already get to (each is cleared here as it's closed, so the two
    // never redo each other's work).
    rawstd::Task<void> close();
};

} // namespace ostserver
} // namespace rawstor

#endif // RAWSTOR_OSTSERVER_CLIENT_HPP
