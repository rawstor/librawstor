#include "wire_backend.hpp"
#include "wire_backend_op.hpp"

#include "opts.h"
#include "telemetry.hpp"
#include "tls.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawio/stream.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>
#include <rawstd/socket.h>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/protocol.h>

#include <arpa/inet.h>

#include <sys/socket.h>

#include <algorithm>
#include <exception>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

#include <cassert>
#include <cerrno>
#include <cinttypes>
#include <cstddef>
#include <cstdlib>
#include <cstring>

namespace {

const unsigned int default_ost_port = 7777;
const unsigned int default_mds_port = 7776;

unsigned int location_port(const rawstd::URI& location) {
    if (location.port() != 0) {
        return location.port();
    }
    return location.scheme() == "mds" ? default_mds_port : default_ost_port;
}

} // namespace

namespace rawstor {
namespace wire {

// SYNC_PREPARE/SYNC_ACCEPT: the request as built by the caller, the reply
// a fixed-size RawstorFrameSyncReplyPayload whether the member agreed or
// not.
class BackendOpSync final : public BackendOp {
private:
    RawstorFrameSyncPropose _request;
    RawstorFrameSyncReplyPayload _reply;

public:
    BackendOpSync(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const RawstorFrameSyncPropose& request, const char* op_name,
        const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, op_name, 0, 0),
        _request(request),
        _reply{} {
        _request.head.cid = cid;
    }

    const void* request_data() const noexcept { return &_request; }

    size_t request_size() const noexcept override { return sizeof(_request); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }
        if (!error) {
            error = validate_cmd(response->head.cmd, _request.head.cmd);
        }
        if (!error && response->body.res > 0) {
            // A body of any other size leaves the stream's next frame
            // boundary unknown: fail every op on this backend instead.
            if (static_cast<size_t>(response->body.res) != sizeof(_reply)) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            return sizeof(_reply);
        }
        if (!error) {
            error = EPROTO;
        }
        _dispatch(0, error);
        return 0;
    }

    void response_body_cb(
        const iovec* iov, unsigned int niov, size_t result
    ) override {
        rawstd_iovec_to_buf(iov, niov, 0, &_reply, result);
        _dispatch(result, 0);
    }

    const RawstorFrameSyncReplyPayload& reply() const noexcept {
        return _reply;
    }
};

// ALLOCATE's request carries the object's own size and its caller's
// mirrors intent as a RawstorFrameAllocatePayload (not just object_id/
// offset/val like BackendOpBasic below), so it needs its own request shape
// -- the response is otherwise the same no-payload acknowledgement as
// BackendOpFlush above.
class BackendOpAllocate final : public BackendOp {
private:
    RawstorFrameAllocate _request;

public:
    BackendOpAllocate(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const RawstdUUID& id, uint64_t chunk_offset,
        const RawstorObjectSpec& sp, RawstorMemberRole member_role,
        const RawstdUUID& owner, const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, "create", 0, 0),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_ALLOCATE,
                    .cid = cid,
                },
            .payload = {},
        }) {
        _request.payload.chunk_offset = chunk_offset;
        if (int error = rawstor_frame_allocate_encode(
                &_request.payload, &sp, member_role
            )) {
            RAWSTD_THROW_SYSTEM_ERROR(error);
        }
        memcpy(
            _request.payload.account_id, owner.bytes,
            sizeof(_request.payload.account_id)
        );
        memcpy(
            _request.payload.object_id, id.bytes,
            sizeof(_request.payload.object_id)
        );
    }

    const void* request_data() const noexcept { return &_request; }

    size_t request_size() const noexcept override { return sizeof(_request); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_ALLOCATE);
        }

        _dispatch(0, error);

        // A create response never carries a body, regardless of error.
        return 0;
    }
};

// The cid-dispatched counterpart of BackendOpRead/BackendOpWrite/
// BackendOpFlush above, for the RawstorFrameBasic-shaped commands
// (remove/meta/info/create_version) -- these
// carry no hash and have either no response body or a body of some
// number of T's, per response.body.res. Routed through the same
// _recv_pump demultiplex mechanism as every other op, now that the pump
// starts in Backend::_wire_connect() instead of after the first request
// round-trips. `val`/`version_id` are never both meaningful for the
// same command (protocol.h's own doc comment on
// RawstorFrameBasicPayload) but both live in this one op regardless,
// so every such command shares one request path rather than two nearly
// identical ones.
template <typename T = char>
class BackendOpBasic final : public BackendOp {
private:
    RawstorCommandType _cmd;
    RawstorFrameBasic _request;
    size_t _max_response_size;
    std::vector<T> _response_data;

public:
    BackendOpBasic(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        RawstorCommandType cmd, const char* op_name, const RawstdUUID& id,
        uint64_t offset, uint64_t val, const RawstdUUID& version_id,
        size_t max_response_size, const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, op_name, 0, 0),
        _cmd(cmd),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = cmd,
                    .cid = cid,
                },
            .payload =
                {
                    .object_id = {},
                    .offset = offset,
                    .version_id = {},
                    .val = val,
                },
        }),
        _max_response_size(max_response_size) {
        memcpy(
            _request.payload.object_id, id.bytes,
            sizeof(_request.payload.object_id)
        );
        memcpy(
            _request.payload.version_id, version_id.bytes,
            sizeof(_request.payload.version_id)
        );
    }

    const void* request_data() const noexcept { return &_request; }

    size_t request_size() const noexcept override { return sizeof(_request); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, _cmd);
        }

        if (!error && response->body.res > 0) {
            // A malformed body size means we can no longer trust where
            // the next frame starts either -- letting this throw (per
            // response_head_cb()'s documented contract) fails every op
            // still in flight on this backend instead of silently
            // desyncing the stream.
            if (response->body.res % sizeof(T) != 0 ||
                static_cast<size_t>(response->body.res) > _max_response_size) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            return static_cast<size_t>(response->body.res);
        }

        _dispatch(0, error);
        return 0;
    }

    void response_body_cb(
        const iovec* iov, unsigned int niov, size_t result
    ) override {
        _response_data.resize(result / sizeof(T));
        rawstd_iovec_to_buf(iov, niov, 0, _response_data.data(), result);
        _dispatch(result, 0);
    }

    std::vector<T> take_response_data() { return std::move(_response_data); }
};

class BackendOpExchange final : public BackendOp {
private:
    RawstorCommandType _cmd;
    std::vector<unsigned char> _request;
    size_t _max_size;
    std::vector<unsigned char> _response_data;

public:
    BackendOpExchange(
        const std::shared_ptr<Backend>& backend, uint16_t cid,
        const void* request, size_t size, RawstorCommandType cmd,
        size_t max_size, const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, "exchange", 0, 0),
        _cmd(cmd),
        _request(size),
        _max_size(max_size) {
        memcpy(_request.data(), request, size);
        RawstorFrameHead head;
        memcpy(&head, _request.data(), sizeof(head));
        head.cid = cid;
        memcpy(_request.data(), &head, sizeof(head));
    }
    const void* request_data() const noexcept { return _request.data(); }
    size_t request_size() const noexcept override { return _request.size(); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, _cmd);
        }

        if (!error && response->body.res > 0) {
            // A malformed body size means we can no longer trust where
            // the next frame starts either -- letting this throw (per
            // response_head_cb()'s documented contract) fails every op
            // still in flight on this backend instead of silently
            // desyncing the stream.
            if (static_cast<size_t>(response->body.res) > _max_size) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            return static_cast<size_t>(response->body.res);
        }

        _dispatch(0, error);
        return 0;
    }

    void response_body_cb(
        const iovec* iov, unsigned int niov, size_t result
    ) override {
        _response_data.resize(result);
        rawstd_iovec_to_buf(iov, niov, 0, _response_data.data(), result);
        _dispatch(result, 0);
    }

    std::vector<unsigned char> take_response_data() {
        return std::move(_response_data);
    }
};

// LIST's own request/response shape (RawstorFrameList/
// RawstorFrameListEntry, protocol.h's own doc comment on why it isn't
// just another BackendOpBasic<T>) -- otherwise the same terminal shape as
// BackendOpBasic<RawstorFrameListEntry> would have been.
class BackendOpList final : public BackendOp {
private:
    // The frame, then the location URI that limits the listing.
    std::vector<unsigned char> _request;
    std::vector<RawstorFrameListEntry> _response_data;

public:
    BackendOpList(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const RawstdUUID& token, unsigned int limit,
        const std::optional<RawstdUUID>& account, const std::string& held_by,
        const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, "list", 0, 0) {
        if (held_by.size() > UINT16_MAX) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        RawstorFrameList request = {
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_LIST,
                    .cid = cid,
                },
            .payload = {
                .account_id = {},
                .token_id = {},
                .limit = limit,
                .held_by_len = static_cast<uint16_t>(held_by.size()),
                .scope = static_cast<uint8_t>(
                    account ? RAWSTOR_LIST_SCOPE_ACCOUNT
                            : RAWSTOR_LIST_SCOPE_ALL
                ),
                .reserved = 0,
            },
        };
        if (account) {
            memcpy(
                request.payload.account_id, account->bytes,
                sizeof(request.payload.account_id)
            );
        }
        memcpy(
            request.payload.token_id, token.bytes,
            sizeof(request.payload.token_id)
        );
        _request.resize(sizeof(request) + held_by.size());
        memcpy(_request.data(), &request, sizeof(request));
        memcpy(
            _request.data() + sizeof(request), held_by.data(), held_by.size()
        );
    }

    const void* request_data() const noexcept { return _request.data(); }

    size_t request_size() const noexcept override { return _request.size(); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_LIST);
        }

        if (!error && response->body.res > 0) {
            constexpr size_t max_list_response_bytes = 1ULL << 26;
            if (response->body.res % sizeof(RawstorFrameListEntry) != 0 ||
                static_cast<size_t>(response->body.res) >
                    max_list_response_bytes) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            return static_cast<size_t>(response->body.res);
        }

        _dispatch(0, error);
        return 0;
    }

    void response_body_cb(
        const iovec* iov, unsigned int niov, size_t result
    ) override {
        _response_data.resize(result / sizeof(RawstorFrameListEntry));
        rawstd_iovec_to_buf(iov, niov, 0, _response_data.data(), result);
        _dispatch(result, 0);
    }

    std::vector<RawstorFrameListEntry> take_response_data() {
        return std::move(_response_data);
    }
};

void Backend::_fail_in_flight(int error) {
#ifdef RAWSTOR_WITH_RDMA
    if (auto session = _rdma) {
        session->close(error);
    }
#endif
    if (_ops.empty()) {
        return;
    }

    // Every op still in _ops needs this, not just the ones whose
    // request has already finished sending: an op between _add_op() and
    // its own request_cb() firing is just as stranded by this backend
    // going away, and its pending send is not guaranteed to itself
    // complete with an error (e.g. if the socket is never explicitly
    // closed/cancelled once this backend is replaced) -- skipping it
    // here left it waiting forever. BackendOp guards against the
    // resulting double dispatch if that pending send does independently
    // complete afterwards.
    std::vector<std::shared_ptr<BackendOp>> ops;
    ops.reserve(_ops.size());
    for (const auto& i : _ops) {
        ops.push_back(i.second);
    }

    // response_head_cb()'s return value only matters to a caller steering
    // the *next* read off a live response -- irrelevant here, every op is
    // being force-failed, not fed a real response.
    for (const auto& i : ops) {
        i->response_head_cb(nullptr, error);
    }
}

BackendOp* Backend::_find_op(uint16_t cid) {
    auto it = _ops.find(cid);
    if (it == _ops.end()) {
        return nullptr;
    }

    return it->second.get();
}

void Backend::_add_op(const std::shared_ptr<BackendOp>& op) {
    if (!_receiving) {
        // _recv_pump has already exited (e.g. the connection died right
        // after a previous op's response, before this one was ever
        // issued -- _connect() itself and this op's own caller can both
        // legitimately run to completion in between, with nothing to
        // co_await in the meantime that would surface that death
        // earlier). Nobody will ever demultiplex a response for this op,
        // so fail it immediately instead of registering it into _ops,
        // where it would sit forever unanswered. The caller still goes
        // on to attempt its own send -- wasted but harmless, since
        // response_head_cb() below has already resolved this op and
        // request_cb()'s own _dispatch() call is a no-op past that
        // point.
        //
        // response_head_cb() below still runs this op through
        // BackendOp::_dispatch(), which unconditionally calls
        // _remove_op() -> telemetry::op_finished() -- so this op needs a
        // matching op_started() here despite never reaching _ops, or
        // in-flight goes negative for every op forced through this path.
        rawstor::telemetry::op_started();
        op->response_head_cb(nullptr, ECONNRESET);
        return;
    }
    _ops[op->cid()] = op;
    rawstor::telemetry::op_started();
}

void Backend::_remove_op(uint16_t cid) {
    _ops.erase(cid);
    rawstor::telemetry::op_finished();
}

Backend::Backend(
    Private p, rawio::Queue& queue, const rawstd::URI& location,
    [[maybe_unused]] bool try_rdma
) :
    rawstor::Backend(p, queue, location),
    _cid_counter(0),
#ifdef RAWSTOR_WITH_RDMA
    _try_rdma(try_rdma),
#endif
    _receiving(false),
    _ops(),
    _pump() {
}

} // namespace wire
} // namespace rawstor

namespace {

rawstd::Task<size_t> no_connection() {
    RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    co_return 0;
}

} // namespace

namespace rawstor {
namespace wire {

rawstd::Task<size_t>
Backend::_send(const void* buf, size_t size, unsigned int flags) {
    // Nothing is sent on a backend that is closing or whose receive pump has
    // stopped: no response would be read, and a send on the closed
    // descriptor of the former may never complete.
    if (_transport == nullptr || fd() == -1 || !_receiving) {
        return no_connection();
    }
    return _transport->send(buf, size, flags);
}

rawstd::Task<size_t> Backend::_sendmsg(const msghdr* msg, unsigned int flags) {
    if (_transport == nullptr || fd() == -1 || !_receiving) {
        return no_connection();
    }
    return _transport->sendmsg(msg, flags);
}

Backend::~Backend() {
    // Destroying the transport stops the receive stream, while everything
    // the pump touches is still here.
    _transport.reset();
}

} // namespace wire
} // namespace rawstor

namespace {

// Connects a new non-blocking socket to `servaddr`; closes it again and
// throws when the connection cannot be established.
rawstd::Task<int>
connect_socket(rawio::Queue& queue, const RawstdSocketAddress& servaddr) {
    int res;

    int fd = socket(servaddr.addr.ss_family, SOCK_STREAM, 0);
    if (fd == -1) {
        RAWSTD_THROW_ERRNO();
    }

    std::exception_ptr connect_error;
    try {
        // Also puts fd in non-blocking mode, which the async connect()
        // below relies on (the libc backend needs a non-blocking
        // ::connect() to return EINPROGRESS instead of blocking inline).
        rawio::Queue::setup_fd(fd);

        unsigned int so_sndtimeo = rawstor_opts_so_sndtimeo();
        if (so_sndtimeo != 0) {
            res = rawstd_socket_set_snd_timeout(fd, so_sndtimeo);
            if (res < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-res);
            }
        }

        unsigned int so_rcvtimeo = rawstor_opts_so_rcvtimeo();
        if (so_rcvtimeo != 0) {
            res = rawstd_socket_set_rcv_timeout(fd, so_rcvtimeo);
            if (res < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-res);
            }
        }

        unsigned int tcp_user_timeo = rawstor_opts_tcp_user_timeout();
        if (tcp_user_timeo != 0) {
            res = rawstd_socket_set_user_timeout(fd, tcp_user_timeo);
            if (res < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-res);
            }
        }

        co_await queue.connect(
            fd, reinterpret_cast<const sockaddr*>(&servaddr.addr), servaddr.len
        );
    } catch (...) {
        // co_await is not permitted inside a catch handler -- stash the
        // exception and rethrow it once out of the handler, below, after
        // the cleanup co_await.
        connect_error = std::current_exception();
    }

    if (connect_error) {
        // Best-effort: close() failing here must not replace
        // connect_error with one of its own.
        try {
            co_await queue.close(fd);
        } catch (...) {
        }
        rawstd_debug("fd %d: Closed\n", fd);
        std::rethrow_exception(connect_error);
    }

    co_return fd;
}

} // namespace

namespace rawstor {
namespace wire {

rawstd::Task<void> Backend::_wire_connect() {
    // Every failure below -- including a malformed location, which can't
    // be fixed by retrying but is otherwise indistinguishable here from a
    // transient one -- means "couldn't establish this backend"; all of
    // them surface as a plain std::system_error, which
    // Slot::_with_retry() reacts to by reconnecting and retrying
    // (see slot.cpp).
    if (!location().path().str().empty() && location().path().str() != "/") {
        rawstd_error("Empty path expected: %s\n", location().str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    std::string hostname = location().hostname();
    const size_t zone = hostname.find('%');
    if (zone != hostname.npos && hostname.find(':') < zone &&
        hostname.compare(zone, 3, "%25") == 0) {
        // getaddrinfo() expects the literal '%' before the IPv6 scope ID.
        hostname.erase(zone + 1, 2);
    }

    RawstdSocketAddress servaddrs[RAWSTD_SOCKET_MAX_ADDRESSES];
    int count = rawstd_socket_resolve(
        hostname.c_str(), location_port(location()), servaddrs,
        sizeof(servaddrs) / sizeof(servaddrs[0])
    );
    if (count < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-count);
    }

    // A name may resolve to several addresses, some of them unreachable;
    // the location is connected as soon as one of them accepts.
    int fd = -1;
    std::exception_ptr connect_error;
    for (int i = 0; i < count && fd == -1; ++i) {
        try {
            fd = co_await connect_socket(_queue, servaddrs[i]);
        } catch (...) {
            connect_error = std::current_exception();
        }
    }
    if (fd == -1) {
        std::rethrow_exception(connect_error);
    }

    set_fd(fd);

    // TLS, when configured, is settled before the first byte of the protocol.
    _transport = co_await tls::connect(
        _queue, fd, location().scheme(), location().host()
    );

    _start_receive_ring();

    co_await _wire_handshake();
}

// The first request of the connection: nothing else is served before it.
rawstd::Task<void> Backend::_wire_handshake() {
    uint64_t offered = RAWSTOR_FEATURES_SUPPORTED;
#ifdef RAWSTOR_WITH_RDMA
    if (location().scheme() == "ost" && _try_rdma && rawstor_opts_rdma() &&
        _transport->peer() && rawrdma::provider() != nullptr) {
        offered |= RAWSTOR_FEATURE_RDMA;
    }
#endif
    RawstorFrameHandshake request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_HANDSHAKE,
                .cid = 0,
            },
        .payload = {.features = offered},
    };
    // The handshake is the connection's own: the requests after it are
    // numbered from where the connection started.
    const uint16_t first_cid = _cid_counter;
    std::vector<unsigned char> response;
    try {
        response = co_await exchange(
            &request, sizeof(request), RAWSTOR_CMD_HANDSHAKE,
            sizeof(RawstorFrameHandshakePayload)
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    _cid_counter = first_cid;
    if (response.size() != sizeof(RawstorFrameHandshakePayload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    RawstorFrameHandshakePayload reply;
    memcpy(&reply, response.data(), sizeof(reply));
    // The server accepts a subset of what was offered.
    if (reply.features & ~offered) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    _features = reply.features;
}

#ifdef RAWSTOR_WITH_RDMA
rawstd::Task<void> Backend::_wire_rdma_connect() {
    if (!_try_rdma || !(_features & RAWSTOR_FEATURE_RDMA)) {
        co_return;
    }

    RawstorFrameRdmaConnect request{};
    request.head = {RAWSTOR_MAGIC, RAWSTOR_CMD_RDMA_CONNECT, 0};
    bool accepted = false;
    try {
        const rawrdma::Provider* provider = rawrdma::provider();
        if (provider == nullptr) {
            RAWSTD_THROW_SYSTEM_ERROR(ENODEV);
        }
        const char* name = rawstor_opts_rdma_device();
        auto session =
            provider->create_client(_queue, name ? name : "", [this] {
                _transport->check_credentials();
            });
        request.payload = session->local_params();
        auto reply = co_await exchange(
            &request, sizeof(request), request.head.cmd, sizeof(request.payload)
        );
        accepted = true;
        if (reply.size() != sizeof(request.payload) || !_receiving) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        RawstorFrameRdmaConnectPayload remote;
        std::memcpy(&remote, reply.data(), sizeof(remote));
        session->connect(remote);
        _rdma = std::move(session);
        rawstd_info("%s: RDMA data path active\n", str().c_str());
        co_return;
    } catch (const std::exception& error) {
        _try_rdma = false;
        rawstd_warning(
            "%s: RDMA upgrade failed (%s), using TCP\n", str().c_str(),
            error.what()
        );
    }

    if (accepted && _receiving) {
        request.payload = {};
        co_await exchange(&request, sizeof(request), request.head.cmd, 0);
    }
}

bool Backend::retry_rdma() const noexcept {
    return _try_rdma && (!_rdma || !_rdma->error());
}
#endif

void Backend::_start_receive_ring() {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('m', "%s\n", "multishot recv");
    // Short metadata responses need 32KiB. Data I/O and variable-sized
    // listings use 16 buffers of 32KiB (512KiB ring per connection).
    // _recv_pump() drains incrementally via next_some(), releasing ring slots
    // as data arrives so neither multi-MiB responses nor fragmented TCP
    // receives can exhaust the ring. A ring that runs out of buffers only
    // holds the server back. Every buffer of a ring ends up touched, so its
    // size is the ring memory a connection costs.
    rawio::RecvStream stream = _transport->recv_multishot(
        _large_receive_ring ? 1u << 15 : 4096, _large_receive_ring ? 16 : 8,
        sizeof(RawstorFrameResponse), 0
    );
    _receiving = true;
    _pump.begin();
    try {
        _recv_pump(
            std::static_pointer_cast<Backend>(shared_from_this()),
            std::move(stream), trace_event
        );
        rawstd::DetachedTask::rethrow_if_pending();
    } catch (...) {
        _pump.end();
        throw;
    }
}

rawstd::Task<void> Backend::_ensure_large_receive_ring() {
    co_await _receive_resize.settle();
    if (_large_receive_ring) {
        co_return;
    }
    // A backend closed in place has no connection to restart a ring on: the
    // request fails as on any dead connection, and its Slot reconnects.
    if (!_transport) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
    // Restart only at a frame boundary, before submitting the operation
    // that needs the larger ring. Other callers retry once their current
    // metadata operations have completed.
    if (!_ops.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
    }
    _receive_resize.begin();
    std::exception_ptr error;
    try {
        if (_receiving) {
            _transport->cancel_recv_multishot();
            _receiving = false;
        }
        co_await _pump.settle();
        _large_receive_ring = true;
        _start_receive_ring();
    } catch (...) {
        error = std::current_exception();
    }
    _receive_resize.end();
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> Backend::_wire_close() {
#ifdef RAWSTOR_WITH_RDMA
    // A closed backend still tells its replacement whether to offer RDMA, so
    // keep the answer before the session is failed and dropped below.
    _try_rdma = retry_rdma();
#endif

    // Anything still in _ops at this point was never told this backend
    // is going away otherwise. _recv_pump()'s own catch block below only
    // reaches _fail_in_flight() for a genuine framing/transport error it
    // detected itself; the _queue.cancel() a couple lines down resumes
    // that same pump with ECANCELED instead, which it treats as "nothing
    // left to clean up" and returns without touching _ops -- true when
    // close() is called once every op has already finished, but not when
    // a *sibling* op's own failure is what triggered this close() (e.g.
    // via Slot::_reconnect(), reacting to any
    // std::system_error one op's own Slot::_with_retry() caught --
    // a dropped connection, but just as easily a well-formed error
    // response for one op on an otherwise perfectly healthy connection,
    // which _recv_pump has no way to notice on its own since nothing
    // about the wire ever looked wrong): this backend's other, already-
    // sent ops are still sitting in _ops purely waiting on a response
    // that will now never come. Fail them now instead of leaving their
    // coroutines suspended forever; a no-op if _ops is already empty
    // (the common case).
    _fail_in_flight(ECONNABORTED);

#ifdef RAWSTOR_WITH_RDMA
    _rdma.reset();
#endif

    if (_receiving) {
        _transport->cancel_recv_multishot();
        _receiving = false;
    }
    // The cancel above is only a request; the pump returns only once it sees
    // its registration's own final ECANCELED completion. Waiting for it here
    // means nothing of this connection is left suspended on the queue once
    // close() returns -- a caller free to destroy the queue right after
    // would otherwise leave the pump's frame and its buffer ring behind for
    // good. Returns at once if the pump already stopped on its own.
    co_await _pump.settle();

    int f = fd();
    if (f != -1) {
        set_fd(-1);
        // _fail_in_flight() above only pre-resolves each op's eventual
        // `co_await *op` (the response half) -- it does nothing for an
        // op whose coroutine hasn't reached that yet because it's still
        // suspended earlier, in its own co_await _queue.sendmsg()/send()
        // (registered into _ops via _add_op(), but its request hasn't
        // finished sending). Queue::close() below is a plain
        // IORING_OP_CLOSE with no cancel-first step of its own (unlike
        // ~Queue()'s io_uring_register_sync_cancel() sweep at shutdown),
        // so without this, that still-pending send's own completion can
        // go undelivered forever once the fd is closed out from under
        // it -- its coroutine left suspended with nothing left to ever
        // resume it. Cancel everything else still outstanding on this fd
        // first; a no-op (ENOENT) in the common case where there's
        // nothing left in flight by now.
        co_await _queue.cancel(f);
        co_await _queue.close(f);
    }
    _transport.reset();
}

template <typename T>
rawstd::Task<std::vector<T>> Backend::_basic_request(
    RawstorCommandType cmd, const char* op_name, const RawstdUUID& id,
    uint64_t offset, uint64_t val, const RawstdUUID& version_id,
    size_t max_response_size
) {
    if (cmd == RAWSTOR_CMD_LIST_VERSIONS) {
        co_await _ensure_large_receive_ring();
    }
    co_await _receive_resize.settle();
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('s', "%s\n", op_name);

    std::shared_ptr<BackendOpBasic<T>> op = std::make_shared<BackendOpBasic<T>>(
        std::static_pointer_cast<Backend>(shared_from_this()), _cid_counter++,
        cmd, op_name, id, offset, val, version_id, max_response_size,
        trace_event
    );
    _add_op(op);

    try {
        size_t result = co_await _send(
            op->request_data(), op->request_size(), RAWSTD_MSG_NOSIGNAL
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "%zu of %zu\n", result, op->request_size()
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }

    co_await *op;
    co_return op->take_response_data();
}

rawstd::Task<std::vector<unsigned char>> Backend::exchange(
    const void* request, size_t size, RawstorCommandType cmd, size_t max_size
) {
    if (size < sizeof(RawstorFrameHead)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (max_size > 8 * 4096) {
        co_await _ensure_large_receive_ring();
    }
    co_await _receive_resize.settle();
    auto trace_event = RAWSTD_TRACE_EVENT('s', "%s\n", "exchange");
    auto op = std::make_shared<BackendOpExchange>(
        std::static_pointer_cast<Backend>(shared_from_this()), _cid_counter++,
        request, size, cmd, max_size, trace_event
    );
    _add_op(op);
    try {
        size_t result = co_await _send(
            op->request_data(), op->request_size(), RAWSTD_MSG_NOSIGNAL
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }
    co_await *op;
    co_return op->take_response_data();
}

rawstd::Task<void> Backend::_wire_list_chunks(
    RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
    RawstdUUID& token, std::optional<RawstdUUID> account, RawstdUUID version_id,
    std::string held_by
) {
    co_await _ensure_large_receive_ring();

    // LIST only ever lists live objects (RawstorFrameListEntry's own doc
    // comment, protocol.h). A version's own chunks are only ever asked
    // for of an mds:// target, whose own layout answers it instead.
    if (!rawstd_uuid_is_nil(&version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }

    RawstdUUID input_token = token;
    chunks.clear();

    // Filtered by a non-nil `id` (Backend::_wire_list_chunks()'s own doc
    // comment) without a wire command of its own: LIST resumes strictly
    // after its token in rawstd_uuid_cmp()'s own bytewise order, so a
    // one-id page whose token is one less than `id` (its 16 bytes read as
    // one big-endian number) can only start with `id` itself, if the far
    // end holds it at all -- any other id it returns is dropped below.
    // A nil `id` never gets here, so it always has a predecessor.
    bool filtered = !rawstd_uuid_is_nil(&id);
    if (filtered && !held_by.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (filtered) {
        input_token = id;
        for (size_t i = sizeof(input_token.bytes); i-- > 0;) {
            if (input_token.bytes[i]-- != 0) {
                break;
            }
        }
        limit = 1;
    }

    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('l', "fd = %d\n", fd());

    std::shared_ptr<BackendOpList> op = std::make_shared<BackendOpList>(
        std::static_pointer_cast<Backend>(shared_from_this()), _cid_counter++,
        input_token, limit, account, held_by, trace_event
    );
    _add_op(op);

    try {
        size_t result = co_await _send(
            op->request_data(), op->request_size(), RAWSTD_MSG_NOSIGNAL
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "%zu of %zu\n", result, op->request_size()
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }

    std::vector<RawstorFrameListEntry> entries;
    try {
        co_await *op;
        entries = op->take_response_data();
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    // The remote rawstor-ost's own response always carries one more row
    // than the real page: the resume cursor it reports, last (mirroring
    // rawstor::Location::list()'s own doc comment on why -- the far end
    // may itself be relaying across more than one local location, whose
    // own merged resume point isn't necessarily identical to the last
    // real row returned). An empty response (nothing at all, not even a
    // cursor row) means the far end is already exhausted.
    if (entries.empty()) {
        token = {};
        co_return;
    }

    // Rows sharing one id (RawstorFrameListEntry's own doc comment,
    // protocol.h) are grouped back into one ChunkGroup here -- the far
    // end already sends every one of an id's own rows consecutively, so
    // appending to `chunks`' own last entry when its id matches is
    // enough, no layout needed.
    for (size_t i = 0; i + 1 < entries.size(); ++i) {
        const RawstorFrameListEntry& entry = entries[i];
        RawstdUUID entry_id;
        memcpy(entry_id.bytes, entry.id, sizeof(entry_id.bytes));
        RawstdUUID entry_account;
        memcpy(
            entry_account.bytes, entry.account_id, sizeof(entry_account.bytes)
        );
        if (entry.type == RAWSTOR_LIST_ENTRY_OBJECT) {
            // Native access exposes physical members, never logical layouts.
            if (location().scheme() == "ost") {
                continue;
            }
            chunks.push_back(ChunkGroup{entry_id, {}, entry_account});
            continue;
        }
        if (entry.type != RAWSTOR_LIST_ENTRY_CHUNK) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        if (!chunks.empty() && !chunks.back().offsets.empty() &&
            rawstd_uuid_cmp(&chunks.back().id, &entry_id) == 0) {
            chunks.back().offsets.push_back(entry.chunk_offset);
        } else {
            chunks.push_back(
                ChunkGroup{entry_id, {entry.chunk_offset}, entry_account}
            );
        }
    }

    if (filtered) {
        std::erase_if(chunks, [&id](const ChunkGroup& group) {
            return rawstd_uuid_cmp(&group.id, &id) != 0;
        });
        token = {};
        co_return;
    }

    const RawstorFrameListEntry& token_entry = entries.back();
    memcpy(token.bytes, token_entry.id, sizeof(token.bytes));
}

// A page of the topology is one response: the token that resumes after it,
// then a record per location, each followed by the bytes of its location.
rawstd::Task<void> Backend::_wire_list_locations(
    unsigned int limit, std::vector<std::string>& locations, RawstdUUID& token
) {
    constexpr size_t max_response = 1 << 20;
    RawstorFrameListLocations request{
        .head =
            {.magic = RAWSTOR_MAGIC,
             .cmd = RAWSTOR_CMD_LIST_LOCATIONS,
             .cid = 0},
        .payload = {.token = {}, .limit = limit},
    };
    memcpy(request.payload.token, token.bytes, sizeof(token.bytes));
    locations.clear();

    std::vector<unsigned char> response;
    try {
        response = co_await exchange(
            &request, sizeof(request), RAWSTOR_CMD_LIST_LOCATIONS, max_response
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    RawstorFrameLocationPage page;
    if (response.size() < sizeof(page)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    memcpy(&page, response.data(), sizeof(page));
    size_t at = sizeof(page);
    while (at < response.size()) {
        RawstorFrameLocationEntry record;
        if (response.size() - at < sizeof(record)) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        memcpy(&record, response.data() + at, sizeof(record));
        at += sizeof(record);
        const size_t length = record.location_len;
        if (response.size() - at < length) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        locations.emplace_back(
            reinterpret_cast<const char*>(response.data() + at), length
        );
        at += length;
    }
    memcpy(token.bytes, page.token, sizeof(token.bytes));
}

rawstd::Task<void> Backend::_wire_create(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& sp, RawstorMemberRole member_role,
    const RawstdUUID& owner
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('c', "fd = %d\n", fd());

    std::shared_ptr<BackendOpAllocate> op = std::make_shared<BackendOpAllocate>(
        std::static_pointer_cast<Backend>(shared_from_this()), _cid_counter++,
        id, offset, sp, member_role, owner, trace_event
    );
    _add_op(op);

    try {
        size_t result = co_await _send(
            op->request_data(), op->request_size(), RAWSTD_MSG_NOSIGNAL
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "%zu of %zu\n", result, op->request_size()
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }

    co_await *op;
}

rawstd::Task<void> Backend::_wire_remove(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset
) {
    try {
        co_await _basic_request(RAWSTOR_CMD_RELEASE, "remove", id, offset);
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_release(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& plan_id
) {
    try {
        co_await _basic_request(
            RAWSTOR_CMD_RELEASE, "release", id, offset, 1, plan_id
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_set_owner(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& owner
) {
    try {
        co_await _basic_request(
            RAWSTOR_CMD_SET_OWNER, "set_owner", id, offset, 0, owner
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_remove_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    try {
        co_await _basic_request(
            RAWSTOR_CMD_RELEASE, "remove_version", id, offset, 0, version_id
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_create_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    try {
        co_await _basic_request(
            RAWSTOR_CMD_CREATE_VERSION, "create_version", id, offset, 0,
            version_id
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_commit_version(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
    uint64_t size
) {
    try {
        co_await _basic_request(
            RAWSTOR_CMD_COMMIT_VERSION, "commit_version", id, offset, size,
            version_id
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_freeze(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& token,
    uint64_t lease_ms
) {
    try {
        co_await _basic_request(
            RAWSTOR_CMD_FREEZE, "freeze", id, offset, lease_ms, token
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<void> Backend::_wire_thaw(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& token
) {
    try {
        co_await _basic_request(RAWSTOR_CMD_THAW, "thaw", id, offset, 0, token);
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return;
}

rawstd::Task<std::vector<RawstorObjectMeta>> Backend::_wire_meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    rawstd_debug("%s: Reading object metadata...\n", str().c_str());

    RawstorObjectMeta ret = {};
    try {
        std::vector<char> response = co_await _basic_request(
            RAWSTOR_CMD_META, "meta", id, offset, 0, version_id,
            sizeof(RawstorFrameMetaPayload)
        );
        if (response.size() != sizeof(RawstorFrameMetaPayload)) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        const RawstorFrameMetaPayload& payload =
            *static_cast<const RawstorFrameMetaPayload*>(
                static_cast<const void*>(response.data())
            );
        if (int error = rawstor_frame_meta_decode(&payload, &ret)) {
            RAWSTD_THROW_SYSTEM_ERROR(error);
        }
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    rawstd_debug("%s: Object metadata successfully received\n", str().c_str());

    co_return std::vector<RawstorObjectMeta>{ret};
}

rawstd::Task<std::vector<RawstdUUID>>
Backend::_wire_list_versions(const RawstdUUID& id, uint64_t offset) {
    constexpr size_t max_list_versions_bytes = 1ULL << 26;
    std::vector<char> response = co_await _basic_request(
        RAWSTOR_CMD_LIST_VERSIONS, "list_versions", id, offset, 0, {},
        max_list_versions_bytes
    );
    if (response.size() % sizeof(RawstorFrameVersionEntry) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    size_t n = response.size() / sizeof(RawstorFrameVersionEntry);
    std::vector<RawstdUUID> ret(n);
    for (size_t i = 0; i < n; ++i) {
        memcpy(
            ret[i].bytes,
            response.data() + i * sizeof(RawstorFrameVersionEntry),
            sizeof(ret[i].bytes)
        );
    }
    co_return ret;
}

rawstd::Task<bool> Backend::_sync_request(
    const RawstorFrameSyncPropose& request, const char* op_name,
    RawstorObjectMeta& meta
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('s', "%s\n", op_name);

    std::shared_ptr<BackendOpSync> op = std::make_shared<BackendOpSync>(
        std::static_pointer_cast<Backend>(shared_from_this()), _cid_counter++,
        request, op_name, trace_event
    );
    _add_op(op);

    try {
        size_t result = co_await _send(
            op->request_data(), op->request_size(), RAWSTD_MSG_NOSIGNAL
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "%zu of %zu\n", result, op->request_size()
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }

    co_await *op;
    const RawstorFrameSyncReplyPayload& reply = op->reply();
    if (int error = rawstor_frame_meta_decode(&reply.meta, &meta)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    co_return reply.ok != 0;
}

rawstd::Task<bool> Backend::_wire_sync_prepare(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot& ballot,
    bool, RawstorObjectMeta& meta
) {
    RawstorFrameSyncPropose request{};
    request.head.magic = RAWSTOR_MAGIC;
    request.head.cmd = RAWSTOR_CMD_SYNC_PREPARE;
    memcpy(request.payload.object_id, id.bytes, sizeof(id.bytes));
    request.payload.chunk_offset = offset;
    request.payload.ballot = ballot;
    co_return co_await _sync_request(request, "sync_prepare", meta);
}

rawstd::Task<bool> Backend::_wire_sync_accept(
    const RawstdUUID& id, uint64_t offset, uint8_t,
    const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
    const RawstorObjectConfig& config, bool, RawstorObjectMeta& meta
) {
    RawstorFrameSyncPropose request{};
    request.head.magic = RAWSTOR_MAGIC;
    request.head.cmd = RAWSTOR_CMD_SYNC_ACCEPT;
    memcpy(request.payload.object_id, id.bytes, sizeof(id.bytes));
    request.payload.chunk_offset = offset;
    request.payload.ballot = ballot;
    request.payload.next = next;
    if (int error =
            rawstor_frame_config_encode(&request.payload.config, &config)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    co_return co_await _sync_request(request, "sync_accept", meta);
}

rawstd::Task<void> Backend::_wire_leave() {
    RawstdUUID unused_id = {};
    co_await _basic_request(RAWSTOR_CMD_LEAVE, "leave", unused_id, 0);
#ifdef RAWSTOR_WITH_RDMA
    if (auto session = std::move(_rdma)) {
        session->close(ECANCELED);
    }
#endif
}

rawstd::Task<void> Backend::set_state(
    const RawstdUUID&, uint64_t, RawstorObjectSyncStateValue,
    RawstorObjectSyncStateValue
) {
    co_return;
}

rawstd::Task<RawstorLocationInfo> Backend::info() {
    rawstd_debug("%s: Reading location info...\n", str().c_str());

    RawstorLocationInfo ret = {};
    try {
        RawstorFrameBasic request{
            .head =
                {.magic = RAWSTOR_MAGIC,
                 .cmd = RAWSTOR_CMD_LOCATION_INFO,
                 .cid = 0},
            .payload = {},
        };
        auto response = co_await exchange(
            &request, sizeof(request), RAWSTOR_CMD_LOCATION_INFO, sizeof(ret)
        );
        if (response.size() != sizeof(ret)) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        memcpy(&ret, response.data(), sizeof(ret));
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    rawstd_debug("%s: Location info successfully received\n", str().c_str());

    co_return ret;
}

rawstd::Task<void> Backend::_wire_set_object(
    const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
    int flags
) {
    co_await _send_set_object(session_id, id, offset, flags, {});
}

rawstd::Task<void> Backend::_wire_set_version(
    const RawstdUUID& session_id, const RawstdUUID& object_id, uint64_t offset,
    const RawstdUUID& version_id
) {
    // A version is only ever opened read-only (Target::open()'s own
    // check), which is exactly what the remote rawstor-ost's own
    // rawstor_target_open() requires of a bound-version target.
    co_await _send_set_object(
        session_id, object_id, offset, RAWSTOR_READONLY, version_id
    );
}

rawstd::Task<void> Backend::_send_set_object(
    const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
    int flags, const RawstdUUID& version_id
) {
    // The demultiplex pump is already running by now -- _connect() starts it
    // before this is ever reachable -- so this is just another
    // cid-dispatched request like list()/create()/....
    if (!_receiving) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }

    if (!rawstd_uuid_is_nil(&id)) {
        co_await _ensure_large_receive_ring();
    }

    RawstorFrameSetObject request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_SET_OBJECT,
                .cid = 0,
            },
        .payload = {
            .session_id = {},
            .object_id = {},
            .offset = offset,
            .version_id = {},
            .val = static_cast<uint64_t>(flags),
        },
    };
    memcpy(request.payload.object_id, id.bytes, sizeof(id.bytes));
    memcpy(
        request.payload.version_id, version_id.bytes, sizeof(version_id.bytes)
    );
    memcpy(
        request.payload.session_id, session_id.bytes, sizeof(session_id.bytes)
    );
    try {
        co_await exchange(&request, sizeof(request), RAWSTOR_CMD_SET_OBJECT, 0);
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
#ifdef RAWSTOR_WITH_RDMA
    if (_rdma) {
        _try_rdma = retry_rdma();
        auto session = std::move(_rdma);
        session->close(ECANCELED);
    }
    if (!rawstd_uuid_is_nil(&id)) {
        co_await _wire_rdma_connect();
    }
#endif
}

// See wire_backend.hpp for the lifetime of `weak` versus a strong
// shared_ptr/`this`-capturing member coroutine.
rawstd::DetachedTask Backend::_recv_pump(
    std::weak_ptr<Backend> weak, rawio::RecvStream stream,
    rawstd::TraceEvent trace_event
) {
    try {
        while (true) {
            // --- read and parse this message's frame head ---
            RawstorFrameResponse response;
            size_t head_offset = 0;
            while (head_offset < sizeof(response)) {
                rawio::RecvStream::Item head_item =
                    co_await stream.next_some(sizeof(response) - head_offset);

                std::shared_ptr<Backend> head_backend = weak.lock();
                if (head_backend == nullptr) {
                    co_return;
                }

                if (head_item.size() == 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }

                rawstd_iovec_to_buf(
                    head_item.iov(), head_item.niov(), 0,
                    reinterpret_cast<unsigned char*>(&response) + head_offset,
                    head_item.size()
                );
                head_offset += head_item.size();
            }

            std::shared_ptr<Backend> backend = weak.lock();
            if (backend == nullptr) {
                co_return;
            }

            RAWSTD_TRACE_EVENT_MESSAGE(
                trace_event, "%zu of %zu\n", head_offset, sizeof(response)
            );

            uint16_t cid = response.head.cid;

            BackendOp* op = backend->_find_op(cid);
            if (op == nullptr) {
                // A stray/late response for an op this connection
                // already failed and that Slot::_op() has since
                // retried on a different backend. We have no op to ask
                // whether this response carries a body, so we can no
                // longer trust where the next message starts either --
                // treat it exactly like a real framing error, not
                // something to recover from.
                rawstd_error("Unexpected cid: %u\n", cid);
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }

            // op->response_head_cb() synchronously resumes whatever is
            // co_await-ing that op (Slot::_op()'s retry chain,
            // eventually a detached C-ABI adapter rethrowing after its
            // callback signalled failure) -- but resuming a
            // rawstd::Task<T> never lets an exception escape back into
            // its resumer (Task<T>::unhandled_exception() stores it for
            // later, it doesn't rethrow), so nothing from *that* should
            // reach here in practice. What can still throw is
            // response_head_cb() itself (e.g. std::bad_alloc); once that
            // happens we can no longer trust that body_size was ever
            // determined, so we can't safely know where the next head
            // starts either -- the catch clauses below treat it exactly
            // like a framing error either way.
            size_t body_size = op->response_head_cb(&response, 0);
            if (body_size == 0) {
                continue;
            }

            // --- this response carries a body: read it too, before
            // moving on to the next message's head ---
            // Drain incrementally via next_some() so ring slots are returned
            // immediately and fragmented TCP receives or multi-MiB bodies
            // cannot exhaust the 16-slot receive ring.
            if (op->streams_response_body()) {
                size_t offset = 0;
                while (offset < body_size) {
                    rawio::RecvStream::Item chunk =
                        co_await stream.next_some(body_size - offset);

                    backend = weak.lock();
                    if (backend == nullptr) {
                        co_return;
                    }

                    if (chunk.size() == 0) {
                        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                    }

                    // Re-derive op across each co_await: it may have been
                    // failed and removed from _ops while this read was in
                    // flight.
                    op = backend->_find_op(cid);
                    if (op == nullptr) {
                        rawstd_error("Unexpected cid: %u\n", cid);
                        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                    }

                    op->response_body_chunk(
                        chunk.iov(), chunk.niov(), offset, chunk.size()
                    );
                    offset += chunk.size();
                }

                RAWSTD_TRACE_EVENT_MESSAGE(
                    trace_event, "%zu of %zu\n", offset, body_size
                );
                op->response_body_done(body_size);
            } else {
                rawio::RecvStream::Item first =
                    co_await stream.next_some(body_size);

                backend = weak.lock();
                if (backend == nullptr) {
                    co_return;
                }

                if (first.size() == 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }

                if (first.size() == body_size) {
                    RAWSTD_TRACE_EVENT_MESSAGE(
                        trace_event, "%zu of %zu\n", first.size(), body_size
                    );

                    op = backend->_find_op(cid);
                    if (op == nullptr) {
                        rawstd_error("Unexpected cid: %u\n", cid);
                        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                    }

                    op->response_body_cb(
                        first.iov(), first.niov(), first.size()
                    );
                } else {
                    // Grow with received bytes instead of pre-allocating
                    // body_size up front so a peer declaring a large response
                    // and stalling after one byte cannot pin that memory.
                    std::vector<unsigned char> body_buf;
                    body_buf.resize(first.size());
                    rawstd_iovec_to_buf(
                        first.iov(), first.niov(), 0, body_buf.data(),
                        first.size()
                    );
                    // Release the first item before awaiting more bytes so any
                    // ring slots it holds are returned to the kernel first.
                    first = {};
                    while (body_buf.size() < body_size) {
                        rawio::RecvStream::Item chunk =
                            co_await stream.next_some(
                                body_size - body_buf.size()
                            );

                        backend = weak.lock();
                        if (backend == nullptr) {
                            co_return;
                        }

                        if (chunk.size() == 0) {
                            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                        }

                        size_t offset = body_buf.size();
                        size_t next_size = offset + chunk.size();
                        if (next_size > body_buf.capacity()) {
                            size_t doubled = body_buf.capacity() > body_size / 2
                                                 ? body_size
                                                 : body_buf.capacity() * 2;
                            body_buf.reserve(
                                std::min(
                                    body_size, std::max(next_size, doubled)
                                )
                            );
                        }
                        body_buf.resize(next_size);
                        rawstd_iovec_to_buf(
                            chunk.iov(), chunk.niov(), 0,
                            body_buf.data() + offset, chunk.size()
                        );
                    }

                    RAWSTD_TRACE_EVENT_MESSAGE(
                        trace_event, "%zu of %zu\n", body_buf.size(), body_size
                    );

                    op = backend->_find_op(cid);
                    if (op == nullptr) {
                        rawstd_error("Unexpected cid: %u\n", cid);
                        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                    }

                    iovec body_iov = {
                        .iov_base = body_buf.data(),
                        .iov_len = body_buf.size(),
                    };
                    op->response_body_cb(&body_iov, 1, body_buf.size());
                }
            }
        }
    } catch (const std::system_error& e) {
        // ECANCELED included: after close() or ~Backend() cancelled this
        // registration there is nothing left in flight, but a cancellation
        // of the whole queue (Queue::cancel_all()) leaves ops waiting on
        // responses that will now never come.
        _recv_pump_failed(weak, e.code().value());
    } catch (const std::exception& e) {
        // Not a system_error: only reachable from
        // response_head_cb()/response_body_cb()'s own body (see above)
        // -- e.g. a std::bad_alloc. Same fate as any other error above:
        // we can no longer trust our position in the stream, so fail
        // everything in flight and stop.
        rawstd_error("_recv_pump: %s\n", e.what());
        _recv_pump_failed(weak, EIO);
    }

    // The pump is done for good: let a close() settling on it go on. A
    // backend that's already gone has nobody left waiting.
    std::shared_ptr<Backend> backend = weak.lock();
    if (backend != nullptr) {
        backend->_pump.end();
    }
}

void Backend::_recv_pump_failed(const std::weak_ptr<Backend>& weak, int error) {
    // A strong self-reference here (instead of weak_ptr::lock()) would keep
    // this Backend alive purely because its own recv registration exists --
    // including while this very pump's captured shared_ptr is what's being
    // torn down as part of the *owning* rawio::Queue's own destruction
    // (e.g. process shutdown), which would then call back into that same,
    // still-destructing Queue via ~Backend()'s _queue.cancel(), a reentrant
    // heap-use-after-free. A missing backend here means it was already
    // destroyed via some other, unrelated reference dropping -- nothing to
    // do.
    std::shared_ptr<Backend> backend = weak.lock();
    if (backend == nullptr) {
        return;
    }

    // The stream is no longer trustworthy (either a real transport-level/
    // framing error, a cid we can't resync past, or a cancellation): stop
    // the pump for good and fail everything still in flight. _receiving is
    // cleared first: a failed op's caller may issue another one right away,
    // which _add_op() must then fail instead of registering it with a pump
    // that never answers.
    bool expected_cancel = !backend->_receiving && error == ECANCELED;
    backend->_receiving = false;
    if (!expected_cancel) {
        backend->_fail_in_flight(error);
    }
}

} // namespace wire
} // namespace rawstor
