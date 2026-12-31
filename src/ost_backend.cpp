#include "ost_backend.hpp"
#include "wire_backend_op.hpp"

#include <rawio/awaitable.hpp>
#include <rawstd/hash.h>
#include <rawstd/iovec.h>
#include <rawstd/socket.h>

#include <cinttypes>
#include <utility>

#define IOVEC_SIZE 256

namespace {

int validate_hash(uint64_t hash, uint64_t expected) noexcept {
    if (hash == expected) {
        return 0;
    }

    rawstd_error(
        "Hash mismatch: %llx != %llx\n", (unsigned long long)hash,
        (unsigned long long)expected
    );
    return EPROTO;
}

uint64_t hash(const void* buf, size_t size) {
    return rawstd_hash_scalar(buf, size);
}

uint64_t hash(const iovec* iov, unsigned int niov) {
    uint64_t ret;
    int res = rawstd_hash_vector(iov, niov, &ret);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
    return ret;
}

class StreamHasher final {
private:
    RawstdHashState* _state = nullptr;

public:
    StreamHasher() = default;
    StreamHasher(const StreamHasher&) = delete;
    StreamHasher& operator=(const StreamHasher&) = delete;
    ~StreamHasher() { rawstd_hash_delete(_state); }

    void update(const iovec* iov, unsigned int niov) {
        if (_state == nullptr) {
            _state = rawstd_hash_create();
            if (_state == nullptr) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOMEM);
            }
        }
        rawstd_hash_updatev(_state, iov, niov);
    }

    uint64_t digest() const noexcept {
        return _state != nullptr ? rawstd_hash_digest(_state) : 0;
    }
};

} // namespace

namespace rawstor {
namespace ost {

using wire::BackendOp;
using wire::validate_cmd;
using wire::validate_response;
using wire::validate_result;

rawstd::Task<void> Backend::_connect() {
    return _wire_connect();
}

rawstd::Task<void> Backend::close() {
    return _wire_close();
}

rawstd::Task<void> Backend::list_chunks(
    RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
    RawstdUUID& token, std::optional<RawstdUUID> account, RawstdUUID version_id,
    std::string held_by
) {
    return _wire_list_chunks(
        id, limit, chunks, token, account, version_id, held_by
    );
}

rawstd::Task<void> Backend::create(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& sp, RawstorMemberRole member_role,
    const RawstdUUID& owner
) {
    return _wire_create(idempotency_key, id, offset, sp, member_role, owner);
}

rawstd::Task<void> Backend::remove(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset
) {
    return _wire_remove(idempotency_key, id, offset);
}

rawstd::Task<void> Backend::release(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& plan_id
) {
    return _wire_release(id, offset, plan_id);
}

rawstd::Task<void> Backend::set_owner(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& owner
) {
    return _wire_set_owner(id, offset, owner);
}

rawstd::Task<void> Backend::remove_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    return _wire_remove_version(idempotency_key, id, offset, version_id);
}

rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID& id, uint64_t offset) {
    return _wire_list_versions(id, offset);
}

rawstd::Task<std::vector<RawstorObjectMeta>> Backend::meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    return _wire_meta(id, offset, version_id);
}

rawstd::Task<void> Backend::leave() {
    return _wire_leave();
}

rawstd::Task<bool> Backend::sync_prepare(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot& ballot,
    bool proposed, RawstorObjectMeta& meta
) {
    return _wire_sync_prepare(id, offset, ballot, proposed, meta);
}

rawstd::Task<bool> Backend::sync_accept(
    const RawstdUUID& id, uint64_t offset, uint8_t member_index,
    const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
    const RawstorObjectConfig& config, bool proposed, RawstorObjectMeta& meta
) {
    return _wire_sync_accept(
        id, offset, member_index, ballot, next, config, proposed, meta
    );
}

rawstd::Task<void> Backend::set_object(
    const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
    int flags
) {
    return _wire_set_object(session_id, id, offset, flags);
}

rawstd::Task<void> Backend::set_version(
    const RawstdUUID& session_id, const RawstdUUID& object_id, uint64_t offset,
    const RawstdUUID& version_id
) {
    return _wire_set_version(session_id, object_id, offset, version_id);
}

rawstd::Task<void> Backend::commit_version(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
    uint64_t size
) {
    return _wire_commit_version(id, offset, version_id, size);
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    return _wire_create_version(idempotency_key, id, offset, version_id);
}

rawstd::Task<void> Backend::freeze(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& token,
    uint64_t lease_ms
) {
    return _wire_freeze(id, offset, token, lease_ms);
}

rawstd::Task<void>
Backend::thaw(const RawstdUUID& id, uint64_t offset, const RawstdUUID& token) {
    return _wire_thaw(id, offset, token);
}

class BackendOpRead final : public BackendOp {
private:
    void* _buf;
    size_t _size;
    RawstorFrameIO _request;

    uint64_t _hash;
    StreamHasher _hasher;

public:
    BackendOpRead(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        void* buf, size_t size, uint64_t offset,
        const rawstd::TraceEvent& trace_event, uint64_t epoch
    ) :
        BackendOp(backend, cid, trace_event, "pread", size, offset),
        _buf(buf),
        _size(size),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_READ,
                    .cid = cid,
                },
            .payload =
                {
                    .offset = (uint64_t)offset,
                    .hash = 0,
                    .epoch = epoch,
                    .len = (uint32_t)_size,
                    .flags = 0,
                },
        }),
        _hash(0) {}

    const void* request_data() const noexcept { return &_request; }

    size_t request_size() const noexcept override { return sizeof(_request); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_READ);
        }

        if (!error && response->body.res > 0) {
            if (static_cast<size_t>(response->body.res) > _size) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            _hash = response->body.hash;
            return static_cast<size_t>(response->body.res);
        }

        // No body follows either way: a real error, or a genuine
        // zero-byte read (response->body.res == 0, nothing to send).
        _dispatch(0, error);
        return 0;
    }

    bool streams_response_body() const noexcept override { return true; }

    void response_body_chunk(
        const iovec* iov, unsigned int niov, size_t offset, size_t size
    ) override {
        _hasher.update(iov, niov);
        rawstd_iovec_to_buf(
            iov, niov, 0, static_cast<unsigned char*>(_buf) + offset, size
        );
    }

    void response_body_done(size_t result) override {
        int error = validate_hash(_hasher.digest(), _hash);
        RAWSTD_TRACE_EVENT_MESSAGE(
            _trace_event, "result = %zu, error = %d\n", result, error
        );
        _dispatch(result, error);
    }
};

class BackendOpReadV final : public BackendOp {
private:
    iovec* _iov;
    unsigned int _niov;
    size_t _size;
    RawstorFrameIO _request;

    uint64_t _hash;
    StreamHasher _hasher;
    unsigned int _dst_idx = 0;
    size_t _dst_off = 0;

public:
    BackendOpReadV(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        const rawstd::TraceEvent& trace_event, uint64_t epoch
    ) :
        BackendOp(backend, cid, trace_event, "preadv", size, offset),
        _iov(iov),
        _niov(niov),
        _size(size),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_READ,
                    .cid = cid,
                },
            .payload =
                {
                    .offset = (uint64_t)offset,
                    .hash = 0,
                    .epoch = epoch,
                    .len = (uint32_t)_size,
                    .flags = 0,
                },
        }),
        _hash(0) {}

    const void* request_data() const noexcept { return &_request; }

    size_t request_size() const noexcept override { return sizeof(_request); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_READ);
        }

        if (!error && response->body.res > 0) {
            if (static_cast<size_t>(response->body.res) > _size) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            _hash = response->body.hash;
            return static_cast<size_t>(response->body.res);
        }

        // No body follows either way: a real error, or a genuine
        // zero-byte read (response->body.res == 0, nothing to send).
        _dispatch(0, error);
        return 0;
    }

    bool streams_response_body() const noexcept override { return true; }

    void response_body_chunk(
        const iovec* iov, unsigned int niov, size_t /*offset*/, size_t /*size*/
    ) override {
        _hasher.update(iov, niov);
        for (unsigned int i = 0; i < niov && _dst_idx < _niov; ++i) {
            const unsigned char* src =
                static_cast<const unsigned char*>(iov[i].iov_base);
            size_t src_rem = iov[i].iov_len;
            while (src_rem > 0 && _dst_idx < _niov) {
                size_t dst_rem = _iov[_dst_idx].iov_len - _dst_off;
                size_t n = std::min(src_rem, dst_rem);
                memcpy(
                    static_cast<unsigned char*>(_iov[_dst_idx].iov_base) +
                        _dst_off,
                    src, n
                );
                src += n;
                src_rem -= n;
                _dst_off += n;
                if (_dst_off == _iov[_dst_idx].iov_len) {
                    ++_dst_idx;
                    _dst_off = 0;
                }
            }
        }
    }

    void response_body_done(size_t result) override {
        int error = validate_hash(_hasher.digest(), _hash);
        RAWSTD_TRACE_EVENT_MESSAGE(
            _trace_event, "result = %zu, error = %d\n", result, error
        );
        _dispatch(result, error);
    }
};

class BackendOpWrite final : public BackendOp {
private:
    std::vector<iovec> _iov;
    RawstorFrameIO _request;
    msghdr _msg;

public:
    BackendOpWrite(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const void* buf, size_t size, uint64_t offset, bool sync,
        const rawstd::TraceEvent& trace_event, uint64_t epoch, bool resync
    ) :
        BackendOp(backend, cid, trace_event, "pwrite", size, offset),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_WRITE,
                    .cid = cid,
                },
            .payload = {
                .offset = (uint64_t)offset,
                .hash = hash(buf, size),
                .epoch = epoch,
                .len = (uint32_t)size,
                .flags = static_cast<uint8_t>(
                    (sync ? RAWSTOR_FLAG_SYNC : 0) |
                    (resync ? RAWSTOR_FLAG_RESYNC : 0)
                ),
            },
        }) {
        _iov.reserve(2);
        _iov.push_back({
            .iov_base = &_request,
            .iov_len = sizeof(_request),
        });
        _iov.push_back({
            .iov_base = const_cast<void*>(buf),
            .iov_len = size,
        });
        _msg = {
            .msg_name = nullptr,
            .msg_namelen = 0,
            .msg_iov = _iov.data(),
            .msg_iovlen = static_cast<decltype(_msg.msg_iovlen)>(_iov.size()),
            .msg_control = nullptr,
            .msg_controllen = 0,
            .msg_flags = 0,
        };
    }

    const msghdr* request_msg() const noexcept { return &_msg; }

    size_t request_size() const noexcept override {
        return sizeof(_request) + _request.payload.len;
    }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_WRITE);
        }

        _dispatch(
            !error && response != nullptr ? response->body.res : 0, error
        );

        // A write response never carries a body, regardless of error.
        return 0;
    }
};

class BackendOpWriteV final : public BackendOp {
private:
    RawstorFrameIO _request;
    std::vector<iovec> _iov;
    msghdr _msg;

public:
    BackendOpWriteV(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, const rawstd::TraceEvent& trace_event, uint64_t epoch
    ) :
        BackendOp(backend, cid, trace_event, "pwritev", size, offset),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_WRITE,
                    .cid = cid,
                },
            .payload = {
                .offset = (uint64_t)offset,
                .hash = hash(iov, niov),
                .epoch = epoch,
                .len = (uint32_t)size,
                .flags = static_cast<uint8_t>(sync ? RAWSTOR_FLAG_SYNC : 0),
            },
        }) {
        _iov.reserve(1 + niov);
        _iov.push_back({
            .iov_base = &_request,
            .iov_len = sizeof(_request),
        });
        for (unsigned int i = 0; i < niov; ++i) {
            _iov.push_back(iov[i]);
        }
        _msg = {
            .msg_name = nullptr,
            .msg_namelen = 0,
            .msg_iov = _iov.data(),
            .msg_iovlen = static_cast<decltype(_msg.msg_iovlen)>(_iov.size()),
            .msg_control = nullptr,
            .msg_controllen = 0,
            .msg_flags = 0,
        };
    }

    const msghdr* request_msg() const noexcept { return &_msg; }

    size_t request_size() const noexcept override {
        return sizeof(_request) + _request.payload.len;
    }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_WRITE);
        }

        _dispatch(
            !error && response != nullptr ? response->body.res : 0, error
        );

        // A write response never carries a body, regardless of error.
        return 0;
    }
};

// Shared by BackendOpDiscard/BackendOpWriteZeroes below: both carry an
// offset+len request (RawstorFrameIO, same shape as BackendOpRead's,
// minus any payload) and a response that never carries a body -- same
// terminal shape as BackendOpWrite's own response_head_cb().
class BackendOpNoPayloadIO : public BackendOp {
protected:
    RawstorCommandType _cmd;
    RawstorFrameIO _request;

public:
    BackendOpNoPayloadIO(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        RawstorCommandType cmd, const char* op_name, size_t size,
        uint64_t offset, uint8_t flags, const rawstd::TraceEvent& trace_event,
        uint64_t epoch
    ) :
        BackendOp(backend, cid, trace_event, op_name, size, offset),
        _cmd(cmd),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = cmd,
                    .cid = cid,
                },
            .payload = {
                .offset = (uint64_t)offset,
                .hash = 0,
                .epoch = epoch,
                .len = (uint32_t)size,
                .flags = flags,
            },
        }) {}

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

        _dispatch(
            !error && response != nullptr ? response->body.res : 0, error
        );

        // Neither a discard nor a write-zeroes response ever carries a
        // body, regardless of error.
        return 0;
    }
};

class BackendOpDiscard final : public BackendOpNoPayloadIO {
public:
    BackendOpDiscard(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        size_t size, uint64_t offset, const rawstd::TraceEvent& trace_event,
        uint64_t epoch
    ) :
        BackendOpNoPayloadIO(
            backend, cid, RAWSTOR_CMD_DISCARD, "discard", size, offset, 0,
            trace_event, epoch
        ) {}
};

class BackendOpWriteZeroes final : public BackendOpNoPayloadIO {
public:
    BackendOpWriteZeroes(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        size_t size, uint64_t offset, bool unmap, bool sync,
        const rawstd::TraceEvent& trace_event, uint64_t epoch, bool resync
    ) :
        BackendOpNoPayloadIO(
            backend, cid, RAWSTOR_CMD_WRITE_ZEROES, "write_zeroes", size,
            offset,
            (unmap ? RAWSTOR_FLAG_UNMAP : 0) | (sync ? RAWSTOR_FLAG_SYNC : 0) |
                (resync ? RAWSTOR_FLAG_RESYNC : 0),
            trace_event, epoch
        ) {}
};

class BackendOpFlush final : public BackendOp {
private:
    RawstorFrameBasic _request;

public:
    BackendOpFlush(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const rawstd::TraceEvent& trace_event, uint64_t epoch
    ) :
        BackendOp(backend, cid, trace_event, "flush", 0, 0),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_FLUSH,
                    .cid = cid,
                },
            .payload = {
                .object_id = {},
                .offset = 0,
                .version_id = {},
                .val = epoch,
            },
        }) {}

    const void* request_data() const noexcept { return &_request; }

    size_t request_size() const noexcept override { return sizeof(_request); }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        RAWSTD_TRACE_EVENT_MESSAGE(_trace_event, "error = %d\n", error);

        if (!error) {
            error = validate_response(response);
        }

        if (!error) {
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_FLUSH);
        }

        _dispatch(0, error);

        // A flush response never carries a body, regardless of error.
        return 0;
    }
};

// SET_SYNC_STATE's request carries the full RawstorFrameMetaPayload (not
// just object_id/offset/val like BackendOpBasic below), so it needs its own
// request shape -- the response is otherwise the same no-payload
// acknowledgement as BackendOpFlush above.
rawstd::Task<size_t>
Backend::pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) {
#ifdef RAWSTOR_WITH_RDMA
    if (auto rdma = _rdma_session(size)) {
        co_return co_await rdma->pread(buf, size, offset, epoch);
    }
#endif
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 "\n", fd(), size, offset
    );

    std::shared_ptr<BackendOpRead> op = std::make_shared<BackendOpRead>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(), buf,
        size, offset, trace_event, epoch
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

    co_return co_await *op;
}

rawstd::Task<size_t> Backend::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset, uint64_t epoch
) {
#ifdef RAWSTOR_WITH_RDMA
    if (auto rdma = _rdma_session(size)) {
        co_return co_await rdma->preadv(iov, niov, size, offset, epoch);
    }
#endif
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 "\n", fd(), size, offset
    );

    std::shared_ptr<BackendOpReadV> op = std::make_shared<BackendOpReadV>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(), iov,
        niov, size, offset, trace_event, epoch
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

    co_return co_await *op;
}

rawstd::Task<size_t> Backend::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
) {
    return _pwrite(buf, size, offset, sync, epoch, false);
}

rawstd::Task<size_t> Backend::resync_pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
) {
    return _pwrite(buf, size, offset, sync, epoch, true);
}

rawstd::Task<size_t> Backend::_pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch,
    bool resync
) {
#ifdef RAWSTOR_WITH_RDMA
    if (auto rdma = _rdma_session(size)) {
        co_return co_await rdma->pwrite(buf, size, offset, sync, epoch, resync);
    }
#endif
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 ", sync = %d\n", fd(),
        size, offset, sync
    );

    std::shared_ptr<BackendOpWrite> op = std::make_shared<BackendOpWrite>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(), buf,
        size, offset, sync, trace_event, epoch, resync
    );
    _add_op(op);

    try {
        size_t result =
            co_await _sendmsg(op->request_msg(), RAWSTD_MSG_NOSIGNAL);
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "%zu of %zu\n", result, op->request_size()
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }

    co_return co_await *op;
}

rawstd::Task<size_t> Backend::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
    bool sync, uint64_t epoch
) {
#ifdef RAWSTOR_WITH_RDMA
    if (auto rdma = _rdma_session(size)) {
        co_return co_await rdma->pwritev(iov, niov, size, offset, sync, epoch);
    }
#endif
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 ", sync = %d\n", fd(),
        size, offset, sync
    );

    std::shared_ptr<BackendOpWriteV> op = std::make_shared<BackendOpWriteV>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(), iov,
        niov, size, offset, sync, trace_event, epoch
    );
    _add_op(op);

    try {
        size_t result =
            co_await _sendmsg(op->request_msg(), RAWSTD_MSG_NOSIGNAL);
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "%zu of %zu\n", result, op->request_size()
        );
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }

    co_return co_await *op;
}

rawstd::Task<size_t>
Backend::discard(size_t size, uint64_t offset, uint64_t epoch) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 "\n", fd(), size, offset
    );

    std::shared_ptr<BackendOpDiscard> op = std::make_shared<BackendOpDiscard>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(),
        size, offset, trace_event, epoch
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

    co_return co_await *op;
}

rawstd::Task<size_t> Backend::write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
) {
    return _write_zeroes(size, offset, unmap, sync, epoch, false);
}

rawstd::Task<size_t> Backend::resync_write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
) {
    return _write_zeroes(size, offset, unmap, sync, epoch, true);
}

rawstd::Task<size_t> Backend::_write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch,
    bool resync
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's',
        "fd = %d, size = %zu, offset = %" PRIu64 ", unmap = %d, sync = %d\n",
        fd(), size, offset, unmap, sync
    );

    std::shared_ptr<BackendOpWriteZeroes> op =
        std::make_shared<BackendOpWriteZeroes>(
            std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(),
            size, offset, unmap, sync, trace_event, epoch, resync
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

    co_return co_await *op;
}

rawstd::Task<void> Backend::flush(uint64_t epoch) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('s', "fd = %d\n", fd());

    std::shared_ptr<BackendOpFlush> op = std::make_shared<BackendOpFlush>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(),
        trace_event, epoch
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

class BackendOpEcWrite final : public BackendOp {
private:
    RawstorCommandType _cmd;
    RawstorFrameEcIO _request;
    iovec _iov[2];
    msghdr _msg;
    size_t _wire_payload_len;
    void* _out_delta_buf;
    size_t _expected_delta_len;
    uint64_t _resp_hash = 0;

public:
    BackendOpEcWrite(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        RawstorCommandType cmd, const void* buf, size_t size, uint64_t offset,
        uint32_t epoch, uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync, bool zero_data, void* out_delta_buf,
        const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, "ec_write", size, offset),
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
                    .offset = offset,
                    .hash = (zero_data || size == 0) ? 0 : hash(buf, size),
                    .seq = seq,
                    .trimmed_seq = trimmed_seq,
                    .boot_id = boot_id,
                    .epoch = epoch,
                    .write_set = write_set,
                    .len = static_cast<uint32_t>(size),
                    .flags = static_cast<uint8_t>(
                        (sync ? RAWSTOR_FLAG_SYNC : 0) |
                        (zero_data ? RAWSTOR_EC_FLAG_ZERO : 0) |
                        (out_delta_buf != nullptr ? RAWSTOR_EC_FLAG_SWAP_DELTA
                                                  : 0)
                    ),
                    .reserved = {0, 0, 0},
                },
        }),
        _wire_payload_len(zero_data ? 0 : size),
        _out_delta_buf(out_delta_buf),
        _expected_delta_len(out_delta_buf != nullptr ? size : 0) {
        _iov[0] = {&_request, sizeof(_request)};
        _iov[1] = {const_cast<void*>(buf), _wire_payload_len};
        _msg = {
            .msg_name = nullptr,
            .msg_namelen = 0,
            .msg_iov = _iov,
            .msg_iovlen = static_cast<decltype(_msg.msg_iovlen)>(
                _wire_payload_len > 0 ? 2 : 1
            ),
            .msg_control = nullptr,
            .msg_controllen = 0,
            .msg_flags = 0,
        };
    }

    const msghdr* request_msg() const noexcept { return &_msg; }

    size_t request_size() const noexcept override {
        return sizeof(_request) + _wire_payload_len;
    }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        if (!error)
            error = validate_response(response);
        if (!error)
            error = validate_cmd(response->head.cmd, _cmd);
        if (!error && _out_delta_buf != nullptr && response->body.res > 0) {
            if (static_cast<size_t>(response->body.res) !=
                _expected_delta_len) {
                _dispatch(0, EPROTO);
                return 0;
            }
            _resp_hash = response->body.hash;
            return static_cast<size_t>(response->body.res);
        }
        _dispatch(
            !error && response != nullptr ? response->body.res : 0, error
        );
        return 0;
    }

    void response_body_cb(
        const iovec* iov, unsigned int niov, size_t result
    ) override {
        int error = validate_hash(hash(iov, niov), _resp_hash);
        if (!error && result > 0) {
            rawstd_iovec_to_buf(iov, niov, 0, _out_delta_buf, result);
        }
        _dispatch(result, error);
    }
};

rawstd::Task<size_t> Backend::ec_write(
    const void* buf, size_t size, uint64_t offset, uint32_t epoch, uint64_t seq,
    uint32_t write_set, uint64_t trimmed_seq, uint64_t boot_id, bool sync,
    bool zero_data, void* out_delta_buf
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 ", seq = %" PRIu64 "\n",
        fd(), size, offset, seq
    );
    auto op = std::make_shared<BackendOpEcWrite>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(),
        RAWSTOR_CMD_EC_WRITE, buf, size, offset, epoch, seq, write_set,
        trimmed_seq, boot_id, sync, zero_data, out_delta_buf, trace_event
    );
    _add_op(op);
    try {
        size_t result =
            co_await _sendmsg(op->request_msg(), RAWSTD_MSG_NOSIGNAL);
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }
    co_return co_await *op;
}

class BackendOpEcWriteV final : public BackendOp {
private:
    static constexpr unsigned int kInlineIov = 65;
    RawstorFrameEcIO _request;
    iovec _inline_iov[kInlineIov];
    std::vector<iovec> _heap_iov;
    msghdr _msg;
    size_t _wire_payload_len;

public:
    BackendOpEcWriteV(
        const std::shared_ptr<rawstor::wire::Backend>& backend, uint16_t cid,
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint32_t epoch, uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync, bool zero_data,
        const rawstd::TraceEvent& trace_event
    ) :
        BackendOp(backend, cid, trace_event, "ec_writev", size, offset),
        _request({
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_EC_WRITE,
                    .cid = cid,
                },
            .payload =
                {
                    .offset = offset,
                    .hash = (zero_data || size == 0) ? 0 : hash(iov, niov),
                    .seq = seq,
                    .trimmed_seq = trimmed_seq,
                    .boot_id = boot_id,
                    .epoch = epoch,
                    .write_set = write_set,
                    .len = static_cast<uint32_t>(size),
                    .flags = static_cast<uint8_t>(
                        (sync ? RAWSTOR_FLAG_SYNC : 0) |
                        (zero_data ? RAWSTOR_EC_FLAG_ZERO : 0)
                    ),
                    .reserved = {0, 0, 0},
                },
        }),
        _wire_payload_len(zero_data ? 0 : size) {
        const unsigned int total_iov = _wire_payload_len > 0 ? (1u + niov) : 1u;
        iovec* dst = _inline_iov;
        if (total_iov > kInlineIov) {
            _heap_iov.resize(total_iov);
            dst = _heap_iov.data();
        }
        dst[0] = {&_request, sizeof(_request)};
        if (_wire_payload_len > 0) {
            for (unsigned int i = 0; i < niov; ++i) {
                dst[1 + i] = iov[i];
            }
        }
        _msg = {
            .msg_name = nullptr,
            .msg_namelen = 0,
            .msg_iov = dst,
            .msg_iovlen = static_cast<decltype(_msg.msg_iovlen)>(total_iov),
            .msg_control = nullptr,
            .msg_controllen = 0,
            .msg_flags = 0,
        };
    }

    const msghdr* request_msg() const noexcept { return &_msg; }

    size_t request_size() const noexcept override {
        return sizeof(_request) + _wire_payload_len;
    }

    size_t
    response_head_cb(const RawstorFrameResponse* response, int error) override {
        if (!error)
            error = validate_response(response);
        if (!error)
            error = validate_cmd(response->head.cmd, RAWSTOR_CMD_EC_WRITE);
        _dispatch(
            !error && response != nullptr ? response->body.res : 0, error
        );
        return 0;
    }
};

rawstd::Task<size_t> Backend::ec_writev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
    uint32_t epoch, uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
    uint64_t boot_id, bool sync, bool zero_data
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 ", seq = %" PRIu64 "\n",
        fd(), size, offset, seq
    );
    auto op = std::make_shared<BackendOpEcWriteV>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(), iov,
        niov, size, offset, epoch, seq, write_set, trimmed_seq, boot_id, sync,
        zero_data, trace_event
    );
    _add_op(op);
    try {
        size_t result =
            co_await _sendmsg(op->request_msg(), RAWSTD_MSG_NOSIGNAL);
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }
    co_return co_await *op;
}

rawstd::Task<size_t> Backend::ec_write_xor(
    const void* delta_buf, size_t size, uint64_t offset, uint32_t epoch,
    uint64_t seq, uint32_t write_set, uint64_t trimmed_seq, uint64_t boot_id,
    bool sync
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        's', "fd = %d, size = %zu, offset = %" PRIu64 ", seq = %" PRIu64 "\n",
        fd(), size, offset, seq
    );
    auto op = std::make_shared<BackendOpEcWrite>(
        std::static_pointer_cast<Backend>(shared_from_this()), _next_cid(),
        RAWSTOR_CMD_EC_WRITE_XOR, delta_buf, size, offset, epoch, seq,
        write_set, trimmed_seq, boot_id, sync, false, nullptr, trace_event
    );
    _add_op(op);
    try {
        size_t result =
            co_await _sendmsg(op->request_msg(), RAWSTD_MSG_NOSIGNAL);
        op->request_cb(validate_result(op->request_size(), result));
    } catch (const std::system_error& e) {
        op->request_cb(e.code().value());
    }
    co_return co_await *op;
}

rawstd::Task<EcUndoReport> Backend::ec_undo_query(uint32_t epoch) {
    RawstorFrameEcControl req{};
    req.head = {RAWSTOR_MAGIC, RAWSTOR_CMD_EC_UNDO_QUERY, 0};
    req.payload.epoch = epoch;
    auto body = co_await exchange(
        &req, sizeof(req), RAWSTOR_CMD_EC_UNDO_QUERY, 4u << 20
    );
    if (body.size() < sizeof(RawstorFrameEcUndoHeader)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    RawstorFrameEcUndoHeader hdr{};
    memcpy(&hdr, body.data(), sizeof(hdr));
    const size_t expected = sizeof(hdr) + static_cast<size_t>(hdr.entry_count) *
                                              sizeof(RawstorFrameEcUndoEntry);
    if (body.size() != expected) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    EcUndoReport rep;
    rep.boot_id = hdr.boot_id;
    rep.trimmed_seq = hdr.trimmed_seq;
    rep.fenced_epoch = hdr.fenced_epoch;
    rep.entries.reserve(hdr.entry_count);
    for (uint32_t i = 0; i < hdr.entry_count; ++i) {
        RawstorFrameEcUndoEntry wire{};
        memcpy(
            &wire, body.data() + sizeof(hdr) + i * sizeof(wire), sizeof(wire)
        );
        rep.entries.push_back(
            {wire.seq, wire.epoch, wire.write_set, wire.lba_au, wire.len_aus,
             (wire.flags & RAWSTOR_EC_FLAG_ZERO) != 0}
        );
    }
    co_return rep;
}

rawstd::Task<void> Backend::ec_rollback(
    uint32_t epoch, uint64_t seq, uint64_t trimmed_seq, bool sync
) {
    RawstorFrameEcControl req{};
    req.head = {RAWSTOR_MAGIC, RAWSTOR_CMD_EC_ROLLBACK, 0};
    req.payload.seq = seq;
    req.payload.trimmed_seq = trimmed_seq;
    req.payload.epoch = epoch;
    req.payload.flags = sync ? RAWSTOR_FLAG_SYNC : 0;
    co_await exchange(&req, sizeof(req), RAWSTOR_CMD_EC_ROLLBACK, 0);
}

} // namespace ost
} // namespace rawstor
