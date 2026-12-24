#include <rawrdma/client_session.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace rawrdma {

ClientSession::ClientSession(
    rawio::Queue& queue, std::unique_ptr<Device> device,
    std::function<void()> check_credentials
) :
    _qp(std::make_shared<Qp>(
        queue, std::move(device), sizeof(RawstorFrameResponse),
        sizeof(RawstorFrameIO)
    )),
    _check_credentials(std::move(check_credentials)) {
}

void ClientSession::connect(const RawstorFrameRdmaConnectPayload& remote) {
    auto weak = weak_from_this();
    _qp->connect(
        remote,
        [weak](const ibv_wc& wc) {
            if (auto self = weak.lock()) {
                self->_on_completion(wc);
            }
        },
        [weak](int error) {
            if (auto self = weak.lock()) {
                self->_fail(error);
            }
        }
    );

    for (size_t i = 0; i < _qp->credits(); ++i) {
        _credits.release();
    }
}

void ClientSession::_fail(int error) noexcept {
    for (auto& op : _ops) {
        if (auto* completion = op.completion) {
            op = {};
            completion->complete(0, error);
        }
    }
    for (size_t waiting = _credits.waiting(); waiting; --waiting) {
        _credits.release();
    }
}

void ClientSession::_complete(Operation& op) noexcept {
    if (!op.sent || !op.result.has_value()) {
        return;
    }
    auto* completion = op.completion;
    int32_t result = *op.result;
    op = {};
    _credits.release();
    completion->complete(result < 0 ? 0 : result, result < 0 ? -result : 0);
}

void ClientSession::_on_completion(const ibv_wc& wc) {
    if (wc.wr_id >= _qp->credits()) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    if (wc.opcode == IBV_WC_SEND) {
        auto& op = _ops[wc.wr_id];
        if (!op.completion || op.sent) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        op.sent = true;
        _complete(op);
        return;
    }
    if (wc.opcode != IBV_WC_RECV ||
        wc.byte_len < sizeof(RawstorFrameResponse)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }

    auto buf = _qp->recv_buffer(wc.wr_id);
    RawstorFrameResponse reply;
    std::memcpy(&reply, buf.header, sizeof(reply));
    if (reply.head.magic != RAWSTOR_MAGIC || reply.head.cid >= _qp->credits()) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }

    auto& op = _ops[reply.head.cid];
    int32_t result = reply.body.res;
    size_t payload = wc.byte_len - sizeof(reply);
    size_t expected = op.cmd == RAWSTOR_CMD_READ && result > 0 ? result : 0;
    if (!op.completion || op.result || op.cmd != reply.head.cmd ||
        result == INT32_MIN || result > static_cast<int32_t>(op.size) ||
        payload != expected) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    if (payload) {
        rawstd_iovec_from_buf(
            const_cast<iovec*>(op.iov), op.niov, 0, buf.data, payload
        );
    }
    _qp->post_recv(wc.wr_id);
    op.result = result;
    _complete(op);
}

rawstd::Task<size_t> ClientSession::_io(
    RawstorCommandType cmd, const iovec* iov, unsigned int niov, size_t size,
    uint64_t offset, uint8_t flags, uint64_t epoch
) {
    if (size > payload_limit() || rawstd_iovec_size(iov, niov) < size) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (error()) {
        RAWSTD_THROW_SYSTEM_ERROR(error());
    }
    co_await _credits.acquire();
    if (error()) {
        RAWSTD_THROW_SYSTEM_ERROR(error());
    }

    try {
        if (_check_credentials) {
            _check_credentials();
        }
    } catch (...) {
        _credits.release();
        throw;
    }

    auto* op = std::find_if(
        _ops.data(), _ops.data() + _qp->credits(),
        [](const Operation& candidate) { return !candidate.completion; }
    );
    auto index = static_cast<uint16_t>(op - _ops.data());
    rawstd::CallbackAwaitable<size_t> completion;
    *op = {&completion, iov, niov, cmd, size, false, {}};

    RawstorFrameIO request{};
    request.head = {RAWSTOR_MAGIC, cmd, index};
    request.payload.offset = offset;
    request.payload.len = static_cast<uint32_t>(size);
    request.payload.flags = flags;
    request.payload.epoch = epoch;
    auto buf = _qp->send_buffer(index);
    std::memcpy(buf.header, &request, sizeof(request));
    uint32_t payload = cmd == RAWSTOR_CMD_WRITE ? size : 0;
    if (payload) {
        rawstd_iovec_to_buf(iov, niov, 0, buf.data, payload);
    }
    try {
        _qp->post_send(index, payload);
    } catch (...) {
        close(ECONNRESET);
    }
    co_return co_await completion;
}

rawstd::Task<size_t>
ClientSession::pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) {
    iovec iov{buf, size};
    co_return co_await preadv(&iov, 1, size, offset, epoch);
}

rawstd::Task<size_t> ClientSession::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset, uint64_t epoch
) {
    return _io(RAWSTOR_CMD_READ, iov, niov, size, offset, 0, epoch);
}

rawstd::Task<size_t> ClientSession::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch,
    bool resync
) {
    iovec iov{const_cast<void*>(buf), size};
    uint8_t flags =
        (sync ? RAWSTOR_FLAG_SYNC : 0) | (resync ? RAWSTOR_FLAG_RESYNC : 0);
    co_return co_await _io(
        RAWSTOR_CMD_WRITE, &iov, 1, size, offset, flags, epoch
    );
}

rawstd::Task<size_t> ClientSession::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
    bool sync, uint64_t epoch
) {
    return _io(
        RAWSTOR_CMD_WRITE, iov, niov, size, offset,
        sync ? RAWSTOR_FLAG_SYNC : 0, epoch
    );
}

} // namespace rawrdma
