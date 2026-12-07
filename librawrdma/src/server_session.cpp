#include <rawrdma/server_session.hpp>

#include <rawstd/gpp.hpp>

#include <cerrno>
#include <cstring>

namespace rawrdma {

ServerSession::ServerSession(
    rawio::Queue& queue, std::unique_ptr<Device> device,
    RequestHandler on_request, Qp::Failure on_failure, uint16_t credits
) :
    _qp(std::make_shared<Qp>(
        queue, std::move(device), sizeof(RawstorFrameIO),
        sizeof(RawstorFrameResponse), credits
    )),
    _on_request(std::move(on_request)),
    _on_failure(std::move(on_failure)) {
}

RawstorFrameRdmaConnectPayload
ServerSession::accept(const RawstorFrameRdmaConnectPayload& remote) {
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
    return _qp->local_params();
}

void ServerSession::_fail(int error) noexcept {
    for (auto& send : _sending) {
        if (send.running()) {
            send.end();
        }
    }
    if (_on_failure) {
        _on_failure(error);
    }
}

void ServerSession::_on_completion(const ibv_wc& wc) {
    size_t index = wc.wr_id;
    if (index >= _qp->credits()) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    if (wc.opcode == IBV_WC_SEND && _sending[index].running()) {
        _sending[index].end();
        return;
    }
    if (wc.opcode != IBV_WC_RECV || wc.byte_len < sizeof(RawstorFrameIO)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }

    RawstorFrameIO req;
    std::memcpy(&req, _qp->recv_buffer(index).header, sizeof(req));
    auto cmd = req.head.cmd;
    auto cid = req.head.cid;
    size_t payload = wc.byte_len - sizeof(req);
    size_t expected = cmd == RAWSTOR_CMD_WRITE ? req.payload.len : 0;
    if (req.head.magic != RAWSTOR_MAGIC || cid >= _qp->credits() ||
        _requests[cid] ||
        (cmd != RAWSTOR_CMD_READ && cmd != RAWSTOR_CMD_WRITE) ||
        req.payload.len > _qp->payload_limit() || payload != expected) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    _requests.set(cid);
    _serve(shared_from_this(), index, req);
}

rawstd::DetachedTask ServerSession::_serve(
    std::shared_ptr<ServerSession> self, size_t index, RawstorFrameIO req
) {
    try {
        auto& qp = *self->_qp;
        auto& sending = self->_sending[index];
        // A RECV can arrive before the SEND CQE of the previous reply.
        co_await sending.settle();
        if (qp.error()) {
            co_return;
        }

        auto reply_buf = qp.send_buffer(index);
        bool read = req.head.cmd == RAWSTOR_CMD_READ;
        void* data = read ? reply_buf.data : qp.recv_buffer(index).data;
        int32_t result;
        try {
            auto done = co_await self->_on_request(req, data);
            result =
                done <= req.payload.len ? static_cast<int32_t>(done) : -EIO;
        } catch (const std::system_error& error) {
            result = -error.code().value();
        }
        if (qp.error()) {
            co_return;
        }

        RawstorFrameResponse reply{req.head, {.hash = 0, .res = result}};
        std::memcpy(reply_buf.header, &reply, sizeof(reply));
        self->_requests.reset(req.head.cid);
        sending.begin();
        qp.post_recv(index);
        qp.post_send(index, read && result > 0 ? result : 0);
    } catch (...) {
        self->close(ECONNRESET);
    }
}

} // namespace rawrdma
