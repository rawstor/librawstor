#include <rawrdma/qp.hpp>

#include <rawio/awaitable.hpp>
#include <rawstd/gpp.hpp>

#include <fcntl.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/random.h>

#include <algorithm>
#include <cerrno>
#include <cstring>

namespace {

void set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        RAWSTD_THROW_ERRNO();
    }
}

uint32_t random_psn() {
    uint32_t psn;
    if (getrandom(&psn, sizeof(psn), 0) != sizeof(psn)) {
        RAWSTD_THROW_ERRNO();
    }
    return psn & 0xffffffu;
}

ibv_sge sge(const void* buf, uint32_t size, uint32_t lkey) {
    return {reinterpret_cast<uint64_t>(buf), size, lkey};
}

} // namespace

namespace rawrdma {

Qp::Qp(
    rawio::Queue& queue, std::unique_ptr<Device> device, uint32_t recv_header,
    uint32_t send_header, uint16_t credits
) :
    _queue(queue),
    _device(std::move(device)),
    _psn(random_psn()),
    _recv_header(recv_header),
    _send_header(send_header),
    _credits(credits),
    _capacity(credits) {
    if (!_device || credits == 0 || credits > max_credits ||
        recv_header > header_size || send_header > header_size) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    _channel.reset(ibv_create_comp_channel(_device->context()));
    if (!_channel) {
        RAWSTD_THROW_ERRNO();
    }
    set_nonblocking(_channel->fd);
    set_nonblocking(_device->context()->async_fd);

    // Every outstanding SEND and RECV contributes at most one CQE.
    _cq.reset(ibv_create_cq(
        _device->context(), 2 * credits, nullptr, _channel.get(), 0
    ));
    if (!_cq) {
        RAWSTD_THROW_ERRNO();
    }

    auto size = header_area + 2 * credits * max_payload;
    void* memory = nullptr;
    if (int error = posix_memalign(&memory, header_area, size)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    _arena.reset(static_cast<unsigned char*>(memory));
    (void)madvise(memory, size, MADV_DONTDUMP);
    _mr.reset(ibv_reg_mr(_device->pd(), memory, size, IBV_ACCESS_LOCAL_WRITE));
    if (!_mr) {
        RAWSTD_THROW_ERRNO();
    }

    ibv_qp_init_attr params{};
    params.send_cq = _cq.get();
    params.recv_cq = _cq.get();
    params.qp_type = IBV_QPT_RC;
    params.cap.max_send_wr = credits;
    params.cap.max_recv_wr = credits;
    params.cap.max_send_sge = 2;
    params.cap.max_recv_sge = 2;
    params.sq_sig_all = 1;
    _qp.reset(ibv_create_qp(_device->pd(), &params));
    if (!_qp) {
        RAWSTD_THROW_ERRNO();
    }

    ibv_qp_attr init{};
    init.qp_state = IBV_QPS_INIT;
    init.port_num = _device->port_num();
    if (int error = ibv_modify_qp(
            _qp.get(), &init,
            IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS
        )) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
}

Qp::~Qp() {
    _stop_polling();
}

RawstorFrameRdmaConnectPayload Qp::local_params() const noexcept {
    RawstorFrameRdmaConnectPayload params{};
    std::memcpy(params.gid, _device->gid().raw, sizeof(params.gid));
    params.qpn = _qp->qp_num;
    params.psn = _psn;
    params.max_payload = _payload_limit;
    params.lid = _device->lid();
    params.mtu = _device->mtu_bytes();
    params.credits = _credits;
    return params;
}

void Qp::connect(
    const RawstorFrameRdmaConnectPayload& remote, Completion on_completion,
    Failure on_failure
) {
    if (remote.credits == 0 || remote.max_payload == 0 || remote.qpn == 0 ||
        remote.qpn > 0xffffffu || remote.psn > 0xffffffu) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    _credits = std::min(_credits, static_cast<uint16_t>(remote.credits));
    _payload_limit = std::min(_payload_limit, uint32_t{remote.max_payload});
    for (size_t index = 0; index < _credits; ++index) {
        post_recv(index);
    }

    ibv_qp_attr rtr{};
    rtr.qp_state = IBV_QPS_RTR;
    rtr.path_mtu = std::min(_device->mtu(), bytes_to_ibv_mtu(remote.mtu));
    rtr.dest_qp_num = remote.qpn;
    rtr.rq_psn = remote.psn;
    rtr.min_rnr_timer = 12;
    rtr.ah_attr.dlid = remote.lid;
    rtr.ah_attr.port_num = _device->port_num();
    if (_device->is_roce()) {
        rtr.ah_attr.is_global = 1;
        std::memcpy(rtr.ah_attr.grh.dgid.raw, remote.gid, 16);
        rtr.ah_attr.grh.sgid_index = _device->gid_index();
        rtr.ah_attr.grh.hop_limit = 64;
    }
    if (int error = ibv_modify_qp(
            _qp.get(), &rtr,
            IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN |
                IBV_QP_RQ_PSN | IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER
        )) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }

    ibv_qp_attr rts{};
    rts.qp_state = IBV_QPS_RTS;
    rts.timeout = 14;
    rts.retry_cnt = 7;
    rts.rnr_retry = 3;
    rts.sq_psn = _psn;
    if (int error = ibv_modify_qp(
            _qp.get(), &rts,
            IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT |
                IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN | IBV_QP_MAX_QP_RD_ATOMIC
        )) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }

    if (int error = ibv_req_notify_cq(_cq.get(), 0)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    _on_completion = std::move(on_completion);
    _on_failure = std::move(on_failure);
    _polling = true;
    _poll(weak_from_this(), _queue, _channel->fd, false);
    if (_error) {
        RAWSTD_THROW_SYSTEM_ERROR(_error);
    }
    _poll(weak_from_this(), _queue, _device->context()->async_fd, true);
    if (_error) {
        RAWSTD_THROW_SYSTEM_ERROR(_error);
    }
}

Qp::Buffer Qp::_buffer(size_t index) const noexcept {
    return {
        _arena.get() + index * header_size,
        _arena.get() + header_area + index * max_payload
    };
}

void Qp::post_recv(size_t index) {
    auto buf = recv_buffer(index);
    ibv_sge spans[] = {
        sge(buf.header, _recv_header, _mr->lkey),
        sge(buf.data, _payload_limit, _mr->lkey),
    };
    ibv_recv_wr wr{};
    wr.wr_id = index;
    wr.sg_list = spans;
    wr.num_sge = 2;
    ibv_recv_wr* bad;
    if (int error = ibv_post_recv(_qp.get(), &wr, &bad)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
}

void Qp::post_send(size_t index, uint32_t payload) {
    auto buf = send_buffer(index);
    ibv_sge spans[] = {
        sge(buf.header, _send_header, _mr->lkey),
        sge(buf.data, payload, _mr->lkey),
    };
    ibv_send_wr wr{};
    wr.wr_id = index;
    wr.opcode = IBV_WR_SEND;
    wr.sg_list = spans;
    wr.num_sge = payload ? 2 : 1;
    ibv_send_wr* bad;
    if (int error = ibv_post_send(_qp.get(), &wr, &bad)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
}

void Qp::_stop_polling() noexcept {
    if (!_polling) {
        return;
    }
    _polling = false;
    for (int fd : {_channel->fd, _device->context()->async_fd}) {
        try {
            (void)_queue.cancel(fd);
        } catch (const std::system_error&) {
        }
    }
}

void Qp::close(int error) noexcept {
    if (!_qp) {
        return;
    }
    _error = error > 0 ? error : EIO;
    _qp.reset();
    _stop_polling();
    if (_on_failure) {
        _on_failure(_error);
    }
}

rawstd::DetachedTask
Qp::_poll(std::weak_ptr<Qp> weak, rawio::Queue& queue, int fd, bool async) {
    try {
        for (;;) {
            co_await queue.poll(fd, POLLIN);
            auto qp = weak.lock();
            if (!qp || qp->_error) {
                co_return;
            }
            if (async) {
                qp->_drain_async_events();
            } else {
                qp->_drain_cq();
            }
            if (qp->_error) {
                co_return;
            }
        }
    } catch (const std::system_error& error) {
        if (auto qp = weak.lock()) {
            qp->close(error.code().value());
        }
    } catch (...) {
        if (auto qp = weak.lock()) {
            qp->close(EIO);
        }
    }
}

void Qp::_drain_cq() {
    ibv_cq* cq;
    void* context;
    unsigned int events = 0;
    while (ibv_get_cq_event(_channel.get(), &cq, &context) == 0) {
        ++events;
    }
    int error = errno;
    if (events) {
        ibv_ack_cq_events(_cq.get(), events);
    }
    if (error != EAGAIN && error != EINTR) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    if (int rc = ibv_req_notify_cq(_cq.get(), 0)) {
        RAWSTD_THROW_SYSTEM_ERROR(rc);
    }

    ibv_wc completions[2 * max_credits];
    int count = ibv_poll_cq(_cq.get(), 2 * max_credits, completions);
    if (count < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    for (int i = 0; i < count && !_error; ++i) {
        if (completions[i].status != IBV_WC_SUCCESS) {
            close(ECONNRESET);
            return;
        }
        _on_completion(completions[i]);
    }
}

void Qp::_drain_async_events() {
    ibv_async_event event;
    while (ibv_get_async_event(_device->context(), &event) == 0) {
        auto type = event.event_type;
        ibv_ack_async_event(&event);
        switch (type) {
        case IBV_EVENT_CQ_ERR:
        case IBV_EVENT_DEVICE_FATAL:
        case IBV_EVENT_PORT_ERR:
        case IBV_EVENT_QP_FATAL:
        case IBV_EVENT_QP_REQ_ERR:
        case IBV_EVENT_QP_ACCESS_ERR:
            close(ECONNRESET);
            return;
        default:
            break;
        }
    }
    if (errno != EAGAIN && errno != EINTR) {
        RAWSTD_THROW_ERRNO();
    }
}

} // namespace rawrdma
