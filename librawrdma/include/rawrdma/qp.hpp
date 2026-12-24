#ifndef RAWRDMA_QP_HPP
#define RAWRDMA_QP_HPP

#include <rawrdma/device.hpp>

#include <rawio/queue.hpp>
#include <rawstd/coro.hpp>
#include <rawstor/protocol.h>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <memory>

namespace rawrdma {

// One RC QP, completion queue and registered pair of SEND/RECV rings.
class Qp final : public std::enable_shared_from_this<Qp> {
public:
    static constexpr uint16_t max_credits = 32;
    static constexpr uint32_t max_payload = 16 * 1024;

    struct Buffer {
        unsigned char* header;
        unsigned char* data;
    };

    using Completion = std::function<void(const ibv_wc&)>;
    using Failure = std::function<void(int)>;

private:
    static constexpr size_t header_size = 64;
    static constexpr size_t header_area = 4096;
    static_assert(2 * max_credits * header_size <= header_area);

    rawio::Queue& _queue;
    std::unique_ptr<Device> _device;
    std::unique_ptr<ibv_comp_channel, decltype(&ibv_destroy_comp_channel)>
        _channel{nullptr, ibv_destroy_comp_channel};
    std::unique_ptr<ibv_cq, decltype(&ibv_destroy_cq)> _cq{
        nullptr, ibv_destroy_cq
    };
    std::unique_ptr<unsigned char, decltype(&std::free)> _arena{
        nullptr, std::free
    };
    std::unique_ptr<ibv_mr, decltype(&ibv_dereg_mr)> _mr{nullptr, ibv_dereg_mr};
    std::unique_ptr<ibv_qp, decltype(&ibv_destroy_qp)> _qp{
        nullptr, ibv_destroy_qp
    };

    Completion _on_completion;
    Failure _on_failure;
    uint32_t _psn = 0;
    uint32_t _payload_limit = max_payload;
    uint32_t _recv_header;
    uint32_t _send_header;
    uint16_t _credits;
    const uint16_t _capacity;
    bool _polling = false;
    int _error = 0;

    Buffer _buffer(size_t index) const noexcept;
    void _drain_cq();
    void _drain_async_events();
    void _stop_polling() noexcept;
    static rawstd::DetachedTask
    _poll(std::weak_ptr<Qp> weak, rawio::Queue& queue, int fd, bool async);

public:
    Qp(rawio::Queue& queue, std::unique_ptr<Device> device,
       uint32_t recv_header, uint32_t send_header,
       uint16_t credits = max_credits);
    ~Qp();

    RawstorFrameRdmaConnectPayload local_params() const noexcept;
    void connect(
        const RawstorFrameRdmaConnectPayload& remote, Completion on_completion,
        Failure on_failure
    );
    void close(int error) noexcept;

    Buffer recv_buffer(size_t index) const noexcept { return _buffer(index); }
    Buffer send_buffer(size_t index) const noexcept {
        return _buffer(_capacity + index);
    }
    void post_recv(size_t index);
    void post_send(size_t index, uint32_t payload);

    uint16_t credits() const noexcept { return _credits; }
    uint32_t payload_limit() const noexcept { return _payload_limit; }
    int error() const noexcept { return _error; }
};

} // namespace rawrdma

#endif // RAWRDMA_QP_HPP
