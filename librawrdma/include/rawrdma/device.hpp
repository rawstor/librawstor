#ifndef RAWRDMA_DEVICE_HPP
#define RAWRDMA_DEVICE_HPP

#include <infiniband/verbs.h>

#include <cstdint>
#include <memory>
#include <string>

namespace rawrdma {

class Device final {
private:
    ibv_context* _ctx;
    ibv_pd* _pd;
    uint8_t _port_num;
    uint8_t _gid_index;
    ibv_gid _gid;
    uint16_t _lid;
    ibv_mtu _mtu;
    bool _is_roce;

    Device(
        ibv_context* ctx, ibv_pd* pd, uint8_t port_num, uint8_t gid_index,
        ibv_gid gid, uint16_t lid, ibv_mtu mtu, bool is_roce
    ) noexcept;

public:
    Device(const Device&) = delete;
    Device(Device&&) = delete;
    ~Device();
    Device& operator=(const Device&) = delete;
    Device& operator=(Device&&) = delete;

    // Opens the requested RDMA device (or auto-selects the first active port,
    // preferring RoCEv2 IPv4 GIDs). Returns nullptr if no usable RDMA device is
    // available on this host.
    static std::unique_ptr<Device> open(const std::string& dev_name = {});

    inline ibv_context* context() const noexcept { return _ctx; }
    inline ibv_pd* pd() const noexcept { return _pd; }
    inline uint8_t port_num() const noexcept { return _port_num; }
    inline uint8_t gid_index() const noexcept { return _gid_index; }
    inline const ibv_gid& gid() const noexcept { return _gid; }
    inline uint16_t lid() const noexcept { return _lid; }
    inline ibv_mtu mtu() const noexcept { return _mtu; }
    inline uint16_t mtu_bytes() const noexcept {
        return static_cast<uint16_t>(128u << static_cast<unsigned int>(_mtu));
    }
    inline bool is_roce() const noexcept { return _is_roce; }
};

ibv_mtu bytes_to_ibv_mtu(uint16_t bytes) noexcept;

} // namespace rawrdma

#endif // RAWRDMA_DEVICE_HPP
