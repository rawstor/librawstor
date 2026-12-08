#include <rawrdma/device.hpp>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <sstream>

namespace {

bool is_ipv4_mapped_gid(const ibv_gid& gid) noexcept {
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0,    0,
                                       0, 0, 0, 0, 0xff, 0xff};
    return std::memcmp(gid.raw, prefix, sizeof(prefix)) == 0 &&
           !(gid.raw[12] == 0 && gid.raw[13] == 0 && gid.raw[14] == 0 &&
             gid.raw[15] == 0);
}

bool is_zero_gid(const ibv_gid& gid) noexcept {
    for (uint8_t b : gid.raw) {
        if (b != 0) {
            return false;
        }
    }
    return true;
}

bool is_roce_v2_gid(const char* dev_name, uint8_t port_num, int gid_index) {
    std::ostringstream oss;
    oss << "/sys/class/infiniband/" << dev_name << "/ports/"
        << static_cast<unsigned int>(port_num) << "/gid_attrs/types/"
        << gid_index;
    std::ifstream f(oss.str());
    if (!f) {
        return false;
    }
    std::string line;
    std::getline(f, line);
    return line.find("RoCE v2") != std::string::npos;
}

// Higher score wins: RoCEv2 IPv4 > RoCEv2 IPv6 > RoCEv1 IPv4 > RoCEv1 IPv6.
int score_gid(
    const char* dev_name, uint8_t port_num, int idx, const ibv_gid& gid,
    bool is_roce
) {
    if (is_zero_gid(gid)) {
        return -1;
    }
    if (!is_roce) {
        return 10;
    }
    bool v2 = is_roce_v2_gid(dev_name, port_num, idx);
    bool v4 = is_ipv4_mapped_gid(gid);
    if (v2 && v4) {
        return 40;
    }
    if (v2) {
        return 30;
    }
    if (v4) {
        return 20;
    }
    return 10;
}

} // namespace

namespace rawrdma {

ibv_mtu bytes_to_ibv_mtu(uint16_t bytes) noexcept {
    if (bytes >= 4096) {
        return IBV_MTU_4096;
    }
    if (bytes >= 2048) {
        return IBV_MTU_2048;
    }
    if (bytes >= 1024) {
        return IBV_MTU_1024;
    }
    if (bytes >= 512) {
        return IBV_MTU_512;
    }
    return IBV_MTU_256;
}

Device::Device(
    ibv_context* ctx, ibv_pd* pd, uint8_t port_num, uint8_t gid_index,
    ibv_gid gid, uint16_t lid, ibv_mtu mtu, bool is_roce
) noexcept :
    _ctx(ctx),
    _pd(pd),
    _port_num(port_num),
    _gid_index(gid_index),
    _gid(gid),
    _lid(lid),
    _mtu(mtu),
    _is_roce(is_roce) {
}

Device::~Device() {
    ibv_dealloc_pd(_pd);
    ibv_close_device(_ctx);
}

std::unique_ptr<Device> Device::open(const std::string& dev_name) {
    int count = 0;
    std::unique_ptr<ibv_device*, decltype(&ibv_free_device_list)> devices(
        ibv_get_device_list(&count), ibv_free_device_list
    );
    for (int i = 0; devices && i < count; ++i) {
        ibv_device* device = devices.get()[i];
        const char* name = ibv_get_device_name(device);
        if (!dev_name.empty() && dev_name != name) {
            continue;
        }
        std::unique_ptr<ibv_context, decltype(&ibv_close_device)> ctx(
            ibv_open_device(device), ibv_close_device
        );
        ibv_device_attr attr{};
        if (!ctx || ibv_query_device(ctx.get(), &attr) != 0) {
            continue;
        }
        for (int port = 1; port <= attr.phys_port_cnt; ++port) {
            ibv_port_attr info{};
            if (ibv_query_port(ctx.get(), port, &info) != 0 ||
                info.state != IBV_PORT_ACTIVE) {
                continue;
            }
            bool roce = info.link_layer == IBV_LINK_LAYER_ETHERNET;
            int best_index = -1;
            int best_score = -1;
            ibv_gid best_gid{};
            for (int index = 0; index < std::min<int>(info.gid_tbl_len, 256);
                 ++index) {
                ibv_gid gid{};
                if (ibv_query_gid(ctx.get(), port, index, &gid) == 0) {
                    int score = score_gid(name, port, index, gid, roce);
                    if (score > best_score) {
                        best_index = index;
                        best_score = score;
                        best_gid = gid;
                    }
                }
            }
            if (best_index == -1) {
                continue;
            }
            std::unique_ptr<ibv_pd, decltype(&ibv_dealloc_pd)> pd(
                ibv_alloc_pd(ctx.get()), ibv_dealloc_pd
            );
            if (!pd) {
                continue;
            }
            // Ownership transfers once the allocation succeeds.
            return std::unique_ptr<Device>(new Device(
                ctx.release(), pd.release(), port, best_index, best_gid,
                info.lid, info.active_mtu, roce
            ));
        }
    }
    return nullptr;
}

} // namespace rawrdma
