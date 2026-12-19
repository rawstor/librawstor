#include "test_devices.hpp"

#include <algorithm>
#include <cstring>
#include <utility>

namespace rawlog {

// ---------------- MemBlockDevice ----------------

MemBlockDevice::MemBlockDevice(uint64_t size_bytes) : data_(size_bytes, 0) {
}

bool MemBlockDevice::pread_exact(uint64_t offset, void* buf, size_t len) {
    if (offset > data_.size() || len > data_.size() - offset)
        return false;
    std::memcpy(buf, data_.data() + offset, len);
    return true;
}

bool MemBlockDevice::pwrite_exact(
    uint64_t offset, const void* buf, size_t len
) {
    if (offset > data_.size() || len > data_.size() - offset)
        return false;
    std::memcpy(data_.data() + offset, buf, len);
    return true;
}

bool MemBlockDevice::submit_batch(const std::vector<IoRequest>& reqs) {
    for (const auto& r : reqs) {
        if (r.op == IoRequest::Op::READ) {
            if (!pread_exact(r.offset, r.buf, r.length))
                return false;
        } else {
            if (!pwrite_exact(r.offset, r.buf, r.length))
                return false;
        }
    }
    return true;
}

// ---------------- FaultInjectDevice ----------------

FaultInjectDevice::FaultInjectDevice(uint64_t size_bytes) :
    durable_(size_bytes, 0),
    visible_(size_bytes, 0) {
}

FaultInjectDevice::FaultInjectDevice(std::vector<uint8_t> initial_durable) :
    durable_(std::move(initial_durable)),
    visible_(durable_) {
}

bool FaultInjectDevice::pread_exact(uint64_t offset, void* buf, size_t len) {
    if (offset > visible_.size() || len > visible_.size() - offset)
        return false;
    std::memcpy(buf, visible_.data() + offset, len);
    return true;
}

bool FaultInjectDevice::pwrite_exact(
    uint64_t offset, const void* buf, size_t len
) {
    if (offset > visible_.size() || len > visible_.size() - offset)
        return false;
    std::memcpy(visible_.data() + offset, buf, len);
    PendingWrite pw;
    pw.offset = offset;
    pw.data.resize(len);
    std::memcpy(pw.data.data(), buf, len);
    pending_.push_back(std::move(pw));
    return true;
}

bool FaultInjectDevice::submit_batch(const std::vector<IoRequest>& reqs) {
    for (const auto& r : reqs) {
        if (r.op == IoRequest::Op::READ) {
            if (!pread_exact(r.offset, r.buf, r.length))
                return false;
        } else {
            if (!pwrite_exact(r.offset, r.buf, r.length))
                return false;
        }
    }
    return true;
}

bool FaultInjectDevice::flush() {
    if (before_flush)
        before_flush();
    for (const auto& pw : pending_) {
        std::memcpy(
            durable_.data() + pw.offset, pw.data.data(), pw.data.size()
        );
    }
    pending_.clear();
    visible_ = durable_;
    return true;
}

std::unique_ptr<FaultInjectDevice>
FaultInjectDevice::simulate_power_loss(std::mt19937_64& rng) const {
    std::uniform_real_distribution<double> prob(0.0, 1.0);
    const double keep = prob(rng);
    return simulate_power_loss([&](size_t) { return prob(rng) < keep; });
}

size_t FaultInjectDevice::pending_sector_count() const {
    size_t count = 0;
    for (const auto& pw : pending_)
        count += (pw.data.size() + 4095) / 4096;
    return count;
}

std::unique_ptr<FaultInjectDevice> FaultInjectDevice::simulate_power_loss(
    const std::function<bool(size_t)>& keep_sector
) const {
    std::vector<uint8_t> crashed = durable_;
    size_t index = 0;
    for (const auto& pw : pending_) {
        for (size_t pos = 0; pos < pw.data.size(); pos += 4096) {
            if (keep_sector(index++)) {
                const auto len = std::min<size_t>(4096, pw.data.size() - pos);
                std::memcpy(
                    crashed.data() + pw.offset + pos, pw.data.data() + pos, len
                );
            }
        }
    }
    return std::make_unique<FaultInjectDevice>(std::move(crashed));
}

std::unique_ptr<FaultInjectDevice>
FaultInjectDevice::simulate_clean_power_loss() const {
    return std::make_unique<FaultInjectDevice>(durable_);
}

} // namespace rawlog
