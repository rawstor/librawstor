#pragma once

#include <rawlogstore/block_device.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <random>
#include <vector>

namespace rawlog {

// Pure in-RAM block device for engine tests.
class MemBlockDevice final : public BlockDevice {
public:
    explicit MemBlockDevice(uint64_t size_bytes);
    uint64_t size() const override { return data_.size(); }
    bool pread_exact(uint64_t offset, void* buf, size_t len) override;
    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override;
    bool submit_batch(const std::vector<IoRequest>& reqs) override;
    bool flush() override { return true; }

private:
    std::vector<uint8_t> data_;
};

// Crash / power-loss simulator with an ordered random subset of surviving
// writes and torn 4 KiB sectors.
class FaultInjectDevice final : public BlockDevice {
public:
    explicit FaultInjectDevice(uint64_t size_bytes);
    explicit FaultInjectDevice(std::vector<uint8_t> initial_durable);

    uint64_t size() const override { return durable_.size(); }
    bool pread_exact(uint64_t offset, void* buf, size_t len) override;
    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override;
    bool submit_batch(const std::vector<IoRequest>& reqs) override;
    bool flush() override;

    size_t pending_write_count() const { return pending_.size(); }

    // Inspect the volatile writes before each durability boundary.
    std::function<void()> before_flush;
    size_t pending_sector_count() const;
    std::unique_ptr<FaultInjectDevice>
    simulate_power_loss(const std::function<bool(size_t)>& keep_sector) const;

    // Creates a post-crash disk image by applying an ordered random subset of
    // unflushed 4 KiB blocks, simulating partial writeback and torn multi-block
    // writes.
    std::unique_ptr<FaultInjectDevice>
    simulate_power_loss(std::mt19937_64& rng) const;

    // Creates a post-crash disk image where NO unflushed writes survived (pure
    // durable state).
    std::unique_ptr<FaultInjectDevice> simulate_clean_power_loss() const;

private:
    struct PendingWrite {
        uint64_t offset;
        std::vector<uint8_t> data;
    };

    std::vector<uint8_t> durable_;
    std::vector<uint8_t>
        visible_; // durable_ + all pending_ (what live OS reads see)
    std::vector<PendingWrite> pending_;
};

} // namespace rawlog
