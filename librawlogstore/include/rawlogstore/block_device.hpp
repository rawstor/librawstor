#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace rawlog {

struct IoRequest {
    enum class Op : uint8_t { READ, WRITE };
    Op op = Op::READ;
    uint64_t offset = 0;
    uint32_t length = 0;
    void* buf = nullptr;
};

// Non-blocking async I/O queue interface mirroring librawstor's rawio::Queue
// (allows OST worker threads to pass their own io_uring event loop directly
// into Store).
class AsyncIoQueue {
public:
    virtual ~AsyncIoQueue() = default;
    virtual void pread(
        uint64_t offset, void* buf, size_t len, std::function<void(int err)> cb
    ) = 0;
    virtual void pwrite(
        uint64_t offset, const void* buf, size_t len,
        std::function<void(int err)> cb
    ) = 0;
    virtual void submit_batch(
        const std::vector<IoRequest>& reqs, std::function<void(int err)> cb
    );
    virtual void fsync(std::function<void(int err)> cb) = 0;
    virtual size_t submit_and_poll(size_t min_complete = 0) = 0;
    // Identifies the underlying event loop so multiple adapters on the same
    // loop (e.g. multiple Backend handles on one OST worker's rawio::Queue)
    // share the flush lane.
    virtual const void* loop_key() const { return this; }
};

class BlockDevice {
public:
    virtual ~BlockDevice() = default;
    virtual uint64_t size() const = 0;
    virtual bool pread_exact(uint64_t offset, void* buf, size_t len) = 0;
    virtual bool pwrite_exact(uint64_t offset, const void* buf, size_t len) = 0;
    virtual bool submit_batch(const std::vector<IoRequest>& reqs) = 0;
    virtual bool flush() = 0;
};

// Pure in-RAM block device (measures pure engine/software path without kernel
// syscalls)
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

// Real io_uring file / block device backend (supports O_DIRECT with fallback
// for tmpfs). Thread-safe: lazily creates a dedicated io_uring ring per worker
// thread sharing fd_.
class IoUringDevice final : public BlockDevice {
public:
    IoUringDevice(
        const std::string& path, uint64_t size_bytes, bool direct_io = true,
        uint32_t queue_depth = 256
    );
    ~IoUringDevice() override;

    IoUringDevice(const IoUringDevice&) = delete;
    IoUringDevice& operator=(const IoUringDevice&) = delete;

    uint64_t size() const override { return size_bytes_; }
    bool direct_io() const { return direct_io_; }
    int fd() const { return fd_; }
    bool pread_exact(uint64_t offset, void* buf, size_t len) override;
    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override;
    bool submit_batch(const std::vector<IoRequest>& reqs) override;
    bool flush() override;

private:
    struct ThreadRing;
    ThreadRing* get_thread_ring();

    int fd_ = -1;
    uint64_t size_bytes_ = 0;
    bool direct_io_ = false;
    uint32_t queue_depth_ = 256;
    uint64_t instance_id_ = 0;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Crash / power-loss simulator with arbitrary write reordering and torn 4 KiB
// writes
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

    // Creates a post-crash disk image by applying a random subset of unflushed
    // 4 KiB blocks in arbitrary order (simulating NVMe cache reordering & torn
    // multi-block writes).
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

// Standalone non-blocking io_uring AsyncIoQueue (1-to-1 mirror of rawio::Queue
// for OST integration)
class IoUringAsyncQueue final : public AsyncIoQueue {
public:
    IoUringAsyncQueue(int fd, uint32_t queue_depth = 256);
    ~IoUringAsyncQueue() override;

    IoUringAsyncQueue(const IoUringAsyncQueue&) = delete;
    IoUringAsyncQueue& operator=(const IoUringAsyncQueue&) = delete;

    void pread(
        uint64_t offset, void* buf, size_t len, std::function<void(int err)> cb
    ) override;
    void pwrite(
        uint64_t offset, const void* buf, size_t len,
        std::function<void(int err)> cb
    ) override;
    void fsync(std::function<void(int err)> cb) override;
    size_t submit_and_poll(size_t min_complete = 0) override;

private:
    struct PendingOp {
        std::function<void(int)> cb;
        size_t expected_bytes = 0;
        bool is_fsync = false;
    };
    int fd_ = -1;
    void* ring_ = nullptr;
};

// Adapter wrapping any synchronous BlockDevice (e.g. MemBlockDevice /
// FaultInjectDevice) as AsyncIoQueue
class SyncAsyncQueueAdapter final : public AsyncIoQueue {
public:
    explicit SyncAsyncQueueAdapter(BlockDevice* dev) : dev_(dev) {}
    void pread(
        uint64_t offset, void* buf, size_t len, std::function<void(int err)> cb
    ) override {
        bool ok = dev_->pread_exact(offset, buf, len);
        cb(ok ? 0 : -EIO);
    }
    void pwrite(
        uint64_t offset, const void* buf, size_t len,
        std::function<void(int err)> cb
    ) override {
        bool ok = dev_->pwrite_exact(offset, buf, len);
        cb(ok ? 0 : -EIO);
    }
    void submit_batch(
        const std::vector<IoRequest>& reqs, std::function<void(int err)> cb
    ) override {
        bool ok = dev_->submit_batch(reqs);
        cb(ok ? 0 : -EIO);
    }
    void fsync(std::function<void(int err)> cb) override {
        bool ok = dev_->flush();
        cb(ok ? 0 : -EIO);
    }
    size_t submit_and_poll(size_t) override { return 0; }

private:
    BlockDevice* dev_;
};

// Aligned buffer helper for O_DIRECT
struct AlignedBuffer {
    void* ptr = nullptr;
    size_t size = 0;

    AlignedBuffer() = default;
    explicit AlignedBuffer(size_t n, size_t align = 4096);
    ~AlignedBuffer();

    AlignedBuffer(const AlignedBuffer&) = delete;
    AlignedBuffer& operator=(const AlignedBuffer&) = delete;
    AlignedBuffer(AlignedBuffer&& other) noexcept;
    AlignedBuffer& operator=(AlignedBuffer&& other) noexcept;

    uint8_t* bytes() { return static_cast<uint8_t*>(ptr); }
    const uint8_t* bytes() const { return static_cast<const uint8_t*>(ptr); }
};

} // namespace rawlog
