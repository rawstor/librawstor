#pragma once

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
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
class AsyncCompletion {
public:
    virtual ~AsyncCompletion() = default;
    virtual void complete(int err) = 0;
};

class AsyncIoQueue {
public:
    virtual ~AsyncIoQueue() = default;
    virtual std::shared_ptr<AsyncCompletion>
    make_completion(std::function<void(int err)> cb);
    // A request either throws before acceptance or calls its callback once,
    // possibly inline. A batch retains its buffers until all accepted requests
    // finish, including when submission of a later request throws.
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

// Real io_uring file / block device backend (supports O_DIRECT with fallback
// for tmpfs). Thread-safe: lazily creates a dedicated io_uring ring per worker
// thread sharing fd_.
class IoUringDevice final : public BlockDevice {
public:
    // A zero size opens at the current capacity without growing the file.
    IoUringDevice(
        const std::string& path, uint64_t size_bytes, bool direct_io = true,
        uint32_t queue_depth = 256
    );
    ~IoUringDevice() override;

    IoUringDevice(const IoUringDevice&) = delete;
    IoUringDevice& operator=(const IoUringDevice&) = delete;

    uint64_t size() const override { return size_bytes_; }
    bool regular_file() const { return regular_file_; }
    // Only during initialization, after checking the superblock pair.
    void grow_for_format(uint64_t bytes);
    bool direct_io() const { return direct_io_; }
    int fd() const { return fd_; }
    bool pread_exact(uint64_t offset, void* buf, size_t len) override;
    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override;
    bool submit_batch(const std::vector<IoRequest>& reqs) override;
    bool flush() override;

private:
    struct ThreadRing;
    ThreadRing* get_thread_ring();
    bool reset_thread_ring(ThreadRing* ring);

    int fd_ = -1;
    uint64_t size_bytes_ = 0;
    bool regular_file_ = false;
    bool direct_io_ = false;
    uint32_t queue_depth_ = 256;
    uint64_t instance_id_ = 0;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Adapter wrapping any synchronous BlockDevice as AsyncIoQueue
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

    // Overwrite is for read destinations fully populated before use.
    enum class Init { Zero, Overwrite };
    AlignedBuffer() = default;
    explicit AlignedBuffer(
        size_t n, size_t align = 4096, Init init = Init::Zero
    );
    ~AlignedBuffer();

    AlignedBuffer(const AlignedBuffer&) = delete;
    AlignedBuffer& operator=(const AlignedBuffer&) = delete;
    AlignedBuffer(AlignedBuffer&& other) noexcept;
    AlignedBuffer& operator=(AlignedBuffer&& other) noexcept;

    uint8_t* bytes() { return static_cast<uint8_t*>(ptr); }
    const uint8_t* bytes() const { return static_cast<const uint8_t*>(ptr); }
};

} // namespace rawlog
