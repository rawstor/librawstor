#pragma once

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawio/stream.hpp>

#include <rawlogstore/block_device.hpp>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <random>
#include <vector>

namespace rawlog {

// Test-only synchronous mock device interface, driven through MockQueue so
// production code stays purely on rawio::Queue.
class MockBlockDevice {
public:
    virtual ~MockBlockDevice() = default;
    virtual uint64_t size() const = 0;
    virtual bool pread_exact(uint64_t offset, void* buf, size_t len) = 0;
    virtual bool pwrite_exact(uint64_t offset, const void* buf, size_t len) = 0;
    virtual bool submit_batch(const std::vector<IoRequest>& reqs) {
        for (const auto& r : reqs) {
            bool ok = (r.op == IoRequest::Op::READ)
                          ? pread_exact(r.offset, r.buf, r.length)
                          : pwrite_exact(r.offset, r.buf, r.length);
            if (!ok)
                return false;
        }
        return true;
    }
    virtual bool flush() = 0;
};

// rawio::Queue implementation backed by a MockBlockDevice for in-memory unit
// and crash-injection tests. Supports pread/preadv/pwrite/pwritev/fsync and
// poll (for rawthread::Wake).
class MockQueue final : public rawio::Queue {
public:
    explicit MockQueue(MockBlockDevice* dev, unsigned int depth = 256);
    ~MockQueue() override;

    rawio::Awaitable<int>
    open(const char* path, int flags, mode_t mode) override;
    rawio::Awaitable<int> close(int fd) override;
    rawio::Awaitable<int> shutdown(int fd, int how) override;
    rawio::Awaitable<int> poll(int fd, unsigned int mask) override;
    rawio::PollStream poll_multishot(int fd, unsigned int mask) override;
    rawio::Awaitable<int>
    accept(int fd, sockaddr* addr, socklen_t* addrlen) override;
    rawio::AcceptStream accept_multishot(int fd) override;
    rawio::Awaitable<int>
    connect(int fd, const sockaddr* addr, socklen_t addrlen) override;
    rawio::Awaitable<size_t> read(int fd, void* buf, size_t size) override;
    rawio::Awaitable<size_t>
    readv(int fd, iovec* iov, unsigned int niov) override;
    rawio::Awaitable<size_t>
    pread(int fd, void* buf, size_t size, off_t offset) override;
    rawio::Awaitable<size_t>
    preadv(int fd, iovec* iov, unsigned int niov, off_t offset) override;
    rawio::Awaitable<size_t>
    recv(int fd, void* buf, size_t size, unsigned int flags) override;
    rawio::RecvStream recv_multishot(
        int fd, size_t entry_size, unsigned int entries, size_t size,
        unsigned int flags
    ) override;
    rawio::Awaitable<size_t>
    recvmsg(int fd, msghdr* msg, unsigned int flags) override;
    rawio::Awaitable<size_t>
    write(int fd, const void* buf, size_t size) override;
    rawio::Awaitable<size_t>
    writev(int fd, const iovec* iov, unsigned int niov) override;
    rawio::Awaitable<size_t> pwrite(
        int fd, const void* buf, size_t size, off_t offset, bool sync
    ) override;
    rawio::Awaitable<size_t> pwritev(
        int fd, const iovec* iov, unsigned int niov, off_t offset, bool sync
    ) override;
    rawio::Awaitable<int> fsync(int fd, bool datasync) override;
    rawio::Awaitable<int> stat(const char* path, struct stat* buf) override;
    rawio::Awaitable<int> unlink(const char* path) override;
    rawio::Awaitable<int>
    fallocate(int fd, int mode, off_t offset, off_t len) override;
    rawio::Awaitable<size_t>
    send(int fd, const void* buf, size_t size, unsigned int flags) override;
    rawio::Awaitable<size_t>
    sendmsg(int fd, const msghdr* msg, unsigned int flags) override;
    rawio::Awaitable<void> timeout(unsigned int usec) override;
    rawio::TimeoutStream timeout_multishot(unsigned int usec) override;
    rawio::Awaitable<void> cancel(rawio::Event* event) override;
    rawio::Awaitable<void> cancel(int fd) override;
    rawio::Awaitable<void> cancel_all() override;
    void wait() override;
    void wait_timeout(unsigned int msec) override;
    bool dispatching() const noexcept override { return false; }
    void submit() override {}

    // When true, dispatch_wait() completes ready ops in reverse order and drops
    // unattached completions (mirroring uring::Queue::_dispatch()).
    bool reverse_order = false;

protected:
    void _attach(
        rawio::Event* event, std::coroutine_handle<> h, size_t* value,
        int* error
    ) noexcept override;

private:
    struct PendingOp {
        bool is_poll = false;
        int poll_fd = -1;
        unsigned int poll_mask = 0;
        bool ready = false;
        bool canceled = false;
        size_t value = 0;
        int error = 0;
        std::coroutine_handle<> handle;
        size_t* out_value = nullptr;
        int* out_error = nullptr;
    };

    PendingOp* enqueue_ready(size_t value, int error);
    void dispatch_wait(int timeout_ms);

    MockBlockDevice* dev_;
    std::vector<std::unique_ptr<PendingOp>> ops_;
};

// Pure in-RAM block device for engine tests.
class MemBlockDevice final : public MockBlockDevice {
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
class FaultInjectDevice final : public MockBlockDevice {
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
