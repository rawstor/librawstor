#pragma once

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawio/stream.hpp>

#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include <cassert>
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

// Test-only synchronous facade driving coroutine Store methods on a private
// per-call MockQueue or thread_local rawio::Queue.
class TestStore final {
public:
    static std::unique_ptr<TestStore>
    format(MockBlockDevice* dev, const StoreFormatConfig& cfg) {
        if (!dev)
            return nullptr;
        MockQueue q(dev);
        auto s = sync_run(q, Store::format(q, 0, dev->size(), cfg));
        if (!s)
            return nullptr;
        return std::unique_ptr<TestStore>(new TestStore(dev, -1, std::move(s)));
    }

    static std::unique_ptr<TestStore>
    open(MockBlockDevice* dev, OpenStatus* out_status = nullptr) {
        if (!dev) {
            if (out_status)
                *out_status = OpenStatus::InvalidDevice;
            return nullptr;
        }
        MockQueue q(dev);
        auto s = sync_run(q, Store::open(q, 0, dev->size(), out_status));
        if (!s)
            return nullptr;
        return std::unique_ptr<TestStore>(new TestStore(dev, -1, std::move(s)));
    }

    static std::unique_ptr<TestStore>
    format(RawDevice* dev, const StoreFormatConfig& cfg) {
        if (!dev)
            return nullptr;
        auto& q = tls_real_queue();
        auto s = sync_run(q, Store::format(q, *dev, cfg));
        if (!s)
            return nullptr;
        return std::unique_ptr<TestStore>(
            new TestStore(nullptr, dev->fd(), std::move(s))
        );
    }

    static std::unique_ptr<TestStore>
    open(RawDevice* dev, OpenStatus* out_status = nullptr) {
        if (!dev) {
            if (out_status)
                *out_status = OpenStatus::InvalidDevice;
            return nullptr;
        }
        auto& q = tls_real_queue();
        auto s = sync_run(q, Store::open(q, *dev, out_status));
        if (!s)
            return nullptr;
        return std::unique_ptr<TestStore>(
            new TestStore(nullptr, dev->fd(), std::move(s))
        );
    }

    Store& raw() { return *store_; }
    const Store& raw() const { return *store_; }

private:
    static rawio::Queue& tls_real_queue() {
        thread_local std::unique_ptr<rawio::Queue> q =
            rawio::Queue::create(256);
        return *q;
    }

    template <typename Fn>
    auto run(Fn&& fn) {
        if (dev_) {
            MockQueue q(dev_);
            return sync_run(q, fn(q));
        }
        auto& q = tls_real_queue();
        return sync_run(q, fn(q));
    }

public:
    bool create_object(uint32_t obj_id, uint32_t size_aus) {
        return run([&](rawio::Queue& q) {
            return store_->create_object(q, obj_id, size_aus);
        });
    }
    bool delete_object(uint32_t obj_id, bool require_pristine = false) {
        return run([&](rawio::Queue& q) {
            return store_->delete_object(q, obj_id, require_pristine);
        });
    }
    bool list_objects(std::vector<uint32_t>& out) const {
        return store_->list_objects(out);
    }

    std::vector<uint32_t> list_objects() const {
        std::vector<uint32_t> out;
        assert(store_->list_objects(out));
        return out;
    }
    bool set_object_meta(
        uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    ) {
        return run([&](rawio::Queue& q) {
            return store_->set_object_meta(q, obj_id, data, len, sequence);
        });
    }
    TryStatus try_create_object(uint32_t obj_id, uint32_t size_aus) {
        return store_->try_create_object(obj_id, size_aus);
    }
    TryStatus try_create_object_with_meta(
        uint32_t obj_id, uint32_t size_aus, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    ) {
        return store_->try_create_object_with_meta(
            obj_id, size_aus, data, len, sequence
        );
    }
    TryStatus
    try_delete_object(uint32_t obj_id, bool require_pristine = false) {
        return store_->try_delete_object(obj_id, require_pristine);
    }
    TryStatus try_set_object_meta(
        uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    ) {
        return store_->try_set_object_meta(obj_id, data, len, sequence);
    }
    bool is_flushed(uint64_t sequence) const {
        return store_->is_flushed(sequence);
    }
    bool get_object_meta(uint32_t obj_id, std::vector<uint8_t>& out) const {
        return store_->get_object_meta(obj_id, out);
    }
    std::optional<WriteResult> try_write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    ) {
        return store_->try_write_bytes(obj_id, byte_off, buf, len);
    }
    WriteResult write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    ) {
        return run([&](rawio::Queue& q) {
            return store_->write_bytes(q, obj_id, byte_off, buf, len);
        });
    }
    bool read_bytes(
        uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
        uint64_t snap_gen = kGenInfinity
    ) {
        return static_cast<bool>(run([&](rawio::Queue& q) {
            return store_->read_bytes(q, obj_id, byte_off, buf, len, snap_gen);
        }));
    }
    bool discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
        return run([&](rawio::Queue& q) {
            return store_->discard(q, obj_id, lba_au, len_aus);
        });
    }
    TryStatus try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
        return store_->try_discard(obj_id, lba_au, len_aus);
    }
    bool read(
        uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
        uint64_t snap_gen = kGenInfinity
    ) {
        return static_cast<bool>(run([&](rawio::Queue& q) {
            return store_->read(q, obj_id, lba_au, buf, len_aus, snap_gen);
        }));
    }
    bool prepare(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* buf,
        uint16_t len_aus
    ) {
        return run([&](rawio::Queue& q) {
            return store_->prepare(q, tx_id, obj_id, lba_au, buf, len_aus);
        });
    }
    bool swap_write(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
        uint16_t len_aus, void* out_delta_buf
    ) {
        return run([&](rawio::Queue& q) {
            return store_->swap_write(
                q, tx_id, obj_id, lba_au, new_buf, len_aus, out_delta_buf
            );
        });
    }
    bool xor_apply(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
        uint16_t len_aus
    ) {
        return run([&](rawio::Queue& q) {
            return store_->xor_apply(
                q, tx_id, obj_id, lba_au, delta_buf, len_aus
            );
        });
    }
    bool commit(uint64_t tx_id) {
        return run([&](rawio::Queue& q) { return store_->commit(q, tx_id); });
    }
    bool abort(uint64_t tx_id) {
        return run([&](rawio::Queue& q) { return store_->abort(q, tx_id); });
    }
    std::vector<uint64_t> list_pending_txs() const {
        return store_->list_pending_txs();
    }
    bool create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen) {
        return run([&](rawio::Queue& q) {
            return store_->create_snapshot(q, obj_id, out_snap_gen);
        });
    }
    bool delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
        return run([&](rawio::Queue& q) {
            return store_->delete_snapshot(q, obj_id, snap_gen);
        });
    }
    TryStatus try_delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
        return store_->try_delete_snapshot(obj_id, snap_gen);
    }
    std::vector<uint64_t> list_snapshots(uint32_t obj_id) const {
        return store_->list_snapshots(obj_id);
    }
    bool faulted() const { return store_->faulted(); }
    bool flush() {
        return run([&](rawio::Queue& q) { return store_->flush(q); });
    }
    bool compact_meta_log() {
        return run([&](rawio::Queue& q) {
            return store_->compact_meta_log(q);
        });
    }
    const StoreFormatConfig& config() const { return store_->config(); }
    StoreStats stats() const { return store_->stats(); }

private:
    TestStore(MockBlockDevice* dev, int fd, std::unique_ptr<Store> s) :
        dev_(dev),
        fd_(fd),
        store_(std::move(s)) {}

    MockBlockDevice* dev_ = nullptr;
    int fd_ = -1;
    std::unique_ptr<Store> store_;
};

} // namespace rawlog
