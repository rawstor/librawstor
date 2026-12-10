#include <rawlogstore/block_device.hpp>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <liburing.h>
#include <mutex>
#include <stdexcept>
#include <sys/file.h>
#include <sys/stat.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <unordered_map>

namespace rawlog {

// ---------------- AlignedBuffer ----------------

AlignedBuffer::AlignedBuffer(size_t n, size_t align) {
    if (n == 0)
        return;
    size_t alloc_n = ((n + align - 1) / align) * align;
    if (posix_memalign(&ptr, align, alloc_n) != 0) {
        ptr = nullptr;
        throw std::bad_alloc();
    }
    size = alloc_n;
    std::memset(ptr, 0, size);
}

AlignedBuffer::~AlignedBuffer() {
    if (ptr) {
        std::free(ptr);
        ptr = nullptr;
        size = 0;
    }
}

AlignedBuffer::AlignedBuffer(AlignedBuffer&& other) noexcept :
    ptr(other.ptr),
    size(other.size) {
    other.ptr = nullptr;
    other.size = 0;
}

AlignedBuffer& AlignedBuffer::operator=(AlignedBuffer&& other) noexcept {
    if (this != &other) {
        if (ptr)
            std::free(ptr);
        ptr = other.ptr;
        size = other.size;
        other.ptr = nullptr;
        other.size = 0;
    }
    return *this;
}

// ---------------- MemBlockDevice ----------------

MemBlockDevice::MemBlockDevice(uint64_t size_bytes) : data_(size_bytes, 0) {
}

bool MemBlockDevice::pread_exact(uint64_t offset, void* buf, size_t len) {
    if (offset + len > data_.size())
        return false;
    std::memcpy(buf, data_.data() + offset, len);
    return true;
}

bool MemBlockDevice::pwrite_exact(
    uint64_t offset, const void* buf, size_t len
) {
    if (offset + len > data_.size())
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

// ---------------- IoUringDevice ----------------

struct IoUringDevice::ThreadRing {
    ::io_uring ring{};
    bool initialized = false;

    explicit ThreadRing(uint32_t qd) {
        if (io_uring_queue_init(qd, &ring, 0) < 0) {
            throw std::runtime_error(
                "IoUringDevice: io_uring_queue_init failed"
            );
        }
        initialized = true;
    }
    ~ThreadRing() {
        if (initialized) {
            io_uring_queue_exit(&ring);
            initialized = false;
        }
    }
};

struct IoUringDevice::Impl {
    std::mutex mu;
    std::unordered_map<std::thread::id, std::unique_ptr<ThreadRing>> rings;
};

IoUringDevice::IoUringDevice(
    const std::string& path, uint64_t size_bytes, bool direct_io,
    uint32_t queue_depth
) :
    size_bytes_(size_bytes),
    direct_io_(direct_io),
    queue_depth_(queue_depth),
    impl_(std::make_unique<Impl>()) {
    static std::atomic<uint64_t> next_id{1};
    instance_id_ = next_id.fetch_add(1, std::memory_order_relaxed);
    int flags = O_RDWR | O_CREAT | (direct_io ? O_DIRECT : 0);
    fd_ = ::open(path.c_str(), flags, 0600);
    if (fd_ < 0 && direct_io && (errno == EINVAL || errno == EOPNOTSUPP)) {
        // Fallback for filesystems like tmpfs that reject O_DIRECT
        direct_io_ = false;
        fd_ = ::open(path.c_str(), O_RDWR | O_CREAT, 0600);
    }
    if (fd_ < 0) {
        throw std::runtime_error(
            "IoUringDevice: open failed for " + path + ": " +
            std::strerror(errno)
        );
    }

    if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        ::close(fd_);
        fd_ = -1;
        throw std::system_error(
            err, std::generic_category(),
            "IoUringDevice: failed to acquire exclusive flock on " + path
        );
    }

    struct stat st{};
    if (::fstat(fd_, &st) != 0) {
        ::close(fd_);
        throw std::runtime_error("IoUringDevice: fstat failed");
    }
    if (S_ISREG(st.st_mode)) {
        if (static_cast<uint64_t>(st.st_size) < size_bytes_) {
            if (::ftruncate(fd_, static_cast<off_t>(size_bytes_)) != 0) {
                ::close(fd_);
                throw std::runtime_error("IoUringDevice: ftruncate failed");
            }
        }
    }

    // Eagerly initialize ring for creator thread
    get_thread_ring();
}

IoUringDevice::~IoUringDevice() {
    impl_.reset();
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

IoUringDevice::ThreadRing* IoUringDevice::get_thread_ring() {
    // Fast path: cache (instance_id, ring pointer) per thread to avoid locking
    // mutex
    thread_local uint64_t cached_id = 0;
    thread_local ThreadRing* cached_ring = nullptr;
    if (cached_id == instance_id_ && cached_ring != nullptr) {
        return cached_ring;
    }

    auto tid = std::this_thread::get_id();
    std::lock_guard<std::mutex> lk(impl_->mu);
    auto& ptr = impl_->rings[tid];
    if (!ptr) {
        ptr = std::make_unique<ThreadRing>(queue_depth_);
    }
    cached_id = instance_id_;
    cached_ring = ptr.get();
    return cached_ring;
}

bool IoUringDevice::pread_exact(uint64_t offset, void* buf, size_t len) {
    if (offset + len > size_bytes_)
        return false;
    IoRequest req{IoRequest::Op::READ, offset, static_cast<uint32_t>(len), buf};
    return submit_batch({req});
}

bool IoUringDevice::pwrite_exact(uint64_t offset, const void* buf, size_t len) {
    if (offset + len > size_bytes_)
        return false;
    IoRequest req{
        IoRequest::Op::WRITE, offset, static_cast<uint32_t>(len),
        const_cast<void*>(buf)
    };
    return submit_batch({req});
}

bool IoUringDevice::submit_batch(const std::vector<IoRequest>& reqs) {
    if (reqs.empty())
        return true;
    auto* r = &get_thread_ring()->ring;

    size_t idx = 0;
    while (idx < reqs.size()) {
        size_t submitted = 0;
        while (idx < reqs.size()) {
            struct io_uring_sqe* sqe = io_uring_get_sqe(r);
            if (!sqe)
                break;
            const auto& req = reqs[idx];
            if (req.offset + req.length > size_bytes_)
                return false;
            if (req.op == IoRequest::Op::READ) {
                io_uring_prep_read(sqe, fd_, req.buf, req.length, req.offset);
            } else {
                io_uring_prep_write(sqe, fd_, req.buf, req.length, req.offset);
            }
            sqe->user_data = req.length;
            ++idx;
            ++submitted;
        }
        if (submitted == 0)
            return false;
        int ret = io_uring_submit_and_wait(r, static_cast<unsigned>(submitted));
        if (ret < 0)
            return false;

        bool batch_ok = true;
        for (size_t i = 0; i < submitted; ++i) {
            struct io_uring_cqe* cqe = nullptr;
            int w = 0;
            do {
                w = io_uring_wait_cqe(r, &cqe);
            } while (w == -EINTR);
            if (w < 0 || !cqe) {
                batch_ok = false;
                break;
            }
            int res = cqe->res;
            uint64_t expected = cqe->user_data;
            io_uring_cqe_seen(r, cqe);
            if (res < 0 || static_cast<uint64_t>(res) != expected) {
                batch_ok = false;
            }
        }
        if (!batch_ok) {
            return false;
        }
    }
    return true;
}

bool IoUringDevice::flush() {
    auto* r = &get_thread_ring()->ring;
    struct io_uring_sqe* sqe = io_uring_get_sqe(r);
    if (!sqe)
        return false;
    io_uring_prep_fsync(sqe, fd_, IORING_FSYNC_DATASYNC);
    int ret = io_uring_submit_and_wait(r, 1);
    if (ret < 0)
        return false;
    struct io_uring_cqe* cqe = nullptr;
    if (io_uring_wait_cqe(r, &cqe) < 0 || !cqe)
        return false;
    int res = cqe->res;
    io_uring_cqe_seen(r, cqe);
    return res == 0;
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
    if (offset + len > visible_.size())
        return false;
    std::memcpy(buf, visible_.data() + offset, len);
    return true;
}

bool FaultInjectDevice::pwrite_exact(
    uint64_t offset, const void* buf, size_t len
) {
    if (offset + len > visible_.size())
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
    std::vector<uint8_t> crashed = durable_;
    // Break every pending write into 4 KiB atomic sectors and apply a random
    // subset in order of occurrence (or shuffled across distinct sectors),
    // simulating NVMe write-cache reordering and torn multi-block writes.
    struct SectorWrite {
        uint64_t offset;
        const uint8_t* ptr;
        size_t len;
    };
    std::vector<SectorWrite> sectors;
    for (const auto& pw : pending_) {
        size_t pos = 0;
        while (pos < pw.data.size()) {
            size_t chunk = std::min<size_t>(4096, pw.data.size() - pos);
            sectors.push_back({pw.offset + pos, pw.data.data() + pos, chunk});
            pos += chunk;
        }
    }

    // Pick a random drop probability for this crash event
    std::uniform_real_distribution<double> prob_dist(0.0, 1.0);
    double keep_prob = prob_dist(rng);

    for (const auto& s : sectors) {
        if (prob_dist(rng) < keep_prob) {
            std::memcpy(crashed.data() + s.offset, s.ptr, s.len);
        }
    }
    return std::make_unique<FaultInjectDevice>(std::move(crashed));
}

std::unique_ptr<FaultInjectDevice>
FaultInjectDevice::simulate_clean_power_loss() const {
    return std::make_unique<FaultInjectDevice>(durable_);
}

void AsyncIoQueue::submit_batch(
    const std::vector<IoRequest>& reqs, std::function<void(int err)> cb
) {
    if (reqs.empty()) {
        cb(0);
        return;
    }

    struct BatchState {
        explicit BatchState(size_t n, std::function<void(int)> done) :
            remaining(n),
            cb(std::move(done)) {}

        std::atomic<size_t> remaining;
        std::atomic<bool> failed{false};
        std::mutex mu;
        bool submitting = true;
        bool deferred = false;
        std::function<void(int)> cb;
    };

    auto state = std::make_shared<BatchState>(reqs.size(), std::move(cb));
    for (const auto& r : reqs) {
        auto complete = [state](int err) {
            if (err != 0)
                state->failed.store(true, std::memory_order_relaxed);
            if (state->remaining.fetch_sub(1, std::memory_order_acq_rel) != 1)
                return;

            bool call_cb = false;
            {
                std::lock_guard<std::mutex> lk(state->mu);
                if (state->submitting) {
                    state->deferred = true;
                } else {
                    call_cb = true;
                }
            }
            if (call_cb)
                state->cb(
                    state->failed.load(std::memory_order_relaxed) ? -EIO : 0
                );
        };
        if (r.op == IoRequest::Op::READ) {
            pread(r.offset, r.buf, r.length, complete);
        } else {
            pwrite(r.offset, r.buf, r.length, complete);
        }
    }

    bool call_cb = false;
    {
        std::lock_guard<std::mutex> lk(state->mu);
        state->submitting = false;
        call_cb = state->deferred;
    }
    if (call_cb)
        state->cb(state->failed.load(std::memory_order_relaxed) ? -EIO : 0);
}

// ---------------- IoUringAsyncQueue ----------------

IoUringAsyncQueue::IoUringAsyncQueue(int fd, uint32_t queue_depth) : fd_(fd) {
    auto* r = new ::io_uring{};
    if (io_uring_queue_init(queue_depth, r, 0) < 0) {
        delete r;
        throw std::runtime_error(
            "IoUringAsyncQueue: io_uring_queue_init failed"
        );
    }
    ring_ = r;
}

IoUringAsyncQueue::~IoUringAsyncQueue() {
    if (ring_) {
        auto* r = static_cast<::io_uring*>(ring_);
        io_uring_queue_exit(r);
        delete r;
        ring_ = nullptr;
    }
}

void IoUringAsyncQueue::pread(
    uint64_t offset, void* buf, size_t len, std::function<void(int err)> cb
) {
    auto* r = static_cast<::io_uring*>(ring_);
    struct io_uring_sqe* sqe = io_uring_get_sqe(r);
    while (!sqe) {
        submit_and_poll(1);
        sqe = io_uring_get_sqe(r);
    }
    auto* op = new PendingOp{std::move(cb), len, false};
    io_uring_prep_read(sqe, fd_, buf, static_cast<unsigned>(len), offset);
    io_uring_sqe_set_data(sqe, op);
}

void IoUringAsyncQueue::pwrite(
    uint64_t offset, const void* buf, size_t len,
    std::function<void(int err)> cb
) {
    auto* r = static_cast<::io_uring*>(ring_);
    struct io_uring_sqe* sqe = io_uring_get_sqe(r);
    while (!sqe) {
        submit_and_poll(1);
        sqe = io_uring_get_sqe(r);
    }
    auto* op = new PendingOp{std::move(cb), len, false};
    io_uring_prep_write(sqe, fd_, buf, static_cast<unsigned>(len), offset);
    io_uring_sqe_set_data(sqe, op);
}

void IoUringAsyncQueue::fsync(std::function<void(int err)> cb) {
    auto* r = static_cast<::io_uring*>(ring_);
    struct io_uring_sqe* sqe = io_uring_get_sqe(r);
    while (!sqe) {
        submit_and_poll(1);
        sqe = io_uring_get_sqe(r);
    }
    auto* op = new PendingOp{std::move(cb), 0, true};
    io_uring_prep_fsync(sqe, fd_, IORING_FSYNC_DATASYNC);
    io_uring_sqe_set_data(sqe, op);
}

size_t IoUringAsyncQueue::submit_and_poll(size_t min_complete) {
    auto* r = static_cast<::io_uring*>(ring_);
    if (min_complete > 0) {
        io_uring_submit_and_wait(r, static_cast<unsigned>(min_complete));
    } else {
        io_uring_submit(r);
    }

    size_t completed = 0;
    struct io_uring_cqe* cqe = nullptr;
    while (io_uring_peek_cqe(r, &cqe) == 0 && cqe != nullptr) {
        auto* op = static_cast<PendingOp*>(io_uring_cqe_get_data(cqe));
        int res = cqe->res;
        io_uring_cqe_seen(r, cqe);
        if (op) {
            int err = 0;
            if (res < 0) {
                err = res;
            } else if (!op->is_fsync &&
                       static_cast<size_t>(res) != op->expected_bytes) {
                err = -EIO;
            }
            auto cb = std::move(op->cb);
            delete op;
            if (cb)
                cb(err);
        }
        ++completed;
    }
    return completed;
}

} // namespace rawlog
