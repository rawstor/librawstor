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
#include <utility>

namespace rawlog {

namespace {
class InlineAsyncCompletion final : public AsyncCompletion {
public:
    explicit InlineAsyncCompletion(std::function<void(int)> cb) :
        cb_(std::move(cb)) {}

    void complete(int err) override { cb_(err); }

private:
    std::function<void(int)> cb_;
};

int open_path_no_symlinks(const std::string& path, int flags, mode_t mode) {
#ifdef O_PATH
    constexpr int parent_flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#else
    constexpr int parent_flags =
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
#endif
    if (path.empty()) {
        errno = ENOENT;
        return -1;
    }

    int dir_fd = AT_FDCWD;
    size_t pos = 0;
    if (path.front() == '/') {
        dir_fd = ::open("/", parent_flags);
        if (dir_fd < 0)
            return -1;
        pos = 1;
    }

    for (;;) {
        while (pos < path.size() && path[pos] == '/')
            ++pos;
        if (pos == path.size()) {
            errno = EISDIR;
            break;
        }
        size_t end = path.find('/', pos);
        bool last = end == std::string::npos;
        std::string component = path.substr(pos, end - pos);
        int fd =
            last ? ::openat(dir_fd, component.c_str(), flags | O_CLOEXEC, mode)
                 : ::openat(dir_fd, component.c_str(), parent_flags);
        if (fd < 0)
            break;
        if (dir_fd != AT_FDCWD)
            ::close(dir_fd);
        dir_fd = fd;
        if (last)
            return dir_fd;
        pos = end + 1;
    }

    int err = errno;
    if (dir_fd != AT_FDCWD)
        ::close(dir_fd);
    errno = err;
    return -1;
}
} // namespace

std::shared_ptr<AsyncCompletion>
AsyncIoQueue::make_completion(std::function<void(int)> cb) {
    return std::make_shared<InlineAsyncCompletion>(std::move(cb));
}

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
    int flags = O_RDWR | O_CREAT | O_NOFOLLOW | (direct_io ? O_DIRECT : 0);
    fd_ = open_path_no_symlinks(path, flags, 0600);
    if (fd_ < 0 && direct_io && (errno == EINVAL || errno == EOPNOTSUPP)) {
        // Fallback for filesystems like tmpfs that reject O_DIRECT
        direct_io_ = false;
        fd_ = open_path_no_symlinks(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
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
    if (cached_id == instance_id_ && cached_ring != nullptr &&
        cached_ring->initialized) {
        return cached_ring;
    }

    auto tid = std::this_thread::get_id();
    std::lock_guard<std::mutex> lk(impl_->mu);
    auto& ptr = impl_->rings[tid];
    if (!ptr) {
        ptr = std::make_unique<ThreadRing>(queue_depth_);
    } else if (!ptr->initialized && !reset_thread_ring(ptr.get())) {
        throw std::runtime_error("IoUringDevice: failed to reinitialize ring");
    }
    cached_id = instance_id_;
    cached_ring = ptr.get();
    return cached_ring;
}

bool IoUringDevice::reset_thread_ring(ThreadRing* ring) {
    if (ring->initialized) {
        io_uring_queue_exit(&ring->ring);
        ring->initialized = false;
    }
    if (io_uring_queue_init(queue_depth_, &ring->ring, 0) < 0) {
        return false;
    }
    ring->initialized = true;
    return true;
}

bool IoUringDevice::pread_exact(uint64_t offset, void* buf, size_t len) {
    if (offset > size_bytes_ || len > size_bytes_ - offset || len > UINT32_MAX)
        return false;
    IoRequest req{IoRequest::Op::READ, offset, static_cast<uint32_t>(len), buf};
    return submit_batch({req});
}

bool IoUringDevice::pwrite_exact(uint64_t offset, const void* buf, size_t len) {
    if (offset > size_bytes_ || len > size_bytes_ - offset || len > UINT32_MAX)
        return false;
    IoRequest req{
        IoRequest::Op::WRITE, offset, static_cast<uint32_t>(len),
        const_cast<void*>(buf)
    };
    return submit_batch({req});
}

bool IoUringDevice::submit_batch(const std::vector<IoRequest>& reqs) {
    for (const auto& req : reqs) {
        if (req.offset > size_bytes_ || req.length > size_bytes_ - req.offset) {
            return false;
        }
    }
    if (reqs.empty())
        return true;
    auto* thread_ring = get_thread_ring();
    auto* r = &thread_ring->ring;

    size_t idx = 0;
    while (idx < reqs.size()) {
        size_t submitted = 0;
        while (idx < reqs.size()) {
            struct io_uring_sqe* sqe = io_uring_get_sqe(r);
            if (!sqe)
                break;
            const auto& req = reqs[idx];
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
        int ret = 0;
        do {
            ret = io_uring_submit_and_wait(r, static_cast<unsigned>(submitted));
        } while (ret == -EINTR);
        if (ret < 0) {
            (void)reset_thread_ring(thread_ring);
            return false;
        }

        bool batch_ok = true;
        for (size_t i = 0; i < submitted; ++i) {
            struct io_uring_cqe* cqe = nullptr;
            int w = 0;
            do {
                w = io_uring_wait_cqe(r, &cqe);
            } while (w == -EINTR);
            if (w < 0 || !cqe) {
                (void)reset_thread_ring(thread_ring);
                return false;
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
    auto* thread_ring = get_thread_ring();
    auto* r = &thread_ring->ring;
    struct io_uring_sqe* sqe = io_uring_get_sqe(r);
    if (!sqe)
        return false;
    io_uring_prep_fsync(sqe, fd_, IORING_FSYNC_DATASYNC);
    int ret = 0;
    do {
        ret = io_uring_submit_and_wait(r, 1);
    } while (ret == -EINTR);
    if (ret < 0) {
        (void)reset_thread_ring(thread_ring);
        return false;
    }
    struct io_uring_cqe* cqe = nullptr;
    int w = 0;
    do {
        w = io_uring_wait_cqe(r, &cqe);
    } while (w == -EINTR);
    if (w < 0 || !cqe) {
        (void)reset_thread_ring(thread_ring);
        return false;
    }
    int res = cqe->res;
    io_uring_cqe_seen(r, cqe);
    return res == 0;
}

#ifdef RAWLOG_TESTING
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

#endif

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

} // namespace rawlog
