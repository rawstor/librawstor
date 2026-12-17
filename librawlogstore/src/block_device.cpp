#include <rawlogstore/block_device.hpp>

#include "io_batch.hpp"

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <liburing.h>
#include <linux/fs.h>
#include <mutex>
#include <stdexcept>
#include <sys/file.h>
#include <sys/ioctl.h>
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

AlignedBuffer::AlignedBuffer(size_t n, size_t align, Init init) {
    if (n == 0)
        return;
    size_t alloc_n = ((n + align - 1) / align) * align;
    if (posix_memalign(&ptr, align, alloc_n) != 0) {
        ptr = nullptr;
        throw std::bad_alloc();
    }
    size = alloc_n;
    if (init == Init::Zero)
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
    regular_file_ = S_ISREG(st.st_mode);
    try {
        if (regular_file_) {
            size_bytes_ = static_cast<uint64_t>(st.st_size);
            if (size_bytes > size_bytes_)
                grow_for_format(size_bytes);
            if (size_bytes)
                size_bytes_ = size_bytes;
        } else {
            if (!S_ISBLK(st.st_mode))
                throw std::system_error(EINVAL, std::generic_category());
            uint64_t dev_size = 0;
            if (::ioctl(fd_, BLKGETSIZE64, &dev_size) != 0)
                throw std::system_error(errno, std::generic_category());
            if (size_bytes > dev_size)
                throw std::system_error(EINVAL, std::generic_category());
            size_bytes_ = size_bytes ? size_bytes : dev_size;
        }
        get_thread_ring();
    } catch (...) {
        ::close(fd_);
        throw;
    }
}

void IoUringDevice::grow_for_format(uint64_t bytes) {
    if (!regular_file_ || bytes < size_bytes_ || bytes > INT64_MAX)
        throw std::system_error(EINVAL, std::generic_category());
    if (::ftruncate(fd_, static_cast<off_t>(bytes)) != 0)
        throw std::system_error(errno, std::generic_category());
    size_bytes_ = bytes;
}

IoUringDevice::~IoUringDevice() {
    impl_.reset();
    if (fd_ >= 0) {
        ::flock(fd_, LOCK_UN);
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
    if (offset > size_bytes_ || len > size_bytes_ - offset)
        return false;
    constexpr size_t kMaxChunk = 0x7FFFF000u;
    std::vector<IoRequest> reqs;
    auto* ptr = static_cast<uint8_t*>(buf);
    while (len > 0) {
        uint32_t chunk = static_cast<uint32_t>(std::min(len, kMaxChunk));
        reqs.push_back({IoRequest::Op::READ, offset, chunk, ptr});
        offset += chunk;
        ptr += chunk;
        len -= chunk;
    }
    return submit_batch(reqs);
}

bool IoUringDevice::pwrite_exact(uint64_t offset, const void* buf, size_t len) {
    if (offset > size_bytes_ || len > size_bytes_ - offset)
        return false;
    constexpr size_t kMaxChunk = 0x7FFFF000u;
    std::vector<IoRequest> reqs;
    auto* ptr = static_cast<uint8_t*>(const_cast<void*>(buf));
    while (len > 0) {
        uint32_t chunk = static_cast<uint32_t>(std::min(len, kMaxChunk));
        reqs.push_back({IoRequest::Op::WRITE, offset, chunk, ptr});
        offset += chunk;
        ptr += chunk;
        len -= chunk;
    }
    return submit_batch(reqs);
}

bool IoUringDevice::submit_batch(const std::vector<IoRequest>& reqs) {
    constexpr uint32_t kMaxChunk = 0x7FFFF000u;
    std::vector<IoRequest> pending;
    pending.reserve(reqs.size());
    for (const auto& req : reqs) {
        if (req.offset > size_bytes_ || req.length > size_bytes_ - req.offset) {
            return false;
        }
        uint64_t off = req.offset;
        uint32_t rem = req.length;
        auto* ptr = static_cast<uint8_t*>(req.buf);
        while (rem > 0) {
            uint32_t chunk = std::min(rem, kMaxChunk);
            pending.push_back({req.op, off, chunk, ptr});
            off += chunk;
            ptr += chunk;
            rem -= chunk;
        }
    }
    if (pending.empty())
        return true;
    auto* thread_ring = get_thread_ring();
    auto* r = &thread_ring->ring;

    std::vector<IoRequest> retries;
    while (!pending.empty()) {
        retries.clear();
        size_t idx = 0;
        while (idx < pending.size()) {
            size_t batch_start = idx;
            size_t submitted = 0;
            while (idx < pending.size()) {
                struct io_uring_sqe* sqe = io_uring_get_sqe(r);
                if (!sqe)
                    break;
                const auto& req = pending[idx];
                if (req.op == IoRequest::Op::READ) {
                    io_uring_prep_read(
                        sqe, fd_, req.buf, req.length, req.offset
                    );
                } else {
                    io_uring_prep_write(
                        sqe, fd_, req.buf, req.length, req.offset
                    );
                }
                sqe->user_data = idx;
                ++idx;
                ++submitted;
            }
            if (submitted == 0)
                return false;
            while (io_uring_sq_ready(r) > 0) {
                int ret = 0;
                do {
                    ret = io_uring_submit(r);
                } while (ret == -EINTR);
                if (ret <= 0) {
                    (void)reset_thread_ring(thread_ring);
                    return false;
                }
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
                size_t req_idx = static_cast<size_t>(cqe->user_data);
                io_uring_cqe_seen(r, cqe);
                if (req_idx < batch_start ||
                    req_idx >= batch_start + submitted) {
                    batch_ok = false;
                    continue;
                }
                const auto& req = pending[req_idx];
                if (res <= 0) {
                    batch_ok = false;
                } else if (static_cast<uint32_t>(res) < req.length) {
                    uint32_t done = static_cast<uint32_t>(res);
                    retries.push_back(
                        {req.op, req.offset + done, req.length - done,
                         static_cast<uint8_t*>(req.buf) + done}
                    );
                } else if (static_cast<uint32_t>(res) != req.length) {
                    batch_ok = false;
                }
            }
            if (!batch_ok) {
                return false;
            }
        }
        pending.swap(retries);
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

void AsyncIoQueue::submit_batch(
    const std::vector<IoRequest>& reqs, std::function<void(int err)> cb
) {
    if (reqs.empty()) {
        cb(0);
        return;
    }

    struct BatchState {
        BatchState(size_t n, std::function<void(int)> done) :
            batch(n),
            cb(std::move(done)) {}

        detail::IoBatch batch;
        std::function<void(int)> cb;

        void finish(int err, size_t count = 1) {
            if (batch.finish(err, count))
                cb(batch.failed() ? -EIO : 0);
        }
    };

    auto state = std::make_shared<BatchState>(reqs.size(), std::move(cb));
    auto complete = [state](int err) { state->finish(err); };
    size_t submitted = 0;
    try {
        for (const auto& r : reqs) {
            if (r.op == IoRequest::Op::READ)
                pread(r.offset, r.buf, r.length, complete);
            else
                pwrite(r.offset, r.buf, r.length, complete);
            ++submitted;
        }
    } catch (...) {
        state->finish(-EIO, 1 + reqs.size() - submitted);
        return;
    }
    state->finish(0);
}

} // namespace rawlog
