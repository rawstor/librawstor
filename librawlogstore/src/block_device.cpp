#include <rawlogstore/block_device.hpp>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <stdexcept>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>

#ifdef __linux__
#include <linux/fs.h>
#endif

namespace rawlog {

namespace {

int open_device_at(int dir_fd, const char* name, int flags) {
#ifdef __linux__
    // flock locks the node inode. O_EXCL without O_CREAT claims the block
    // device itself, including other nodes with the same device number.
    flags |= O_EXCL;
    int fd = ::openat(dir_fd, name, flags);
    if (fd >= 0 || errno != ENOENT)
        return fd;

    // Only create a new regular file. If a node appeared in the meantime,
    // reopen it with the same exclusive claim as any other existing device.
    fd = ::openat(dir_fd, name, flags | O_CREAT, 0600);
    if (fd < 0 && errno == EEXIST)
        return ::openat(dir_fd, name, flags);
    return fd;
#else
    return ::openat(dir_fd, name, flags | O_CREAT, 0600);
#endif
}

int open_path_no_symlinks(const std::string& path, int flags) {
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

    // Allocate before opening any parents so a failed allocation leaks no fd.
    std::string component;
    component.reserve(path.size());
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
        component.assign(path, pos, end - pos);
        int fd =
            last ? open_device_at(dir_fd, component.c_str(), flags | O_CLOEXEC)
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

// ---------------- AlignedBuffer ----------------

AlignedBuffer::AlignedBuffer(size_t n, size_t align, Init init) {
    if (n == 0)
        return;
    if (!align || (align & (align - 1)) || align < sizeof(void*))
        throw std::invalid_argument("invalid buffer alignment");
    if (n > SIZE_MAX - (align - 1))
        throw std::bad_alloc();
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

// ---------------- RawDevice ----------------

RawDevice::RawDevice(
    const std::string& path, uint64_t size_bytes, bool direct_io
) :
    size_bytes_(size_bytes),
    direct_io_(direct_io) {
    int flags = O_RDWR | O_NOFOLLOW;
#ifdef O_DIRECT
    if (direct_io)
        flags |= O_DIRECT;
#else
    direct_io_ = false;
#endif
    fd_ = open_path_no_symlinks(path, flags);
#ifdef O_DIRECT
    if (fd_ < 0 && direct_io && (errno == EINVAL || errno == EOPNOTSUPP)) {
        // Fallback for filesystems like tmpfs that reject O_DIRECT
        direct_io_ = false;
        fd_ = open_path_no_symlinks(path, O_RDWR | O_NOFOLLOW);
    }
#endif
    if (fd_ < 0) {
        const int err = errno;
        throw std::system_error(
            err, std::generic_category(), "RawDevice: open failed for " + path
        );
    }

    if (::flock(fd_, LOCK_EX | LOCK_NB) != 0) {
        int err = errno;
        ::close(fd_);
        fd_ = -1;
        throw std::system_error(
            err, std::generic_category(),
            "RawDevice: failed to acquire exclusive flock on " + path
        );
    }

    struct stat st{};
    if (::fstat(fd_, &st) != 0) {
        int err = errno;
        ::close(fd_);
        fd_ = -1;
        throw std::system_error(
            err, std::generic_category(), "RawDevice: fstat failed"
        );
    }
    regular_file_ = S_ISREG(st.st_mode);
    try {
        if (regular_file_) {
            size_bytes_ = static_cast<uint64_t>(st.st_size);
            if (size_bytes_ && size_bytes > size_bytes_)
                throw std::system_error(EINVAL, std::generic_category());
            if (size_bytes)
                size_bytes_ = size_bytes;
        } else {
#ifdef BLKGETSIZE64
            if (!S_ISBLK(st.st_mode))
                throw std::system_error(EINVAL, std::generic_category());
            uint64_t dev_size = 0;
            if (::ioctl(fd_, BLKGETSIZE64, &dev_size) != 0)
                throw std::system_error(errno, std::generic_category());
            if (size_bytes > dev_size)
                throw std::system_error(EINVAL, std::generic_category());
            size_bytes_ = size_bytes ? size_bytes : dev_size;
#else
            throw std::system_error(ENOTSUP, std::generic_category());
#endif
        }
        if (regular_file_ && !st.st_size && size_bytes)
            grow_for_format(size_bytes);
    } catch (...) {
        ::close(fd_);
        fd_ = -1;
        throw;
    }
}

void RawDevice::grow_for_format(uint64_t bytes) {
    if (!regular_file_ || bytes < size_bytes_ || bytes > INT64_MAX)
        throw std::system_error(EINVAL, std::generic_category());
    struct stat st{};
    if (::fstat(fd_, &st) != 0)
        throw std::system_error(errno, std::generic_category());
    if (bytes > static_cast<uint64_t>(st.st_size) &&
        ::ftruncate(fd_, static_cast<off_t>(bytes)) != 0)
        throw std::system_error(errno, std::generic_category());
    size_bytes_ = bytes;
}

RawDevice::~RawDevice() {
    if (fd_ >= 0) {
        ::flock(fd_, LOCK_UN);
        ::close(fd_);
        fd_ = -1;
    }
}

// ---------------- rawio::Queue coroutine helpers ----------------

rawstd::Task<bool>
pread_exact(rawio::Queue& q, int fd, uint64_t offset, void* buf, size_t len) {
    auto* dst = static_cast<uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        size_t n = 0;
        try {
            n = co_await q.pread(
                fd, dst + done, len - done, static_cast<off_t>(offset + done)
            );
        } catch (const std::system_error& e) {
            if (e.code().value() == EINTR)
                continue;
            co_return false;
        } catch (...) {
            co_return false;
        }
        if (n == 0)
            co_return false;
        done += n;
    }
    co_return true;
}

rawstd::Task<bool> pwrite_exact(
    rawio::Queue& q, int fd, uint64_t offset, const void* buf, size_t len,
    bool sync
) {
    const auto* src = static_cast<const uint8_t*>(buf);
    size_t done = 0;
    while (done < len) {
        size_t n = 0;
        try {
            n = co_await q.pwrite(
                fd, src + done, len - done, static_cast<off_t>(offset + done),
                sync
            );
        } catch (const std::system_error& e) {
            if (e.code().value() == EINTR)
                continue;
            co_return false;
        } catch (...) {
            co_return false;
        }
        if (n == 0)
            co_return false;
        done += n;
    }
    co_return true;
}

rawstd::Task<bool> submit_batch(
    rawio::Queue& q, int fd, const std::vector<IoRequest>& reqs, bool sync
) {
    if (reqs.empty())
        co_return true;

    auto noop_ok = []() -> rawstd::Task<bool> { co_return true; };
    auto run_one = [&](const IoRequest& r) -> rawstd::Task<bool> {
        if (r.length == 0)
            return noop_ok();
        if (r.op == IoRequest::Op::READ)
            return pread_exact(q, fd, r.offset, r.buf, r.length);
        return pwrite_exact(q, fd, r.offset, r.buf, r.length, sync);
    };

    if (reqs.size() == 1)
        co_return co_await run_one(reqs[0]);

    const size_t total = reqs.size();
    const size_t chunk_cap = std::max<size_t>(1, q.depth());
    for (size_t pos = 0; pos < total; pos += chunk_cap) {
        const size_t n = std::min(chunk_cap, total - pos);
        std::vector<bool> results;
        try {
            results = co_await rawstd::gather(n, [&](size_t i) {
                return run_one(reqs[pos + i]);
            });
        } catch (...) {
            co_return false;
        }
        if (std::find(results.begin(), results.end(), false) != results.end())
            co_return false;
    }
    co_return true;
}

rawstd::Task<bool> fsync_device(rawio::Queue& q, int fd) {
    for (;;) {
        try {
            co_await q.fsync(fd, /*datasync=*/true);
            co_return true;
        } catch (const std::system_error& e) {
            if (e.code().value() == EINTR)
                continue;
            co_return false;
        } catch (...) {
            co_return false;
        }
    }
}

} // namespace rawlog
