#pragma once

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>

#include <cstddef>
#include <cstdint>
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

// Lightweight RAII handle for a backing file or block device: opens without
// following symlinks, acquires an exclusive flock, resolves capacity, and
// exposes the fd for coroutine I/O on a caller-owned rawio::Queue.
class RawDevice final {
public:
    // A zero size opens at the current capacity without growing the file.
    // A nonzero size caps existing devices and initializes empty files.
    RawDevice(
        const std::string& path, uint64_t size_bytes, bool direct_io = true
    );
    ~RawDevice();

    RawDevice(const RawDevice&) = delete;
    RawDevice& operator=(const RawDevice&) = delete;

    int fd() const noexcept { return fd_; }
    uint64_t size() const noexcept { return size_bytes_; }
    bool regular_file() const noexcept { return regular_file_; }
    bool direct_io() const noexcept { return direct_io_; }

    // Only during initialization, after checking the superblock pair.
    void grow_for_format(uint64_t bytes);

private:
    int fd_ = -1;
    uint64_t size_bytes_ = 0;
    bool regular_file_ = false;
    bool direct_io_ = false;
};

// Coroutine I/O helpers on a caller-owned rawio::Queue.
rawstd::Task<bool>
pread_exact(rawio::Queue& q, int fd, uint64_t offset, void* buf, size_t len);

rawstd::Task<bool> pwrite_exact(
    rawio::Queue& q, int fd, uint64_t offset, const void* buf, size_t len,
    bool sync = false
);

rawstd::Task<bool> submit_batch(
    rawio::Queue& q, int fd, const std::vector<IoRequest>& reqs,
    bool sync = false
);

rawstd::Task<bool> fsync_device(rawio::Queue& q, int fd);

// Drive a coroutine to completion on a private queue (for synchronous tools
// and unit tests).
template <typename T>
T sync_run(rawio::Queue& q, rawstd::Task<T> task) {
    while (!task.done())
        q.wait();
    return task.get();
}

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
