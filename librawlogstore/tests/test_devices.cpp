#include "test_devices.hpp"

#include <rawstd/gpp.hpp>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <poll.h>
#include <system_error>
#include <utility>

namespace rawlog {

TestTempDir::TestTempDir() {
    // RawDevice rejects symlink components, including those in TMPDIR.
    namespace fs = std::filesystem;
    dir_ =
        (fs::canonical(fs::temp_directory_path()) / "rawlogstore-test-XXXXXX")
            .string();
    if (!::mkdtemp(dir_.data()))
        throw std::system_error(errno, std::generic_category(), "mkdtemp");
}

TestTempDir::~TestTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(dir_, ec);
}

// ---------------- MockQueue ----------------

MockQueue::MockQueue(MockBlockDevice* dev, unsigned int depth) :
    rawio::Queue(depth),
    dev_(dev) {
}

MockQueue::~MockQueue() = default;

MockQueue::PendingOp* MockQueue::enqueue_ready(size_t value, int error) {
    auto op = std::make_unique<PendingOp>();
    op->ready = true;
    op->value = value;
    op->error = error;
    PendingOp* raw = op.get();
    ops_.push_back(std::move(op));
    return raw;
}

void MockQueue::_attach(
    rawio::Event* event, std::coroutine_handle<> h, size_t* value, int* error
) noexcept {
    auto* op = static_cast<PendingOp*>(event);
    op->handle = h;
    op->out_value = value;
    op->out_error = error;
}

rawio::Awaitable<int> MockQueue::open(const char*, int, mode_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<int> MockQueue::close(int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<int> MockQueue::shutdown(int, int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawio::Awaitable<int> MockQueue::poll(int fd, unsigned int mask) {
    auto op = std::make_unique<PendingOp>();
    op->is_poll = true;
    op->poll_fd = fd;
    op->poll_mask = mask;
    PendingOp* raw = op.get();
    ops_.push_back(std::move(op));
    return rawio::Awaitable<int>(this, raw);
}

rawio::PollStream MockQueue::poll_multishot(int, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<int> MockQueue::accept(int, sockaddr*, socklen_t*) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::AcceptStream MockQueue::accept_multishot(int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<int> MockQueue::connect(int, const sockaddr*, socklen_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t> MockQueue::read(int, void*, size_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t> MockQueue::readv(int, iovec*, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawio::Awaitable<size_t>
MockQueue::pread(int, void* buf, size_t size, off_t offset) {
    bool ok = dev_ && offset >= 0 &&
              dev_->pread_exact(static_cast<uint64_t>(offset), buf, size);
    return rawio::Awaitable<size_t>(
        this, enqueue_ready(ok ? size : 0, ok ? 0 : EIO)
    );
}

rawio::Awaitable<size_t>
MockQueue::preadv(int, iovec* iov, unsigned int niov, off_t offset) {
    bool ok = dev_ && offset >= 0;
    size_t total = 0;
    uint64_t off = static_cast<uint64_t>(offset);
    for (unsigned int i = 0; ok && i < niov; ++i) {
        ok = dev_->pread_exact(off, iov[i].iov_base, iov[i].iov_len);
        off += iov[i].iov_len;
        total += iov[i].iov_len;
    }
    return rawio::Awaitable<size_t>(
        this, enqueue_ready(ok ? total : 0, ok ? 0 : EIO)
    );
}

rawio::Awaitable<size_t> MockQueue::recv(int, void*, size_t, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::RecvStream
MockQueue::recv_multishot(int, size_t, unsigned int, size_t, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t> MockQueue::recvmsg(int, msghdr*, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t> MockQueue::write(int, const void*, size_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t> MockQueue::writev(int, const iovec*, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawio::Awaitable<size_t>
MockQueue::pwrite(int, const void* buf, size_t size, off_t offset, bool sync) {
    bool ok = dev_ && offset >= 0 &&
              dev_->pwrite_exact(static_cast<uint64_t>(offset), buf, size);
    if (ok && sync) {
        ++sync_writes;
        ok = dev_->flush();
    }
    return rawio::Awaitable<size_t>(
        this, enqueue_ready(ok ? size : 0, ok ? 0 : EIO)
    );
}

rawio::Awaitable<size_t> MockQueue::pwritev(
    int, const iovec* iov, unsigned int niov, off_t offset, bool sync
) {
    bool ok = dev_ && offset >= 0;
    size_t total = 0;
    uint64_t off = static_cast<uint64_t>(offset);
    for (unsigned int i = 0; ok && i < niov; ++i) {
        ok = dev_->pwrite_exact(off, iov[i].iov_base, iov[i].iov_len);
        off += iov[i].iov_len;
        total += iov[i].iov_len;
    }
    if (ok && sync) {
        ++sync_writes;
        ok = dev_->flush();
    }
    return rawio::Awaitable<size_t>(
        this, enqueue_ready(ok ? total : 0, ok ? 0 : EIO)
    );
}

rawio::Awaitable<int> MockQueue::fsync(int, bool) {
    ++fsync_calls;
    bool ok = dev_ && dev_->flush();
    return rawio::Awaitable<int>(this, enqueue_ready(0, ok ? 0 : EIO));
}

rawio::Awaitable<int> MockQueue::stat(const char*, struct stat*) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<int> MockQueue::unlink(const char*) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<int> MockQueue::fallocate(int, int, off_t, off_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t>
MockQueue::send(int, const void*, size_t, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<size_t> MockQueue::sendmsg(int, const msghdr*, unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::Awaitable<void> MockQueue::timeout(unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}
rawio::TimeoutStream MockQueue::timeout_multishot(unsigned int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawio::Awaitable<void> MockQueue::cancel(rawio::Event* event) {
    for (auto& op : ops_) {
        if (op.get() == event && !op->ready) {
            op->ready = true;
            op->canceled = true;
            op->error = ECANCELED;
            break;
        }
    }
    return rawio::Awaitable<void>(this, enqueue_ready(0, 0));
}

rawio::Awaitable<void> MockQueue::cancel(int fd) {
    for (auto& op : ops_) {
        if (op->is_poll && op->poll_fd == fd && !op->ready) {
            op->ready = true;
            op->canceled = true;
            op->error = ECANCELED;
        }
    }
    return rawio::Awaitable<void>(this, enqueue_ready(0, 0));
}

rawio::Awaitable<void> MockQueue::cancel_all() {
    for (auto& op : ops_) {
        if (!op->ready) {
            op->ready = true;
            op->canceled = true;
            op->error = ECANCELED;
        }
    }
    return rawio::Awaitable<void>(this, enqueue_ready(0, 0));
}

void MockQueue::dispatch_wait(int timeout_ms) {
    auto take_ready = [&]() {
        std::vector<std::unique_ptr<PendingOp>> ready;
        std::vector<std::unique_ptr<PendingOp>> rest;
        for (auto& op : ops_) {
            if (op->ready && (reverse_order || op->handle)) {
                ready.push_back(std::move(op));
            } else {
                rest.push_back(std::move(op));
            }
        }
        ops_ = std::move(rest);
        if (reverse_order)
            std::reverse(ready.begin(), ready.end());
        return ready;
    };

    auto ready = take_ready();
    if (ready.empty()) {
        std::vector<struct pollfd> pfds;
        std::vector<PendingOp*> pmap;
        for (auto& op : ops_) {
            if (op->is_poll && !op->ready) {
                struct pollfd pfd{};
                pfd.fd = op->poll_fd;
                pfd.events = static_cast<short>(op->poll_mask);
                pfds.push_back(pfd);
                pmap.push_back(op.get());
            }
        }
        if (!pfds.empty()) {
            int rc = ::poll(pfds.data(), pfds.size(), timeout_ms);
            if (rc > 0) {
                for (size_t i = 0; i < pfds.size(); ++i) {
                    if (pfds[i].revents != 0) {
                        pmap[i]->ready = true;
                        pmap[i]->value = static_cast<size_t>(pfds[i].revents);
                        pmap[i]->error = 0;
                    }
                }
            }
            ready = take_ready();
        }
    }

    for (auto& op : ready) {
        if (op->out_value)
            *op->out_value = op->value;
        if (op->out_error)
            *op->out_error = op->error;
        auto h = op->handle;
        op->handle = nullptr;
        h.resume();
    }
}

void MockQueue::wait() {
    dispatch_wait(-1);
}

void MockQueue::wait_timeout(unsigned int msec) {
    dispatch_wait(static_cast<int>(msec));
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

} // namespace rawlog
