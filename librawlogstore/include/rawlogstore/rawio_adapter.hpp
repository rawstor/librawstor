#pragma once

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawlogstore/block_device.hpp>

#include <cerrno>
#include <coroutine>
#include <system_error>
#include <utility>

namespace rawlog {

// Bridges librawstor's coroutine-based rawio::Queue (used by rawstor-ost
// workers) directly into rawlog::AsyncIoQueue so OST workers submit store I/O
// onto their own event loop.
class RawioQueueAdapter final : public AsyncIoQueue {
public:
    RawioQueueAdapter(rawio::Queue* queue, int fd) : queue_(queue), fd_(fd) {}

    void pread(
        uint64_t offset, void* buf, size_t len, std::function<void(int err)> cb
    ) override {
        run_io(
            queue_->pread(fd_, buf, len, static_cast<off_t>(offset)), len,
            std::move(cb)
        );
    }

    void pwrite(
        uint64_t offset, const void* buf, size_t len,
        std::function<void(int err)> cb
    ) override {
        run_io(
            queue_->pwrite(fd_, buf, len, static_cast<off_t>(offset), false),
            len, std::move(cb)
        );
    }

    void fsync(std::function<void(int err)> cb) override {
        run_fsync(queue_->fsync(fd_, /*datasync=*/true), std::move(cb));
    }

    size_t submit_and_poll(size_t min_complete) override {
        if (min_complete > 0) {
            queue_->wait();
            return 1;
        }
        return 0;
    }

    const void* loop_key() const override { return queue_; }

private:
    struct DetachedCoro {
        struct promise_type {
            DetachedCoro get_return_object() noexcept { return {}; }
            std::suspend_never initial_suspend() noexcept { return {}; }
            std::suspend_never final_suspend() noexcept { return {}; }
            void return_void() noexcept {}
            void unhandled_exception() noexcept { std::terminate(); }
        };
    };

    static DetachedCoro run_io(
        rawio::Awaitable<size_t> aw, size_t expected_len,
        std::function<void(int)> cb
    ) {
        int err = 0;
        try {
            size_t n = co_await aw;
            if (n != expected_len)
                err = -EIO;
        } catch (const std::system_error& e) {
            int code = e.code().value();
            err = (code > 0) ? -code : (code != 0 ? code : -EIO);
        }
        if (cb)
            cb(err);
    }

    static DetachedCoro
    run_fsync(rawio::Awaitable<int> aw, std::function<void(int)> cb) {
        int err = 0;
        try {
            (void)co_await aw;
        } catch (const std::system_error& e) {
            int code = e.code().value();
            err = (code > 0) ? -code : (code != 0 ? code : -EIO);
        }
        if (cb)
            cb(err);
    }

    rawio::Queue* queue_;
    int fd_;
};

} // namespace rawlog
