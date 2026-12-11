#pragma once

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawlogstore/block_device.hpp>

#include <rawstd/pipe.hpp>

#include <atomic>
#include <cerrno>
#include <coroutine>
#include <poll.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace rawlog {

// Bridges librawstor's coroutine-based rawio::Queue (used by rawstor-ost
// workers) directly into rawlog::AsyncIoQueue so OST workers submit store I/O
// onto their own event loop.
class RawioQueueAdapter final : public AsyncIoQueue {
public:
    RawioQueueAdapter(rawio::Queue* queue, int fd) : queue_(queue), fd_(fd) {}

    std::shared_ptr<AsyncCompletion>
    make_completion(std::function<void(int err)> cb) override;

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

    class PipeCompletion final : public AsyncCompletion {
    public:
        explicit PipeCompletion(std::function<void(int)> cb) :
            pipe_(rawstd::Pipe::Mode::NonBlocking),
            cb_(std::move(cb)) {}

        int read_fd() const { return pipe_.read_fd(); }

        void complete(int err) override {
            bool expected = false;
            if (!completed_.compare_exchange_strong(
                    expected, true, std::memory_order_acq_rel
                )) {
                return;
            }
            err_.store(err, std::memory_order_release);
            char c = 0;
            while (::write(pipe_.write_fd(), &c, 1) == -1) {
                if (errno == EAGAIN)
                    return;
                if (errno != EINTR) {
                    throw std::system_error(
                        errno, std::generic_category(),
                        "RawioQueueAdapter: completion wakeup failed"
                    );
                }
            }
        }

        void finish() { cb_(err_.load(std::memory_order_acquire)); }

        void finish_error(int err) {
            bool expected = false;
            if (completed_.compare_exchange_strong(
                    expected, true, std::memory_order_acq_rel
                )) {
                cb_(err);
            }
        }

    private:
        rawstd::Pipe pipe_;
        std::function<void(int)> cb_;
        std::atomic<bool> completed_{false};
        std::atomic<int> err_{0};
    };

    static DetachedCoro run_completion(
        rawio::Queue* queue, std::shared_ptr<PipeCompletion> completion
    ) {
        try {
            co_await queue->poll(completion->read_fd(), POLLIN);
        } catch (const std::system_error& e) {
            int code = e.code().value();
            completion->finish_error(code > 0 ? -code : -EIO);
            co_return;
        }
        completion->finish();
    }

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

inline std::shared_ptr<AsyncCompletion>
RawioQueueAdapter::make_completion(std::function<void(int)> cb) {
    auto completion = std::make_shared<PipeCompletion>(std::move(cb));
    run_completion(queue_, completion);
    return completion;
}

} // namespace rawlog
