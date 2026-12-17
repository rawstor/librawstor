#pragma once

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawlogstore/block_device.hpp>

#include <rawstd/pipe.hpp>

#include <atomic>
#include <cassert>
#include <cerrno>
#include <coroutine>
#include <poll.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <vector>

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
        run_pread(queue_, fd_, offset, buf, len, std::move(cb));
    }

    void pwrite(
        uint64_t offset, const void* buf, size_t len,
        std::function<void(int err)> cb
    ) override {
        run_pwrite(queue_, fd_, offset, buf, len, std::move(cb));
    }

    void submit_batch(
        const std::vector<IoRequest>& reqs, std::function<void(int)> cb
    ) override {
        if (reqs.empty())
            return cb(0);
        AsyncIoQueue::submit_batch(reqs, std::move(cb));
        queue_->submit_pending();
    }

    void fsync(std::function<void(int err)> cb) override {
        run_fsync(queue_->fsync(fd_, /*datasync=*/true), std::move(cb));
        queue_->submit_pending();
    }

    size_t submit_and_poll(size_t min_complete) override {
        assert(
            min_complete == 0 &&
            "RawioQueueAdapter::submit_and_poll must not pump rawio::Queue "
            "from inside an event loop"
        );
        (void)min_complete;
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

    // Producers only publish their result and signal the shared pipe. The
    // pending set and the single outstanding poll belong to the queue thread.
    struct Wakeup {
        rawstd::Pipe pipe{rawstd::Pipe::Mode::NonBlocking};
        std::atomic<bool> signaled{false};

        void signal() {
            if (signaled.exchange(true, std::memory_order_acq_rel))
                return;
            char byte = 0;
            while (::write(pipe.write_fd(), &byte, 1) == -1) {
                if (errno == EAGAIN)
                    return;
                if (errno != EINTR)
                    throw std::system_error(
                        errno, std::generic_category(),
                        "completion wakeup failed"
                    );
            }
        }
    };

    struct PipeCompletion final : AsyncCompletion {
        PipeCompletion(
            std::shared_ptr<Wakeup> wake, std::function<void(int)> cb
        ) :
            wake(std::move(wake)),
            cb(std::move(cb)) {}

        void complete(int err) override {
            if (claimed.exchange(true, std::memory_order_relaxed))
                return;
            result = err;
            ready.store(true, std::memory_order_release);
            wake->signal();
        }

        std::shared_ptr<Wakeup> wake;
        std::function<void(int)> cb;
        std::atomic<bool> claimed{false};
        std::atomic<bool> ready{false};
        int result = 0;
    };

    struct Completions {
        std::shared_ptr<Wakeup> wake = std::make_shared<Wakeup>();
        std::vector<std::shared_ptr<PipeCompletion>> pending;
        bool polling = false;
    };

    static DetachedCoro
    run_completions(rawio::Queue* queue, std::shared_ptr<Completions> state) {
        auto& pending = state->pending;
        auto& wake = *state->wake;
        int fd = wake.pipe.read_fd();
        while (!pending.empty()) {
            try {
                co_await queue->poll(fd, POLLIN);
                char byte;
                while (::read(fd, &byte, 1) == -1) {
                    if (errno == EAGAIN)
                        break;
                    if (errno != EINTR)
                        throw std::system_error(errno, std::generic_category());
                }
            } catch (const std::system_error& e) {
                auto failed = std::exchange(pending, {});
                state->polling = false;
                for (auto& op : failed)
                    op->cb(e.code().value() > 0 ? -e.code().value() : -EIO);
                co_return;
            }
            // Acquire all coalesced signals before scanning. A later producer
            // writes a new byte, even if we already passed its slot.
            wake.signaled.exchange(false, std::memory_order_acq_rel);
            // Visit only this batch. Callbacks can append more operations,
            // which must yield back to the event loop before dispatch.
            for (size_t i = pending.size(); i-- > 0;) {
                if (!pending[i]->ready.load(std::memory_order_acquire))
                    continue;
                auto op = std::move(pending[i]);
                if (i + 1 != pending.size())
                    pending[i] = std::move(pending.back());
                pending.pop_back();
                op->cb(op->result);
            }
        }
        state->polling = false;
    }

    static DetachedCoro run_pread(
        rawio::Queue* queue, int fd, uint64_t offset, void* buf, size_t len,
        std::function<void(int)> cb
    ) {
        int err = 0;
        try {
            size_t n =
                co_await queue->pread(fd, buf, len, static_cast<off_t>(offset));
            if (n != len)
                err = -EIO;
        } catch (const std::system_error& e) {
            int code = e.code().value();
            err = (code > 0) ? -code : (code != 0 ? code : -EIO);
        }
        if (cb)
            cb(err);
    }

    static DetachedCoro run_pwrite(
        rawio::Queue* queue, int fd, uint64_t offset, const void* buf,
        size_t len, std::function<void(int)> cb
    ) {
        int err = 0;
        try {
            size_t n = co_await queue->pwrite(
                fd, buf, len, static_cast<off_t>(offset), false
            );
            if (n != len)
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

    std::shared_ptr<Completions> completions_;
    rawio::Queue* queue_;
    int fd_;
};

inline std::shared_ptr<AsyncCompletion>
RawioQueueAdapter::make_completion(std::function<void(int)> cb) {
    if (!completions_)
        completions_ = std::make_shared<Completions>();
    auto completion =
        std::make_shared<PipeCompletion>(completions_->wake, std::move(cb));
    completions_->pending.push_back(completion);
    if (!completions_->polling) {
        completions_->polling = true;
        run_completions(queue_, completions_);
    }
    return completion;
}

} // namespace rawlog
