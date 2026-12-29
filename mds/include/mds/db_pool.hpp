#ifndef RAWSTOR_MDS_DB_POOL_HPP
#define RAWSTOR_MDS_DB_POOL_HPP

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace rawstor {
namespace mdsserver {

/*
 * Bounded worker thread pool for offloading blocking database calls (such as
 * synchronous libpq round-trips to PostgreSQL / PolarDB) off the io_uring
 * network worker threads. Each DB worker thread checks out its own PGconn
 * from ObjectStore's connection pool via DbLease.
 *
 * Maintains a separate high-priority lane (used for OST heartbeat/registration
 * RPCs) that always preempts normal client traffic and is never rejected by
 * client queue backpressure.
 */
class DbPool final {
private:
    mutable std::mutex _mu;
    std::condition_variable _cv;
    std::deque<std::function<void()>> _high_queue;
    std::deque<std::function<void()>> _queue;
    std::vector<std::thread> _workers;
    const bool _active;
    size_t _max_queue;
    size_t _max_high_queue;
    std::atomic<uint64_t> _rejected{0};
    std::atomic<bool> _cancelled{false};
    bool _stop = false;

    void _worker_loop() {
        while (true) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lk(_mu);
                _cv.wait(lk, [this] {
                    return _stop || !_high_queue.empty() || !_queue.empty();
                });
                if (!_high_queue.empty()) {
                    task = std::move(_high_queue.front());
                    _high_queue.pop_front();
                } else if (!_queue.empty()) {
                    task = std::move(_queue.front());
                    _queue.pop_front();
                } else if (_stop) {
                    return;
                }
            }
            if (task) {
                task();
            }
        }
    }

public:
    static constexpr size_t default_max_queue = 4096;

    explicit DbPool(
        unsigned int workers, size_t max_queue = default_max_queue
    ) :
        _active(workers > 0),
        _max_queue(max_queue),
        _max_high_queue(
            max_queue > 0 ? std::max<size_t>(256, max_queue / 4) : 0
        ) {
        _workers.reserve(workers);
        for (unsigned int i = 0; i < workers; ++i) {
            _workers.emplace_back([this] { _worker_loop(); });
        }
    }

    DbPool(const DbPool&) = delete;
    DbPool& operator=(const DbPool&) = delete;

    ~DbPool() { stop(); }

    bool try_submit(std::function<void()> task, bool high_priority = false) {
        {
            std::lock_guard<std::mutex> lk(_mu);
            if (_stop || _cancelled.load(std::memory_order_acquire)) {
                return false;
            }
            if (high_priority) {
                if (_max_high_queue > 0 &&
                    _high_queue.size() >= _max_high_queue) {
                    _rejected.fetch_add(1, std::memory_order_relaxed);
                    return false;
                }
                _high_queue.push_back(std::move(task));
            } else {
                if (_max_queue > 0 && _queue.size() >= _max_queue) {
                    _rejected.fetch_add(1, std::memory_order_relaxed);
                    return false;
                }
                _queue.push_back(std::move(task));
            }
        }
        _cv.notify_one();
        return true;
    }

    // Marks the pool as cancelled (e.g. on HA leader demotion): rejects new
    // submissions and signals queued task wrappers to fail fast without
    // touching the database while still completing their coroutine callbacks.
    void cancel_pending() noexcept {
        _cancelled.store(true, std::memory_order_release);
    }

    bool cancelled() const noexcept {
        return _cancelled.load(std::memory_order_acquire);
    }

    void stop() {
        {
            std::lock_guard<std::mutex> lk(_mu);
            if (_stop) {
                return;
            }
            _stop = true;
        }
        _cv.notify_all();
        for (std::thread& t : _workers) {
            if (t.joinable()) {
                t.join();
            }
        }
        _workers.clear();
    }

    bool active() const noexcept { return _active; }

    size_t queue_depth() const {
        std::lock_guard<std::mutex> lk(_mu);
        return _queue.size();
    }

    size_t high_queue_depth() const {
        std::lock_guard<std::mutex> lk(_mu);
        return _high_queue.size();
    }

    uint64_t rejected() const noexcept {
        return _rejected.load(std::memory_order_relaxed);
    }
};

} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_DB_POOL_HPP
