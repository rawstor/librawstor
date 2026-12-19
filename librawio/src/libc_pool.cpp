#include "libc_pool.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>

#include <algorithm>
#include <system_error>
#include <utility>

#include <cerrno>
#include <csignal>

#include <pthread.h>
#include <unistd.h>

namespace rawio {
namespace libc {

Pool::Pool(unsigned int max_threads) :
    _max_threads(max_threads),
    _wake(rawstd::Pipe::Mode::NonBlocking),
    _idle(0),
    _stop(false),
    _outstanding(0) {
}

Pool::~Pool() {
    {
        std::lock_guard<std::mutex> lock(_mutex);
        _stop = true;
    }
    _work.notify_all();
    for (std::thread& thread : _threads) {
        thread.join();
    }
}

void Pool::_start_thread() {
    // Signals stay with the threads of the application: one delivered here
    // would not interrupt the ::poll() the queue's owner sleeps in.
    sigset_t all;
    sigset_t previous;
    sigfillset(&all);
    int res = pthread_sigmask(SIG_SETMASK, &all, &previous);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(res);
    }
    try {
        _threads.emplace_back(&Pool::_worker, this);
    } catch (...) {
        pthread_sigmask(SIG_SETMASK, &previous, nullptr);
        throw;
    }
    res = pthread_sigmask(SIG_SETMASK, &previous, nullptr);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(res);
    }
}

void Pool::_worker() {
    std::unique_lock<std::mutex> lock(_mutex);
    while (true) {
        ++_idle;
        _work.wait(lock, [this]() { return _stop || !_jobs.empty(); });
        --_idle;
        if (_jobs.empty()) {
            return;
        }

        std::shared_ptr<Op> op = std::move(_jobs.front());
        _jobs.pop_front();

        lock.unlock();
        ssize_t result = op->run();
        lock.lock();

        bool wake = _done.empty();
        _done.push_back({std::move(op), result});
        _progress.notify_all();
        if (wake) {
            char c = 0;
            // A full pipe is already readable: nothing is lost.
            while (::write(_wake.write_fd(), &c, 1) == -1 && errno == EINTR) {
            }
            errno = 0;
        }
    }
}

void Pool::submit(std::shared_ptr<Op> op) {
    bool starved;
    {
        std::lock_guard<std::mutex> lock(_mutex);
        starved = _jobs.size() >= _idle;
    }
    if (starved && _threads.size() < _max_threads) {
        try {
            _start_thread();
        } catch (const std::system_error& e) {
            if (_threads.empty()) {
                throw;
            }
            rawstd_warning("Failed to start a thread: %s\n", e.what());
        }
    }

    {
        std::lock_guard<std::mutex> lock(_mutex);
        _jobs.push_back(std::move(op));
    }
    ++_outstanding;
    _work.notify_one();
}

std::shared_ptr<Op> Pool::take(const std::function<bool(const Op&)>& match) {
    std::lock_guard<std::mutex> lock(_mutex);
    auto it = std::find_if(
        _jobs.begin(), _jobs.end(),
        [&match](const std::shared_ptr<Op>& op) { return match(*op); }
    );
    if (it == _jobs.end()) {
        return nullptr;
    }
    std::shared_ptr<Op> op = std::move(*it);
    _jobs.erase(it);
    --_outstanding;
    return op;
}

bool Pool::queued(const std::function<bool(const Op&)>& match) {
    std::lock_guard<std::mutex> lock(_mutex);
    return std::any_of(
        _jobs.begin(), _jobs.end(),
        [&match](const std::shared_ptr<Op>& op) { return match(*op); }
    );
}

std::vector<Pool::Done> Pool::reap() {
    std::vector<Done> done;
    if (idle()) {
        return done;
    }

    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_done.empty()) {
            return done;
        }
        // Drained under the lock: a worker writes again as soon as it finds
        // _done empty.
        char buf[16];
        while (::read(_wake.read_fd(), buf, sizeof(buf)) > 0) {
        }
        errno = 0;
        done.swap(_done);
    }
    _outstanding -= done.size();
    return done;
}

void Pool::wait() {
    if (idle()) {
        return;
    }
    std::unique_lock<std::mutex> lock(_mutex);
    _progress.wait(lock, [this]() { return !_done.empty(); });
}

} // namespace libc
} // namespace rawio
