#ifndef RAWIO_LIBC_POOL_HPP
#define RAWIO_LIBC_POOL_HPP

#include "libc_op.hpp"

#include <rawstd/pipe.hpp>

#include <sys/types.h>

#include <condition_variable>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace rawio {
namespace libc {

// The threads one Queue runs its blocking calls on. Jobs run in any order,
// except the serial ones of one fd (see Op::serial). Everything public is
// called from the queue's thread. A worker only runs Op::run and hands the
// result back; it touches nothing else of the Op.
class Pool final {
public:
    struct Done {
        std::shared_ptr<Op> op;
        ssize_t result;
    };

private:
    unsigned int _max_threads;

    // Readable while there is something for reap() to take.
    rawstd::Pipe _wake;

    std::mutex _mutex;
    std::condition_variable _work;
    std::condition_variable _progress;
    std::deque<std::shared_ptr<Op>> _jobs;
    // An fd is here while one of its serial jobs is in _jobs or on a thread;
    // the rest of them wait in order.
    std::unordered_map<int, std::deque<std::shared_ptr<Op>>> _serial;
    std::vector<Done> _done;
    unsigned int _idle;
    bool _stop;

    std::vector<std::thread> _threads;

    // Submitted and not reaped yet.
    size_t _outstanding;

    void _start_thread();

    void _worker();

    // Lets the next serial job of the fd go. Called with _mutex held, once
    // the one before it is done or taken back.
    void _next_serial(int fd);

public:
    explicit Pool(unsigned int max_threads);
    Pool(const Pool&) = delete;
    Pool(Pool&&) = delete;
    Pool& operator=(const Pool&) = delete;
    Pool& operator=(Pool&&) = delete;
    ~Pool();

    inline int wake_fd() const noexcept { return _wake.read_fd(); }

    inline bool idle() const noexcept { return _outstanding == 0; }

    // Throws if there is no thread to run the job and none can be started.
    void submit(std::shared_ptr<Op> op);

    // Takes back a job no thread has picked up yet: the first one `match`
    // accepts, or nullptr.
    std::shared_ptr<Op> take(const std::function<bool(const Op&)>& match);

    // Whether take() would find a job.
    bool queued(const std::function<bool(const Op&)>& match);

    std::vector<Done> reap();

    // Blocks until reap() has something to return; returns at once if
    // nothing is outstanding.
    void wait();
};

} // namespace libc
} // namespace rawio

#endif // RAWIO_LIBC_POOL_HPP
