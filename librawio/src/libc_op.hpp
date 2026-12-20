#ifndef RAWIO_LIBC_OP_HPP
#define RAWIO_LIBC_OP_HPP

#include <rawstd/logging.hpp>

#include <sys/types.h>

#include <chrono>
#include <coroutine>
#include <functional>

#include <cerrno>
#include <cstddef>

namespace rawio {
namespace libc {

// Turns a "-1 and errno" syscall result into "value or -errno".
inline ssize_t syscall_result(ssize_t res) noexcept {
    if (res == -1) {
        res = -errno;
        errno = 0;
    }
    return res;
}

// One submission: what rawio::Event* points to for this backend. It stays
// alive as long as anything can still complete it -- the submission queue,
// the fd and timer tables, the thread pool and the completion queue all share
// it.
struct Op {
    enum class Type {
        // Executed by the submission itself: never waits for anything.
        Inline,
        // Executed by a thread of the pool.
        Blocking,
        // close(2): Inline or Blocking, depending on what the fd is.
        Close,
        // Wait for the fd in ::poll(), then execute on the queue's thread.
        Poll,
        Read,
        Write,
        Connect,
        // A deadline, not tied to any fd.
        Timer,
    };

    Type type;
    int fd;

    // The operation itself: non-negative on success, -errno on failure.
    // -EAGAIN from a Read or a Write leaves it waiting for the fd.
    std::function<ssize_t()> run;

    // Blocking reads only: does the operation on the queue's thread if it
    // can without waiting for the disk, -EAGAIN if it can not.
    std::function<ssize_t()> try_now;

    // Blocking only: the pool runs the operations of an fd that have this
    // one at a time, in submission order.
    bool serial = false;

    // Poll: the events asked for.
    unsigned int mask = 0;

    // Read, Write: the result that means the whole buffer was transferred,
    // so the next operation on the fd is worth trying right away.
    size_t length = 0;

    // Read: false while there is nowhere to put what would be read.
    std::function<bool()> ready;

    // Multishot operations only: takes every completion instead of an
    // awaiting coroutine, and stays armed until it fails or is cancelled.
    std::function<void(int result, int error)> deliver;

    // A multishot completion is in the completion queue: the next one waits
    // until the consumer has seen it.
    bool undelivered = false;

    // Timer.
    std::chrono::steady_clock::time_point deadline{};
    std::chrono::microseconds interval{0};

    // Who awaits a one-shot operation, and where its outcome goes.
    std::coroutine_handle<> handle;
    size_t* value = nullptr;
    int* error = nullptr;

    rawstd::TraceEvent trace_event;

    Op(Type type, int fd, const rawstd::TraceEvent& trace_event) :
        type(type),
        fd(fd),
        trace_event(trace_event) {}
    Op(const Op&) = delete;
    Op(Op&&) = delete;
    Op& operator=(const Op&) = delete;
    Op& operator=(Op&&) = delete;

    inline bool multishot() const noexcept {
        return static_cast<bool>(deliver);
    }
};

} // namespace libc
} // namespace rawio

#endif // RAWIO_LIBC_OP_HPP
