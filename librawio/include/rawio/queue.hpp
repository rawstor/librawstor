#ifndef RAWIO_QUEUE_HPP
#define RAWIO_QUEUE_HPP

#include <coroutine>
#include <memory>
#include <string>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>

#include <fcntl.h>
#include <unistd.h>

struct RawIOQueue {};

namespace rawio {

typedef void Event;

template <typename T>
class Awaitable;

class PollStream;
class AcceptStream;
class RecvStream;
class TimeoutStream;

class Queue : public RawIOQueue {
    // Awaitable<T>::await_suspend() is the only caller of the protected
    // _attach() hook below; see <rawio/awaitable.hpp>.
    template <typename T>
    friend class Awaitable;

private:
    unsigned int _depth;

protected:
    // The single hook every backend implements to make Awaitable<T>
    // backend-agnostic (Awaitable<T> itself is a concrete, non-virtual
    // template shared by every backend -- C++ virtual overrides require
    // identical return types, so a bespoke per-backend awaitable isn't an
    // option). Called exactly once per Awaitable<T>, from
    // Awaitable<T>::await_suspend(), i.e. always before the next
    // wait()/wait_timeout() call. `value`/`error` point into the (still
    // alive -- see Awaitable<T>'s class comment) awaitable itself; the
    // backend writes the outcome into them and resumes `h` once the
    // operation completes.
    virtual void _attach(
        Event* event, std::coroutine_handle<> h, size_t* value, int* error
    ) noexcept = 0;

public:
    static const std::string& engine_name();
    static void setup_fd(int fd);
    static std::unique_ptr<Queue> create(unsigned int depth);

    explicit Queue(unsigned int depth);
    Queue(const Queue&) = delete;
    Queue(Queue&&) = delete;
    virtual ~Queue() = default;
    Queue& operator=(const Queue&) = delete;
    Queue& operator=(Queue&&) = delete;

    inline unsigned int depth() const noexcept { return _depth; }

    virtual Awaitable<int> open(const char* path, int flags, mode_t mode) = 0;

    virtual Awaitable<int> close(int fd) = 0;

    // shutdown(2) of the connected socket `fd`: `how` is SHUT_RD, SHUT_WR or
    // SHUT_RDWR. Ends the connection in that direction without closing the
    // descriptor: the peer sees the end of the stream at once, a recv waiting
    // on `fd` completes with the end of the stream and a send fails with
    // EPIPE, where close() leaves them waiting and cancel() fails them with
    // ECANCELED. Fails with ENOTCONN if the socket is not connected (the
    // peer has gone already, usually).
    virtual Awaitable<int> shutdown(int fd, int how) = 0;

    virtual Awaitable<int> poll(int fd, unsigned int mask) = 0;

    virtual PollStream poll_multishot(int fd, unsigned int mask) = 0;

    virtual Awaitable<int>
    accept(int fd, sockaddr* addr, socklen_t* addrlen) = 0;

    virtual AcceptStream accept_multishot(int fd) = 0;

    virtual Awaitable<int>
    connect(int fd, const sockaddr* addr, socklen_t addrlen) = 0;

    virtual Awaitable<size_t> read(int fd, void* buf, size_t size) = 0;

    virtual Awaitable<size_t> readv(int fd, iovec* iov, unsigned int niov) = 0;

    virtual Awaitable<size_t>
    pread(int fd, void* buf, size_t size, off_t offset) = 0;

    virtual Awaitable<size_t>
    preadv(int fd, iovec* iov, unsigned int niov, off_t offset) = 0;

    virtual Awaitable<size_t>
    recv(int fd, void* buf, size_t size, unsigned int flags) = 0;

    /**
     * entry_size: must be a power of two.
     * entries: must be a power of two.
     */
    virtual RecvStream recv_multishot(
        int fd, size_t entry_size, unsigned int entries, size_t size,
        unsigned int flags
    ) = 0;

    virtual Awaitable<size_t>
    recvmsg(int fd, msghdr* msg, unsigned int flags) = 0;

    virtual Awaitable<size_t> write(int fd, const void* buf, size_t size) = 0;

    virtual Awaitable<size_t>
    writev(int fd, const iovec* iov, unsigned int niov) = 0;

    virtual Awaitable<size_t>
    pwrite(int fd, const void* buf, size_t size, off_t offset, bool sync) = 0;

    virtual Awaitable<size_t> pwritev(
        int fd, const iovec* iov, unsigned int niov, off_t offset, bool sync
    ) = 0;

    virtual Awaitable<int> fsync(int fd, bool datasync) = 0;

    // Thin async wrapper over stat(2).
    virtual Awaitable<int> stat(const char* path, struct stat* buf) = 0;

    // Thin async wrapper over unlink(2) -- removes a plain file, never a
    // directory (no rmdir(2)-equivalent flag is exposed).
    virtual Awaitable<int> unlink(const char* path) = 0;

    // fd-local space-management hint/op (hole-punch, zero-range, plain
    // preallocation, ...) -- `mode` is the raw fallocate(2) FALLOC_FL_*
    // bitmask, passed through unmodified so callers stay in charge of
    // which specific operation this is; see blk::Backend::discard()/
    // write_zeroes() (src/blk_backend.cpp) for the only caller today.
    virtual Awaitable<int>
    fallocate(int fd, int mode, off_t offset, off_t len) = 0;

    virtual Awaitable<size_t>
    send(int fd, const void* buf, size_t size, unsigned int flags) = 0;

    virtual Awaitable<size_t>
    sendmsg(int fd, const msghdr* msg, unsigned int flags) = 0;

    // Whether sendmsg_zc() is supported by this queue backend and kernel.
    virtual bool supports_sendmsg_zc() const noexcept;

    // Zero-copy sendmsg() with decoupled queuing vs buffer-release
    // notification:
    // - The returned Awaitable completes as soon as the bytes are queued onto
    //   the socket (so a serializing writer can immediately submit the next
    //   message on the same fd).
    // - `on_release(release_ctx)` is invoked at most once, and only after the
    //   kernel confirms it has finished reading `msg`'s payload buffers (via
    //   IORING_CQE_F_NOTIF, a non-F_MORE completion, or plain-sendmsg fallback
    //   completion).
    // - Callers must keep the Queue alive (and close sockets / drain pending
    //   notifications) until all `on_release` callbacks have run. If the Queue
    //   is destroyed while a zero-copy notification is still outstanding after
    //   teardown drain, `on_release` is intentionally withheld so the caller
    //   does not reuse memory that the socket may still reference.
    // Call only when supports_sendmsg_zc() is true.
    virtual Awaitable<size_t> sendmsg_zc(
        int fd, const msghdr* msg, unsigned int flags,
        void (*on_release)(void*) noexcept, void* release_ctx
    );

    // A standalone timer, not tied to any fd: resolves successfully once
    // `usec` microseconds have elapsed. Submission already happens before
    // this returns, exactly like every op above -- the clock starts now,
    // not whenever the caller next gets around to co_await-ing the
    // returned Awaitable<void> (or calling wait()/wait_timeout() at all).
    // Cancelling it via cancel(Event*) is the only way it surfaces an
    // exception, exactly like every other op: ECANCELED if cancelled
    // before firing.
    virtual Awaitable<void> timeout(unsigned int usec) = 0;

    // Multishot counterpart of timeout() above: instead of resolving once,
    // delivers one tick every `usec` microseconds until cancel()-ed --
    // `while (true) { co_await stream.next(); ... }`, same shape as
    // poll_multishot()/accept_multishot(). Submission (the clock for the
    // first tick starting) already happens before this returns, exactly
    // like timeout() above. The delivered value carries no meaning; only
    // its arrival (or the terminal ECANCELED) matters.
    virtual TimeoutStream timeout_multishot(unsigned int usec) = 0;

    // Requests cancellation; submission already happens before this
    // returns, exactly like every op above -- awaiting the result is
    // optional. Discarding the returned Awaitable<void> (the common case,
    // e.g. from a destructor, which can't co_await anything) is a safe,
    // ordinary fire-and-forget cancellation. Awaiting it only tells you
    // the cancellation request itself has been fully processed -- it
    // never reports whether the target was actually found, and it never
    // throws for that reason (ENOENT/EALREADY are ordinary outcomes here, not
    // failures). The target operation's own eventual completion
    // (ECANCELED, or its natural result if the cancellation lost the
    // race) is the only place that outcome is observable.
    virtual Awaitable<void> cancel(Event* event) = 0;

    virtual Awaitable<void> cancel(int fd) = 0;

    // Cancels every operation pending on this queue, timers included, the
    // way cancel(int fd) does for one fd; the same awaiting rules apply.
    // Fails with ENOBUFS if the libc backend could not cancel every
    // operation at once without overflowing its completion ring: what it
    // did cancel stays cancelled, so call it again once those completions
    // have been dispatched.
    virtual Awaitable<void> cancel_all() = 0;

    virtual void wait() = 0;

    virtual void wait_timeout(unsigned int msec) = 0;

    // Whether a completion of this queue is being handled right now. Code
    // that may run from one must not wait on the queue: what it would wait
    // for may need the caller to return first.
    virtual bool dispatching() const noexcept = 0;

    // Best-effort submission of the operations queued so far, without
    // waiting or dispatching completions: it only makes them start earlier
    // than the next wait()/wait_timeout() would. Callers must keep driving
    // the queue to observe the outcome, and must not resubmit an operation
    // on the assumption that this call failed to start it. Backends that
    // can fail only for lack of memory throw it, as wait() does; the others
    // leave what they could not submit for wait().
    virtual void submit() = 0;
};

} // namespace rawio

#endif // RAWIO_QUEUE_HPP
