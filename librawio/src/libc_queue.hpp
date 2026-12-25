#ifndef RAWIO_LIBC_QUEUE_HPP
#define RAWIO_LIBC_QUEUE_HPP

#include "libc_op.hpp"
#include "libc_pool.hpp"

#include <rawio/queue.hpp>

#include <poll.h>

#include <chrono>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace rawio {
namespace libc {

/**
 * The io_uring model on top of plain system calls. An operation is put into
 * the submission queue and started by the next wait()/wait_timeout(), in
 * submission order. From there it either waits for its fd in ::poll() and
 * runs on the queue's thread, or runs on a thread of the queue's own pool,
 * if it can block (files, block devices, path operations); a positional read
 * the page cache can serve whole is done right away. Either way its
 * outcome goes to the completion queue, which wait()/wait_timeout()
 * dispatches.
 *
 * An fd takes up to depth() operations reading from it and as many writing
 * to it; one more fails with ENOBUFS.
 */
class Queue final : public rawio::Queue {
private:
    using OpPtr = std::shared_ptr<Op>;

    struct Completion {
        OpPtr op;
        ssize_t result;
        int error;
    };

    // Operations waiting for an fd to become ready.
    struct Waiters {
        // Poll and Connect.
        std::list<OpPtr> polls;
        std::deque<OpPtr> reads;
        std::deque<OpPtr> writes;

        bool empty() const noexcept {
            return polls.empty() && reads.empty() && writes.empty();
        }

        // What to poll for; false if nothing is to be polled for now.
        bool events(short& events) const;
    };

    // How many Read and Write operations of an fd are not completed.
    struct Load {
        unsigned int reads = 0;
        unsigned int writes = 0;
    };

    std::deque<OpPtr> _sq;
    // Blocking operations taken off _sq and not yet handed to the pool: a
    // cancel() behind them in the queue still reaches them.
    std::deque<OpPtr> _staged;
    std::deque<Completion> _cq;
    // The _dispatch() calls now on the stack.
    unsigned int _dispatching = 0;

    std::unordered_map<int, Waiters> _waiters;
    std::unordered_map<int, Load> _load;
    std::multimap<std::chrono::steady_clock::time_point, OpPtr> _timers;

    // Started by the first blocking operation.
    std::unique_ptr<Pool> _pool;
    // Jobs of the pool per fd, and the close() waiting for them to finish:
    // closing an fd a thread is about to use would hand that thread whatever
    // gets the number next.
    std::unordered_map<int, unsigned int> _pool_fds;
    std::unordered_map<int, std::deque<OpPtr>> _closes;

    OpPtr _new_op(Op::Type type, int fd, const rawstd::TraceEvent& trace_event);

    template <typename T>
    rawio::Awaitable<T> _submit_one(OpPtr op);

    // Read and Write: rejects a bad fd and an fd with depth() operations of
    // that direction already, and sends a regular file or a block device to
    // the pool.
    rawio::Awaitable<size_t> _submit_io(
        Op::Type direction, int fd, size_t length,
        const rawstd::TraceEvent& trace_event, std::function<ssize_t()>&& run,
        std::function<ssize_t()>&& try_now = {}, bool buffered_write = false
    );

    // Takes a slot of the fd for `op` and puts it on _sq.
    void _push_accounted(Op::Type direction, const OpPtr& op);
    void _release(short mask, int fd);

    void _stage(OpPtr op);
    void _flush();
    bool
    _cancel_staged(const std::function<bool(const Op&)>& match, size_t& room);

    void _start(OpPtr op);
    void _start_blocking(OpPtr op);
    // Set while submit() runs: a close() of a socket, wherever it comes
    // from (_sq, or a deferred one released by _pool_job_gone()), goes to the
    // pool instead of running here. It can wait (SO_LINGER), which only a
    // call that is meant to wait may do on the calling thread.
    bool _offload_close = false;

    // Starts everything in _sq, in order.
    void _submit();

    void _complete(const OpPtr& op, ssize_t result);
    // The outcome of one run of a multishot operation that stays armed.
    void _complete_more(const OpPtr& op, int result);

    void _pool_job_gone(int fd);
    void _reap_pool();
    void _reap_timers();

    // Removes `op` if it waits for something that can be given up.
    bool _cancel_op(const rawio::Event* event);
    void _cancel_fd(int fd);
    // Cancels up to `room` operations; true once nothing is left to cancel.
    bool _cancel_waiters(Waiters& waiters, size_t& room);
    bool _cancel_some(size_t room);
    void _cancel_timers();

    void _process(int fd, short revents);
    void _process_polls(Waiters& waiters, short revents);
    void _process_reads(int fd, Waiters& waiters);
    void _process_writes(int fd, Waiters& waiters);

    // Waits for the fds and the pool for up to `msec` (forever if negative)
    // and completes what became ready.
    void _poll(int msec);

    void _dispatch(const Completion& completion);

    void _wait(int msec);

    bool _busy() const noexcept;

protected:
    void _attach(
        rawio::Event* event, std::coroutine_handle<> h, size_t* value,
        int* error
    ) noexcept override;

public:
    static const std::string& engine_name();
    static void setup_fd(int fd);

    explicit Queue(unsigned int depth) : rawio::Queue(depth) {}

    ~Queue() override;

    rawio::Awaitable<int>
    open(const char* path, int flags, mode_t mode) override;

    rawio::Awaitable<int> close(int fd) override;
    rawio::Awaitable<int> shutdown(int fd, int how) override;

    rawio::Awaitable<int> poll(int fd, unsigned int mask) override;

    rawio::PollStream poll_multishot(int fd, unsigned int mask) override;

    rawio::Awaitable<int>
    accept(int fd, sockaddr* addr, socklen_t* addrlen) override;

    rawio::AcceptStream accept_multishot(int fd) override;

    rawio::Awaitable<int>
    connect(int fd, const sockaddr* addr, socklen_t addrlen) override;

    rawio::Awaitable<size_t> read(int fd, void* buf, size_t size) override;

    rawio::Awaitable<size_t>
    readv(int fd, iovec* iov, unsigned int niov) override;

    rawio::Awaitable<size_t>
    pread(int fd, void* buf, size_t size, off_t offset) override;

    rawio::Awaitable<size_t>
    preadv(int fd, iovec* iov, unsigned int niov, off_t offset) override;

    rawio::Awaitable<size_t>
    recv(int fd, void* buf, size_t size, unsigned int flags) override;

    rawio::RecvStream recv_multishot(
        int fd, size_t entry_size, unsigned int entries, size_t size,
        unsigned int flags
    ) override;

    rawio::Awaitable<size_t>
    recvmsg(int fd, msghdr* msg, unsigned int flags) override;

    rawio::Awaitable<size_t>
    write(int fd, const void* buf, size_t size) override;

    rawio::Awaitable<size_t>
    writev(int fd, const iovec* iov, unsigned int niov) override;

    rawio::Awaitable<size_t> pwrite(
        int fd, const void* buf, size_t size, off_t offset, bool sync
    ) override;

    rawio::Awaitable<size_t> pwritev(
        int fd, const iovec* iov, unsigned int niov, off_t offset, bool sync
    ) override;

    rawio::Awaitable<int> fsync(int fd, bool datasync) override;

    rawio::Awaitable<int> stat(const char* path, struct stat* buf) override;

    rawio::Awaitable<int> unlink(const char* path) override;

    rawio::Awaitable<int>
    fallocate(int fd, int mode, off_t offset, off_t len) override;

    rawio::Awaitable<size_t>
    send(int fd, const void* buf, size_t size, unsigned int flags) override;

    rawio::Awaitable<size_t>
    sendmsg(int fd, const msghdr* msg, unsigned int flags) override;

    rawio::Awaitable<void> timeout(unsigned int usec) override;

    rawio::TimeoutStream timeout_multishot(unsigned int usec) override;

    rawio::Awaitable<void> cancel(rawio::Event* e) override;

    rawio::Awaitable<void> cancel(int fd) override;

    rawio::Awaitable<void> cancel_all() override;

    void submit() override;

    void wait() override;

    void wait_timeout(unsigned int msec) override;
    bool dispatching() const noexcept override { return _dispatching > 0; }

    bool poll_once() override {
        submit();
        return false;
    }
};

} // namespace libc
} // namespace rawio

#endif // RAWIO_LIBC_QUEUE_HPP
