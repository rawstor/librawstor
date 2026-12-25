#include "libc_queue.hpp"

#include "libc_stream.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/stream.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/gcc.h>
#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.h>
#include <rawstd/socket.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <system_error>
#include <utility>
#include <vector>

#include <cassert>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>

namespace {

std::string engine_name = "libc";

const unsigned int max_pool_threads = 16;

mode_t mode_of(int fd) noexcept {
    struct stat st;
    if (::fstat(fd, &st) == -1) {
        // The operation itself reports what is wrong with the fd.
        errno = 0;
        return 0;
    }
    return st.st_mode;
}

// Whether I/O on a file of this mode can block no matter what ::poll() says
// about it.
bool is_disk(mode_t mode) noexcept {
    return S_ISREG(mode) || S_ISBLK(mode) || S_ISDIR(mode);
}

bool is_nonblock(int fd) noexcept {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags == -1) {
        errno = 0;
        return false;
    }
    return flags & O_NONBLOCK;
}

bool would_block(ssize_t result) noexcept {
    return result == -EAGAIN || result == -EWOULDBLOCK || result == -EINTR;
}

bool is_stream_socket(int fd) noexcept {
    int type = 0;
    socklen_t len = sizeof(type);
    if (::getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == -1) {
        // recv() itself reports what is wrong with the fd.
        errno = 0;
        return false;
    }
    return type == SOCK_STREAM;
}

// A listening socket is often polled by several queues at once (one per
// server worker thread): every one of them sees it readable, but only one
// wins the connection. accept() is only safe to try then on a non-blocking
// socket -- a losing queue gets EAGAIN and keeps waiting.
void set_listen_nonblock(int fd) {
    int res = rawstd_socket_set_nonblock(fd);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Starts a connect(2) without waiting for the peer, a blocking socket
// included: the connection goes on by itself once started, so the socket gets
// its mode back right away.
ssize_t
connect_start(int fd, const sockaddr* addr, socklen_t addrlen) noexcept {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags == -1) {
        return rawio::libc::syscall_result(flags);
    }
    if (!(flags & O_NONBLOCK) &&
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return rawio::libc::syscall_result(-1);
    }
    ssize_t res = rawio::libc::syscall_result(::connect(fd, addr, addrlen));
    if (!(flags & O_NONBLOCK) && ::fcntl(fd, F_SETFL, flags) == -1) {
        return rawio::libc::syscall_result(-1);
    }
    return res;
}

ssize_t accept_one(int fd, sockaddr* addr, socklen_t* addrlen) noexcept {
    ssize_t res = rawio::libc::syscall_result(::accept(fd, addr, addrlen));
    if (res < 0) {
        return res;
    }
    try {
        rawio::libc::Queue::setup_fd(res);
    } catch (const std::system_error& e) {
        rawstd_error("Failed to setup fd %zd: %s\n", res, e.what());
        ::close(res);
        return -e.code().value();
    } catch (const std::exception& e) {
        rawstd_error("Failed to setup fd %zd: %s\n", res, e.what());
        ::close(res);
        return -EIO;
    }
    return res;
}

ssize_t pwritev_one(
    int fd, const iovec* iov, unsigned int niov, off_t offset, bool sync
) noexcept {
#if defined(RAWSTD_ON_LINUX)
    return rawio::libc::syscall_result(
        ::pwritev2(fd, iov, niov, offset, sync ? RWF_DSYNC : 0)
    );
#elif defined(RAWSTD_ON_MACOS)
    ssize_t res = rawio::libc::syscall_result(::pwritev(fd, iov, niov, offset));
    if (res >= 0 && sync) {
        ssize_t sres = rawio::libc::syscall_result(::fcntl(fd, F_FULLFSYNC));
        if (sres < 0) {
            return sres;
        }
    }
    return res;
#else
#error "Unexpected platform"
#endif
}

// Reads what the page cache holds, without waiting for the disk. Anything
// short of the whole `length` is -EAGAIN: the pool then does the read as
// asked, and reports what is wrong with it, if anything.
ssize_t preadv_cached(
    int fd, const iovec* iov, unsigned int niov, off_t offset, size_t length
) noexcept {
#if defined(RAWSTD_ON_LINUX)
    if (offset >= 0) {
        ssize_t res = rawio::libc::syscall_result(
            ::preadv2(fd, iov, niov, offset, RWF_NOWAIT)
        );
        if (res >= 0 && static_cast<size_t>(res) == length) {
            return res;
        }
    }
#else
    (void)fd;
    (void)iov;
    (void)niov;
    (void)offset;
    (void)length;
#endif
    return -EAGAIN;
}

// The run() of a write() or a writev() that the poll loop serves: what a
// socket or a pipe did not take stays at the head of its fd until it is
// writable again, so the operation completes with the whole of it. An error
// after a part went out completes it with that part.
std::function<ssize_t()> write_whole(int fd, std::vector<iovec> iov) {
    size_t first = 0;
    ssize_t done = 0;
    return [fd, iov = std::move(iov), first, done]() mutable -> ssize_t {
        ssize_t res = rawio::libc::syscall_result(
            ::writev(fd, iov.data() + first, iov.size() - first)
        );
        if (res < 0) {
            return would_block(res) || !done ? res : done;
        }
        done += res;
        size_t sent = res;
        while (first < iov.size() && sent >= iov[first].iov_len) {
            sent -= iov[first].iov_len;
            ++first;
        }
        if (first == iov.size() || !res) {
            return done;
        }
        iov[first].iov_base = static_cast<char*>(iov[first].iov_base) + sent;
        iov[first].iov_len -= sent;
        return -EAGAIN;
    };
}

} // namespace

namespace rawio {
namespace libc {

const std::string& Queue::engine_name() {
    return ::engine_name;
}

void Queue::setup_fd(int fd) {
    int res;
    static unsigned int bufsize = 16 * 1024 * 1024;

    // accept() has no portable equivalent of Linux's accept4(SOCK_CLOEXEC)
    // that also works on macOS, so this is the only way to close the fd's
    // post-accept()/socket() window here -- without it, such a socket
    // stays open across the fork()+exec() the LVM/ZFS backends use to
    // shell out to lvcreate/zfs/etc. (src/subprocess.cpp).
    res = rawstd_socket_set_cloexec(fd);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    res = rawstd_socket_set_nonblock(fd);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    // No-op on Linux (send()/sendmsg() suppress SIGPIPE per-call via
    // MSG_NOSIGNAL instead); on macOS this is the only way to suppress it,
    // since macOS has no per-call flag equivalent.
    res = rawstd_socket_set_nosigpipe(fd);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    res = rawstd_socket_set_snd_bufsize(fd, bufsize);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    res = rawstd_socket_set_rcv_bufsize(fd, bufsize);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    res = rawstd_socket_set_nodelay(fd);
    if (res) {
        if (res == -EOPNOTSUPP) {
            rawstd_warning(
                "Failed to set IPPROTO_TCP/TCP_NODELAY for descriptor %d: "
                "%s\n",
                fd, strerror(-res)
            );
        } else {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    }
}

// Cancels everything and dispatches the outcomes until nothing is left:
// a coroutine resumed on the way may submit more. A blocking call a thread
// is already in can not be interrupted, so its buffers are in use until it
// returns, and this waits for it.
Queue::~Queue() {
    try {
        while (_busy()) {
            while (!_sq.empty()) {
                OpPtr op = std::move(_sq.front());
                _sq.pop_front();
                // cancel() and close() still do their job: the rest
                // is not started.
                if (op->type == Op::Type::Inline ||
                    op->type == Op::Type::Close) {
                    _start(std::move(op));
                } else {
                    _complete(op, -ECANCELED);
                }
            }
            _flush();

            _cancel_some(SIZE_MAX);
            _cancel_timers();

            if (_cq.empty() && _pool != nullptr) {
                _pool->wait();
            }
            _reap_pool();

            while (!_cq.empty()) {
                Completion completion = std::move(_cq.front());
                _cq.pop_front();
                try {
                    _dispatch(completion);
                } catch (const std::exception& e) {
                    rawstd_warning("Failed to dispatch: %s\n", e.what());
                }
            }
        }
    } catch (const std::exception& e) {
        rawstd_error("Failed to cancel operations: %s\n", e.what());
    }
}

bool Queue::_busy() const noexcept {
    return !_sq.empty() || !_staged.empty() || !_cq.empty() ||
           !_waiters.empty() || !_timers.empty() || !_closes.empty() ||
           (_pool != nullptr && !_pool->idle());
}

Queue::OpPtr
Queue::_new_op(Op::Type type, int fd, const rawstd::TraceEvent& trace_event) {
    return std::make_shared<Op>(type, fd, trace_event);
}

template <typename T>
rawio::Awaitable<T> Queue::_submit_one(OpPtr op) {
    rawio::Event* event = static_cast<rawio::Event*>(op.get());
    _sq.push_back(std::move(op));
    return rawio::Awaitable<T>(this, event);
}

void Queue::_push_accounted(Op::Type direction, const OpPtr& op) {
    int fd = op->fd;
    // ::poll() skips a negative fd for good, so an operation on one would
    // never complete: it fails at once instead.
    if (fd < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }

    Load& load = _load[fd];
    unsigned int& count =
        direction == Op::Type::Read ? load.reads : load.writes;
    if (count >= depth()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOBUFS);
    }
    ++count;

    try {
        _sq.push_back(op);
    } catch (...) {
        _release(op->mask, fd);
        throw;
    }
}

// `mask` is POLLIN or POLLOUT, whichever way the slot was taken.
void Queue::_release(short mask, int fd) {
    auto it = _load.find(fd);
    assert(it != _load.end());
    Load& load = it->second;
    --(mask == POLLIN ? load.reads : load.writes);
    if (!load.reads && !load.writes) {
        _load.erase(it);
    }
}

rawio::Awaitable<size_t> Queue::_submit_io(
    Op::Type direction, int fd, size_t length,
    const rawstd::TraceEvent& trace_event, std::function<ssize_t()>&& run,
    std::function<ssize_t()>&& try_now, bool buffered_write
) {
    OpPtr op = _new_op(direction, fd, trace_event);
    op->run = std::move(run);
    op->length = length;
    // The direction stays in `mask` for _complete() to release the slot of
    // an operation the pool runs.
    op->mask = direction == Op::Type::Read ? POLLIN : POLLOUT;
    mode_t mode = mode_of(fd);
    if (is_disk(mode)) {
        op->type = Op::Type::Blocking;
        op->try_now = std::move(try_now);
        // Buffered writes to one file take turns on its inode lock anyway:
        // more threads only fight for it.
        op->serial = buffered_write && S_ISREG(mode);
    }
    _push_accounted(direction, op);
    return rawio::Awaitable<size_t>(this, static_cast<rawio::Event*>(op.get()));
}

void Queue::_start_blocking(OpPtr op) {
    int fd = op->fd;
    try {
        if (_pool == nullptr) {
            _pool = std::make_unique<Pool>(
                std::clamp(depth(), 1u, max_pool_threads)
            );
        }
        _pool->submit(op);
    } catch (const std::system_error& e) {
        _complete(op, -e.code().value());
        if (fd >= 0 && op->type != Op::Type::Close) {
            _pool_job_gone(fd);
        }
    }
}

void Queue::_stage(OpPtr op) {
    if (op->fd >= 0 && op->type != Op::Type::Close) {
        ++_pool_fds[op->fd];
    }
    _staged.push_back(std::move(op));
}

void Queue::_flush() {
    while (!_staged.empty()) {
        OpPtr op = std::move(_staged.front());
        _staged.pop_front();
        ssize_t res = op->try_now ? op->try_now() : -EAGAIN;
        if (res == -EAGAIN) {
            _start_blocking(std::move(op));
            continue;
        }
        int fd = op->fd;
        _complete(op, res);
        _pool_job_gone(fd);
    }
}

void Queue::_start(OpPtr op) {
    switch (op->type) {
    case Op::Type::Inline:
        _complete(op, op->run());
        break;

    case Op::Type::Blocking:
        _stage(std::move(op));
        break;

    case Op::Type::Close:
        if (_pool_fds.count(op->fd)) {
            _closes[op->fd].push_back(std::move(op));
        } else if (_offload_close || is_disk(mode_of(op->fd))) {
            _stage(std::move(op));
        } else {
            _complete(op, op->run());
        }
        break;

    case Op::Type::Poll:
        _waiters[op->fd].polls.push_back(std::move(op));
        break;

    case Op::Type::Read:
        _waiters[op->fd].reads.push_back(std::move(op));
        break;

    case Op::Type::Write:
        _waiters[op->fd].writes.push_back(std::move(op));
        break;

    case Op::Type::Connect: {
        ssize_t res = op->run();
        if (res == -EINPROGRESS || res == -EINTR) {
            op->mask = POLLOUT;
            _waiters[op->fd].polls.push_back(std::move(op));
        } else {
            _complete(op, res);
        }
        break;
    }

    case Op::Type::Timer:
        _timers.emplace(op->deadline, std::move(op));
        break;
    }
}

void Queue::_submit() {
    while (!_sq.empty()) {
        OpPtr op = std::move(_sq.front());
        _sq.pop_front();
        _start(std::move(op));
    }
    _flush();
}

void Queue::_complete(const OpPtr& op, ssize_t result) {
    // An operation without a slot has no mask here.
    if (op->type == Op::Type::Read || op->type == Op::Type::Write ||
        (op->type == Op::Type::Blocking && op->mask)) {
        _release(op->mask, op->fd);
    }

    int error = result < 0 ? static_cast<int>(-result) : 0;
    _cq.push_back({op, error ? 0 : result, error});
}

void Queue::_complete_more(const OpPtr& op, int result) {
    op->undelivered = true;
    _cq.push_back({op, result, 0});
}

void Queue::_pool_job_gone(int fd) {
    auto it = _pool_fds.find(fd);
    if (it == _pool_fds.end() || --it->second) {
        return;
    }
    _pool_fds.erase(it);

    auto closes = _closes.find(fd);
    if (closes == _closes.end()) {
        return;
    }
    std::deque<OpPtr> ops = std::move(closes->second);
    _closes.erase(closes);
    for (OpPtr& op : ops) {
        _start(std::move(op));
    }
}

void Queue::_reap_pool() {
    if (_pool == nullptr) {
        return;
    }
    for (Pool::Done& done : _pool->reap()) {
        _complete(done.op, done.result);
        if (done.op->fd >= 0 && done.op->type != Op::Type::Close) {
            _pool_job_gone(done.op->fd);
        }
    }
}

void Queue::_reap_timers() {
    std::chrono::steady_clock::time_point now =
        std::chrono::steady_clock::now();

    std::vector<OpPtr> rearm;
    while (!_timers.empty() && _timers.begin()->first <= now) {
        OpPtr op = std::move(_timers.begin()->second);
        _timers.erase(_timers.begin());

        if (!op->multishot()) {
            _complete(op, 0);
            continue;
        }
        if (!op->undelivered) {
            _complete_more(op, 0);
        }
        rearm.push_back(std::move(op));
    }

    for (OpPtr& op : rearm) {
        op->deadline = now + op->interval;
        _timers.emplace(op->deadline, std::move(op));
    }
}

bool Queue::_cancel_op(const rawio::Event* event) {
    auto match = [event](const OpPtr& op) {
        return static_cast<const rawio::Event*>(op.get()) == event;
    };

    for (auto it = _waiters.begin(); it != _waiters.end(); ++it) {
        Waiters& waiters = it->second;
        OpPtr op;
        auto take = [&op, &match](auto& ops) {
            auto found = std::find_if(ops.begin(), ops.end(), match);
            if (found == ops.end()) {
                return false;
            }
            op = std::move(*found);
            ops.erase(found);
            return true;
        };
        if (take(waiters.polls) || take(waiters.reads) ||
            take(waiters.writes)) {
            if (waiters.empty()) {
                _waiters.erase(it);
            }
            _complete(op, -ECANCELED);
            return true;
        }
    }

    for (auto it = _timers.begin(); it != _timers.end(); ++it) {
        if (match(it->second)) {
            OpPtr op = std::move(it->second);
            _timers.erase(it);
            _complete(op, -ECANCELED);
            return true;
        }
    }

    for (auto it = _closes.begin(); it != _closes.end(); ++it) {
        auto found = std::find_if(it->second.begin(), it->second.end(), match);
        if (found != it->second.end()) {
            OpPtr op = std::move(*found);
            it->second.erase(found);
            if (it->second.empty()) {
                _closes.erase(it);
            }
            _complete(op, -ECANCELED);
            return true;
        }
    }

    size_t one = 1;
    auto same = [event](const Op& op) {
        return static_cast<const rawio::Event*>(&op) == event;
    };
    _cancel_staged(same, one);
    if (!one) {
        return true;
    }

    if (_pool != nullptr) {
        OpPtr op = _pool->take([event](const Op& op) {
            return static_cast<const rawio::Event*>(&op) == event;
        });
        if (op != nullptr) {
            _complete(op, -ECANCELED);
            if (op->fd >= 0 && op->type != Op::Type::Close) {
                _pool_job_gone(op->fd);
            }
            return true;
        }
    }

    return false;
}

// Cancels up to `room` staged operations; false if a matching one is left.
bool Queue::_cancel_staged(
    const std::function<bool(const Op&)>& match, size_t& room
) {
    while (true) {
        auto it = std::find_if(
            _staged.begin(), _staged.end(),
            [&match](const OpPtr& op) { return match(*op); }
        );
        if (it == _staged.end()) {
            return true;
        }
        if (!room) {
            return false;
        }
        OpPtr op = std::move(*it);
        _staged.erase(it);
        _complete(op, -ECANCELED);
        --room;
        if (op->fd >= 0 && op->type != Op::Type::Close) {
            _pool_job_gone(op->fd);
        }
    }
}

bool Queue::_cancel_waiters(Waiters& waiters, size_t& room) {
    while (!waiters.polls.empty() && room) {
        OpPtr op = std::move(waiters.polls.front());
        waiters.polls.pop_front();
        _complete(op, -ECANCELED);
        --room;
    }
    while (!waiters.reads.empty() && room) {
        OpPtr op = std::move(waiters.reads.front());
        waiters.reads.pop_front();
        _complete(op, -ECANCELED);
        --room;
    }
    while (!waiters.writes.empty() && room) {
        OpPtr op = std::move(waiters.writes.front());
        waiters.writes.pop_front();
        _complete(op, -ECANCELED);
        --room;
    }
    return waiters.empty();
}

void Queue::_cancel_fd(int fd) {
    auto it = _waiters.find(fd);
    if (it != _waiters.end()) {
        size_t room = SIZE_MAX;
        _cancel_waiters(it->second, room);
        _waiters.erase(it);
    }

    auto match = [fd](const Op& op) {
        return op.fd == fd && op.type != Op::Type::Close;
    };
    size_t room = SIZE_MAX;
    _cancel_staged(match, room);

    if (_pool != nullptr) {
        while (OpPtr op = _pool->take(match)) {
            _complete(op, -ECANCELED);
            _pool_job_gone(fd);
        }
    }
}

bool Queue::_cancel_some(size_t room) {
    for (auto it = _waiters.begin(); it != _waiters.end();) {
        if (!_cancel_waiters(it->second, room)) {
            return false;
        }
        it = _waiters.erase(it);
    }

    auto staged = [](const Op& op) { return op.type != Op::Type::Close; };
    if (!_cancel_staged(staged, room)) {
        return false;
    }

    if (_pool != nullptr) {
        // A close() still runs: it releases the fd.
        auto match = [](const Op& op) { return op.type != Op::Type::Close; };
        while (room) {
            OpPtr op = _pool->take(match);
            if (op == nullptr) {
                return true;
            }
            _complete(op, -ECANCELED);
            --room;
            if (op->fd >= 0) {
                _pool_job_gone(op->fd);
            }
        }
        return !_pool->queued(match);
    }

    return true;
}

void Queue::_cancel_timers() {
    while (!_timers.empty()) {
        OpPtr op = std::move(_timers.begin()->second);
        _timers.erase(_timers.begin());
        _complete(op, -ECANCELED);
    }
}

bool Queue::Waiters::events(short& events) const {
    bool any = false;
    events = 0;
    for (const OpPtr& op : polls) {
        if (!op->undelivered) {
            events |= op->mask;
            any = true;
        }
    }
    for (const OpPtr& op : reads) {
        if (!op->undelivered && (!op->ready || op->ready())) {
            events |= POLLIN;
            any = true;
            break;
        }
    }
    if (!writes.empty()) {
        events |= POLLOUT;
        any = true;
    }
    return any;
}

void Queue::_process_polls(Waiters& waiters, short revents) {
    for (auto it = waiters.polls.begin(); it != waiters.polls.end();) {
        OpPtr& op = *it;
        if (op->undelivered ||
            !((op->mask | POLLERR | POLLHUP | POLLNVAL) & revents)) {
            ++it;
            continue;
        }

        if (op->multishot()) {
            _complete_more(op, revents);
            ++it;
            continue;
        }

        if (op->type == Op::Type::Connect) {
            int err = 0;
            socklen_t len = sizeof(err);
            ssize_t res = syscall_result(
                ::getsockopt(op->fd, SOL_SOCKET, SO_ERROR, &err, &len)
            );
            if (res >= 0) {
                res = err ? -err : 0;
            }
            if (res >= 0 && !(revents & POLLOUT)) {
                res = -ENOTCONN;
            }
            _complete(op, res);
        } else {
            _complete(op, revents);
        }
        it = waiters.polls.erase(it);
    }
}

void Queue::_process_reads(int fd, Waiters& waiters) {
    // Trying one more operation after a full one is safe only if it can not
    // block.
    bool more = waiters.reads.size() > 1 && is_nonblock(fd);

    for (size_t i = 0; i < waiters.reads.size();) {
        OpPtr op = waiters.reads[i];
        if (op->undelivered || (op->ready && !op->ready())) {
            ++i;
            continue;
        }

        ssize_t res = op->run();
        if (would_block(res)) {
            return;
        }

        waiters.reads.erase(waiters.reads.begin() + i);
        if (op->multishot() && res >= 0) {
            // To the back, so that it does not starve the rest.
            waiters.reads.push_back(op);
            _complete_more(op, res);
            return;
        }
        _complete(op, res);
        if (!more || res < 0 || static_cast<size_t>(res) != op->length) {
            return;
        }
    }
}

void Queue::_process_writes(int fd, Waiters& waiters) {
    bool more = waiters.writes.size() > 1 && is_nonblock(fd);

    while (!waiters.writes.empty()) {
        OpPtr op = waiters.writes.front();
        ssize_t res = op->run();
        if (would_block(res)) {
            return;
        }

        waiters.writes.pop_front();
        _complete(op, res);
        if (!more || res < 0 || static_cast<size_t>(res) != op->length) {
            return;
        }
    }
}

void Queue::_process(int fd, short revents) {
    auto it = _waiters.find(fd);
    if (it == _waiters.end()) {
        return;
    }
    Waiters& waiters = it->second;

    _process_polls(waiters, revents);
    if (revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL)) {
        _process_reads(fd, waiters);
    }
    if (revents & (POLLOUT | POLLERR | POLLHUP | POLLNVAL)) {
        _process_writes(fd, waiters);
    }

    if (waiters.empty()) {
        _waiters.erase(it);
    }
}

void Queue::_poll(int msec) {
    std::vector<pollfd> fds;
    fds.reserve(_waiters.size() + 1);
    for (const auto& [fd, waiters] : _waiters) {
        short events;
        if (waiters.events(events)) {
            fds.push_back({.fd = fd, .events = events, .revents = 0});
        }
    }

    size_t nwaiters = fds.size();
    if (_pool != nullptr && !_pool->idle()) {
        fds.push_back({.fd = _pool->wake_fd(), .events = POLLIN, .revents = 0});
    }

    // Completions are there already and nothing else can add to them.
    if (fds.empty() && !_cq.empty()) {
        return;
    }

    rawstd_trace("poll()\n");
    int res = ::poll(fds.data(), fds.size(), msec);
    rawstd_trace("poll(): res = %d\n", res);
    if (res == -1) {
        RAWSTD_THROW_ERRNO();
    }

    for (size_t i = 0; i < nwaiters && res > 0; ++i) {
        if (fds[i].revents) {
            _process(fds[i].fd, fds[i].revents);
        }
    }
}

void Queue::_dispatch(const Completion& completion) {
    Op& op = *completion.op;
    if (completion.error) {
        RAWSTD_TRACE_EVENT_MESSAGE(
            op.trace_event, "error %s\n", strerror(completion.error)
        );
    }

    if (op.multishot()) {
        op.undelivered = false;
        op.deliver(static_cast<int>(completion.result), completion.error);
    } else {
        if (op.value != nullptr) {
            *op.value = static_cast<size_t>(completion.result);
        }
        if (op.error != nullptr) {
            *op.error = completion.error;
        }
        if (op.handle) {
            op.handle.resume();
        }
    }

    // A resumed rawstd::DetachedTask that threw does not throw out of
    // resume() itself.
    rawstd::DetachedTask::rethrow_if_pending();
}

void Queue::_wait(int msec) {
    std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(msec);

    while (true) {
        _submit();
        _reap_pool();
        _reap_timers();

        // Even with completions at hand the fds are looked at, so that a
        // stream of operations completing at once does not starve them.
        bool completed = !_cq.empty();

        int poll_msec = msec;
        if (completed) {
            poll_msec = 0;
        } else if (msec >= 0) {
            poll_msec = std::max<int64_t>(
                std::chrono::ceil<std::chrono::milliseconds>(
                    deadline - std::chrono::steady_clock::now()
                )
                    .count(),
                0
            );
        }
        if (!_timers.empty()) {
            int64_t timer_msec = std::clamp<int64_t>(
                std::chrono::ceil<std::chrono::milliseconds>(
                    _timers.begin()->first - std::chrono::steady_clock::now()
                )
                    .count(),
                0, INT_MAX
            );
            if (poll_msec < 0 || timer_msec < poll_msec) {
                poll_msec = timer_msec;
            }
        }

        _poll(poll_msec);
        _reap_pool();
        _reap_timers();

        if (!_cq.empty()) {
            break;
        }
        if (msec >= 0 && std::chrono::steady_clock::now() >= deadline) {
            RAWSTD_THROW_SYSTEM_ERROR(ETIME);
        }
    }

    // Each completion leaves the queue before it is dispatched: the coroutine
    // it resumes may call back into this queue, wait() included.
    while (!_cq.empty()) {
        Completion completion = std::move(_cq.front());
        _cq.pop_front();
        _dispatch(completion);
    }
}

void Queue::submit() {
    // Starts what is in the submission queue the way wait() would, but
    // leaves the completion queue alone: nothing is dispatched here. A
    // close() is handed to the pool, since it may block. A failure is thrown
    // like wait() does, not swallowed: an operation that failed halfway can
    // not be retried, so the caller must hear about it.
    struct Offload {
        bool& flag;
        explicit Offload(bool& flag) : flag(flag) { flag = true; }
        ~Offload() { flag = false; }
    } offload(_offload_close);
    _submit();
}

void Queue::wait() {
    _wait(-1);
}

void Queue::wait_timeout(unsigned int msec) {
    _wait(std::min<unsigned int>(msec, INT_MAX));
}

bool Queue::poll_once() {
    submit();
    _reap_pool();
    _reap_timers();
    _poll(0);
    _reap_pool();
    _reap_timers();

    if (_cq.empty()) {
        return false;
    }

    while (!_cq.empty()) {
        Completion completion = std::move(_cq.front());
        _cq.pop_front();
        _dispatch(completion);
    }
    return true;
}

void Queue::_attach(
    rawio::Event* event, std::coroutine_handle<> h, size_t* value, int* error
) noexcept {
    Op* op = static_cast<Op*>(event);
    op->handle = h;
    op->value = value;
    op->error = error;
}

rawio::Awaitable<int> Queue::open(const char* path, int flags, mode_t mode) {
    OpPtr op = _new_op(
        Op::Type::Blocking, -1,
        RAWSTD_TRACE_EVENT('|', "flags = %d, mode = %d\n", flags, mode)
    );
    op->run = [path = std::string(path), flags, mode]() {
        return syscall_result(::open(path.c_str(), flags, mode));
    };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<int> Queue::close(int fd) {
    OpPtr op =
        _new_op(Op::Type::Close, fd, RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd));
    op->run = [fd]() { return syscall_result(::close(fd)); };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<int> Queue::shutdown(int fd, int how) {
    OpPtr op = _new_op(
        Op::Type::Inline, fd,
        RAWSTD_TRACE_EVENT('|', "fd = %d, how = %d\n", fd, how)
    );
    op->run = [fd, how]() { return syscall_result(::shutdown(fd, how)); };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<int> Queue::poll(int fd, unsigned int mask) {
    if (fd < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }
    OpPtr op = _new_op(
        Op::Type::Poll, fd,
        RAWSTD_TRACE_EVENT('|', "fd = %d, mask = %u\n", fd, mask)
    );
    op->mask = mask;
    return _submit_one<int>(std::move(op));
}

rawio::PollStream Queue::poll_multishot(int fd, unsigned int mask) {
    if (fd < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }
    OpPtr op = _new_op(
        Op::Type::Poll, fd,
        RAWSTD_TRACE_EVENT('|', "fd = %d, mask = %u\n", fd, mask)
    );
    op->mask = mask;

    auto stream = std::make_shared<PollSlotStream>(*this);
    stream->set_event(static_cast<rawio::Event*>(op.get()));
    op->deliver = [stream](int result, int error) {
        stream->on_completion(result, error);
    };
    _sq.push_back(std::move(op));
    return rawio::PollStream(std::move(stream));
}

rawio::Awaitable<int>
Queue::accept(int fd, sockaddr* addr, socklen_t* addrlen) {
    set_listen_nonblock(fd);
    OpPtr op =
        _new_op(Op::Type::Read, fd, RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd));
    op->mask = POLLIN;
    op->run = [fd, addr, addrlen]() { return accept_one(fd, addr, addrlen); };
    // A descriptor is not a transfer length: one connection per readiness.
    op->length = SIZE_MAX;
    _push_accounted(Op::Type::Read, op);
    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(op.get()));
}

rawio::AcceptStream Queue::accept_multishot(int fd) {
    set_listen_nonblock(fd);
    OpPtr op =
        _new_op(Op::Type::Read, fd, RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd));
    op->mask = POLLIN;
    op->run = [fd]() { return accept_one(fd, nullptr, nullptr); };

    auto stream = std::make_shared<AcceptSlotStream>(*this);
    stream->set_event(static_cast<rawio::Event*>(op.get()));
    op->deliver = [stream](int result, int error) {
        stream->on_completion(result, error);
    };
    _push_accounted(Op::Type::Read, op);
    return rawio::AcceptStream(std::move(stream));
}

rawio::Awaitable<int>
Queue::connect(int fd, const sockaddr* addr, socklen_t addrlen) {
    if (fd < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }
    OpPtr op = _new_op(
        Op::Type::Connect, fd, RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd)
    );
    op->run = [fd, addr, addrlen]() {
        return connect_start(fd, addr, addrlen);
    };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<size_t> Queue::read(int fd, void* buf, size_t size) {
    return _submit_io(
        Op::Type::Read, fd, size,
        RAWSTD_TRACE_EVENT('|', "fd = %d, size = %zu\n", fd, size),
        [fd, buf, size]() { return syscall_result(::read(fd, buf, size)); }
    );
}

rawio::Awaitable<size_t> Queue::readv(int fd, iovec* iov, unsigned int niov) {
    return _submit_io(
        Op::Type::Read, fd, rawstd_iovec_size(iov, niov),
        RAWSTD_TRACE_EVENT('|', "fd = %d, niov = %u\n", fd, niov),
        [fd, iov, niov]() { return syscall_result(::readv(fd, iov, niov)); }
    );
}

rawio::Awaitable<size_t>
Queue::pread(int fd, void* buf, size_t size, off_t offset) {
    return _submit_io(
        Op::Type::Read, fd, size,
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, size = %zu, offset = %jd\n", fd, size,
            (intmax_t)offset
        ),
        [fd, buf, size, offset]() {
            return syscall_result(::pread(fd, buf, size, offset));
        },
        [fd, buf, size, offset]() {
            iovec iov{.iov_base = buf, .iov_len = size};
            return preadv_cached(fd, &iov, 1, offset, size);
        }
    );
}

rawio::Awaitable<size_t>
Queue::preadv(int fd, iovec* iov, unsigned int niov, off_t offset) {
    size_t size = rawstd_iovec_size(iov, niov);
    return _submit_io(
        Op::Type::Read, fd, size,
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, niov = %u, offset = %jd\n", fd, niov,
            (intmax_t)offset
        ),
        [fd, iov, niov, offset]() {
            return syscall_result(::preadv(fd, iov, niov, offset));
        },
        [fd, iov, niov, offset, size]() {
            return preadv_cached(fd, iov, niov, offset, size);
        }
    );
}

rawio::Awaitable<size_t>
Queue::recv(int fd, void* buf, size_t size, unsigned int flags) {
    return _submit_io(
        Op::Type::Read, fd, size,
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, size = %zu, flags = %u\n", fd, size, flags
        ),
        [fd, buf, size, flags]() {
            return syscall_result(::recv(fd, buf, size, flags));
        }
    );
}

rawio::RecvStream Queue::recv_multishot(
    int fd, size_t entry_size, unsigned int entries, size_t size,
    unsigned int flags
) {
    OpPtr op = _new_op(
        Op::Type::Read, fd,
        RAWSTD_TRACE_EVENT(
            '|',
            "fd = %d, entry_size = %zu, entries = %u, size = %zu, "
            "flags = %u\n",
            fd, entry_size, entries, size, flags
        )
    );
    op->mask = POLLIN;

    auto stream = std::make_shared<RecvBuffers>(
        *this, entry_size, entries, is_stream_socket(fd)
    );
    stream->set_event(static_cast<rawio::Event*>(op.get()));
    op->ready = [stream]() { return stream->wants_data(); };
    op->run = [stream, fd, flags]() { return stream->fill(fd, flags); };
    op->deliver = [stream](int, int error) { stream->on_completion(error); };
    _push_accounted(Op::Type::Read, op);
    return rawio::RecvStream(std::move(stream));
}

rawio::Awaitable<size_t>
Queue::recvmsg(int fd, msghdr* msg, unsigned int flags) {
    return _submit_io(
        Op::Type::Read, fd, rawstd_iovec_size(msg->msg_iov, msg->msg_iovlen),
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, niov = %u, flags = %u\n", fd,
            (unsigned int)msg->msg_iovlen, flags
        ),
        [fd, msg, flags]() { return syscall_result(::recvmsg(fd, msg, flags)); }
    );
}

rawio::Awaitable<size_t> Queue::write(int fd, const void* buf, size_t size) {
    return _submit_io(
        Op::Type::Write, fd, size,
        RAWSTD_TRACE_EVENT('|', "fd = %d, size = %zu\n", fd, size),
        is_disk(mode_of(fd))
            ? std::function<ssize_t()>([fd, buf, size]() {
                  return syscall_result(::write(fd, buf, size));
              })
            : write_whole(fd, {{const_cast<void*>(buf), size}}),
        {}, true
    );
}

rawio::Awaitable<size_t>
Queue::writev(int fd, const iovec* iov, unsigned int niov) {
    return _submit_io(
        Op::Type::Write, fd, rawstd_iovec_size(iov, niov),
        RAWSTD_TRACE_EVENT('|', "fd = %d, niov = %u\n", fd, niov),
        is_disk(mode_of(fd)) ? std::function<ssize_t()>([fd, iov, niov]() {
            return syscall_result(::writev(fd, iov, niov));
        })
                             : write_whole(fd, {iov, iov + niov}),
        {}, true
    );
}

rawio::Awaitable<size_t>
Queue::pwrite(int fd, const void* buf, size_t size, off_t offset, bool sync) {
    return _submit_io(
        Op::Type::Write, fd, size,
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, size = %zu, offset = %jd, sync = %d\n", fd, size,
            (intmax_t)offset, sync
        ),
        [fd, buf, size, offset, sync]() -> ssize_t {
            if (!sync) {
                return syscall_result(::pwrite(fd, buf, size, offset));
            }
            iovec iov{.iov_base = const_cast<void*>(buf), .iov_len = size};
            return pwritev_one(fd, &iov, 1, offset, sync);
        },
        {}, !sync
    );
}

rawio::Awaitable<size_t> Queue::pwritev(
    int fd, const iovec* iov, unsigned int niov, off_t offset, bool sync
) {
    return _submit_io(
        Op::Type::Write, fd, rawstd_iovec_size(iov, niov),
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, niov = %u, offset = %jd, sync = %d\n", fd, niov,
            (intmax_t)offset, sync
        ),
        [fd, iov, niov, offset, sync]() {
            return pwritev_one(fd, iov, niov, offset, sync);
        },
        {}, !sync
    );
}

rawio::Awaitable<int> Queue::fsync(int fd, bool datasync) {
    OpPtr op = _new_op(
        Op::Type::Blocking, fd,
        RAWSTD_TRACE_EVENT('|', "fd = %d, datasync = %d\n", fd, datasync)
    );
    op->run = [fd, datasync]() -> ssize_t {
#if defined(RAWSTD_ON_LINUX)
        return syscall_result(datasync ? ::fdatasync(fd) : ::fsync(fd));
#elif defined(RAWSTD_ON_MACOS)
        (void)datasync;
        return syscall_result(::fcntl(fd, F_FULLFSYNC));
#else
#error "Unexpected platform"
#endif
    };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<int> Queue::stat(const char* path, struct stat* buf) {
    OpPtr op =
        _new_op(Op::Type::Blocking, -1, RAWSTD_TRACE_EVENT('|', "%s\n", path));
    op->run = [path = std::string(path), buf]() {
        return syscall_result(::stat(path.c_str(), buf));
    };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<int> Queue::unlink(const char* path) {
    OpPtr op =
        _new_op(Op::Type::Blocking, -1, RAWSTD_TRACE_EVENT('|', "%s\n", path));
    op->run = [path = std::string(path)]() {
        return syscall_result(::unlink(path.c_str()));
    };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<int>
Queue::fallocate(int fd, int mode, off_t offset, off_t len) {
    OpPtr op = _new_op(
        Op::Type::Blocking, fd,
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, mode = %d, offset = %jd, len = %jd\n", fd, mode,
            (intmax_t)offset, (intmax_t)len
        )
    );
    op->run = [fd, mode, offset, len]() -> ssize_t {
#if defined(RAWSTD_ON_LINUX)
        return syscall_result(::fallocate(fd, mode, offset, len));
#elif defined(RAWSTD_ON_MACOS)
        // No macOS equivalent of Linux's mode-flagged fallocate() (hole
        // punch/zero-range/...) -- every caller of this op already treats
        // ENOSYS as "fall back to a portable path" (see
        // blk::Backend::discard()/write_zeroes(), src/blk_backend.cpp).
        (void)fd;
        (void)mode;
        (void)offset;
        (void)len;
        return -ENOSYS;
#else
#error "Unexpected platform"
#endif
    };
    return _submit_one<int>(std::move(op));
}

rawio::Awaitable<size_t>
Queue::send(int fd, const void* buf, size_t size, unsigned int flags) {
    return _submit_io(
        Op::Type::Write, fd, size,
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, size = %zu, flags = %u\n", fd, size, flags
        ),
        [fd, buf, size, flags]() {
            return syscall_result(::send(fd, buf, size, flags));
        }
    );
}

rawio::Awaitable<size_t>
Queue::sendmsg(int fd, const msghdr* msg, unsigned int flags) {
    return _submit_io(
        Op::Type::Write, fd, rawstd_iovec_size(msg->msg_iov, msg->msg_iovlen),
        RAWSTD_TRACE_EVENT(
            '|', "fd = %d, niov = %u, flags = %u\n", fd,
            (unsigned int)msg->msg_iovlen, flags
        ),
        [fd, msg, flags]() { return syscall_result(::sendmsg(fd, msg, flags)); }
    );
}

rawio::Awaitable<void> Queue::timeout(unsigned int usec) {
    OpPtr op = _new_op(
        Op::Type::Timer, -1, RAWSTD_TRACE_EVENT('|', "usec = %u\n", usec)
    );
    // The clock starts now, not when the timer is submitted.
    op->deadline =
        std::chrono::steady_clock::now() + std::chrono::microseconds(usec);
    return _submit_one<void>(std::move(op));
}

rawio::TimeoutStream Queue::timeout_multishot(unsigned int usec) {
    OpPtr op = _new_op(
        Op::Type::Timer, -1, RAWSTD_TRACE_EVENT('|', "usec = %u\n", usec)
    );
    op->interval = std::chrono::microseconds(usec);
    op->deadline = std::chrono::steady_clock::now() + op->interval;

    auto stream = std::make_shared<TimeoutSlotStream>(*this);
    stream->set_event(static_cast<rawio::Event*>(op.get()));
    op->deliver = [stream](int result, int error) {
        stream->on_completion(result, error);
    };
    _sq.push_back(std::move(op));
    return rawio::TimeoutStream(std::move(stream));
}

rawio::Awaitable<void> Queue::cancel(rawio::Event* e) {
    OpPtr op = _new_op(
        Op::Type::Inline, -1, RAWSTD_TRACE_EVENT('|', "event = %p\n", e)
    );
    op->run = [this, e]() -> ssize_t {
        _cancel_op(e);
        return 0;
    };
    return _submit_one<void>(std::move(op));
}

rawio::Awaitable<void> Queue::cancel(int fd) {
    OpPtr op =
        _new_op(Op::Type::Inline, -1, RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd));
    op->run = [this, fd]() -> ssize_t {
        _cancel_fd(fd);
        return 0;
    };
    return _submit_one<void>(std::move(op));
}

rawio::Awaitable<void> Queue::cancel_all() {
    OpPtr op =
        _new_op(Op::Type::Inline, -1, RAWSTD_TRACE_EVENT('|', "%s\n", "all"));
    op->run = [this]() -> ssize_t {
        size_t room = depth() > _cq.size() ? depth() - _cq.size() : 0;
        bool all = _cancel_some(room);
        _cancel_timers();
        return all ? 0 : -ENOBUFS;
    };
    return _submit_one<void>(std::move(op));
}

} // namespace libc
} // namespace rawio
