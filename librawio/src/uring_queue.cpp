#include "uring_queue.hpp"

#include "config.h"
#include "uring_buffer.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/socket.h>

#include <sys/stat.h>
#include <sys/sysmacros.h>

#include <cstring>
#include <ctime>

#include <exception>
#include <system_error>

namespace {

std::string engine_name = "uring";

// Runs setup_fd() on a successful accept() raw result, folding any
// setup_fd() failure into a negative errno rather than leaking the fd.
// Shared by accept()'s AcceptCompletion and accept_multishot()'s
// AcceptMultishotCompletion below.
int setup_accepted_fd(int raw_result) {
    if (raw_result < 0) {
        return raw_result;
    }
    try {
        rawio::uring::Queue::setup_fd(raw_result);
        return raw_result;
    } catch (const std::system_error& e) {
        rawstd_error("Failed to setup fd %d: %s\n", raw_result, e.what());
        ::close(raw_result);
        return -e.code().value();
    } catch (const std::exception& e) {
        rawstd_error("Failed to setup fd %d: %s\n", raw_result, e.what());
        ::close(raw_result);
        return -EIO;
    } catch (...) {
        rawstd_error("Failed to setup fd %d\n", raw_result);
        ::close(raw_result);
        return -EIO;
    }
}

/*
 * The single heap-allocated completion token stored via
 * io_uring_sqe_set_data()/io_uring_cqe_get_data() for every op this
 * backend submits. complete() is _dispatch()'s single, uniform entry
 * point for turning one raw CQE into whatever that op's completion means
 * -- resuming a coroutine (the base implementation, used by every
 * single-shot op) or feeding a multishot backend/buffer (subclasses
 * below), so _dispatch() itself never needs to know which kind of op a
 * given completion belongs to.
 */
class Completion {
protected:
    std::coroutine_handle<> _handle;
    size_t* _value_ptr;
    int* _error_ptr;

public:
    rawstd::TraceEvent trace_event;

    explicit Completion(rawstd::TraceEvent trace_event) :
        _handle(),
        _value_ptr(nullptr),
        _error_ptr(nullptr),
        trace_event(std::move(trace_event)) {}

    virtual ~Completion() = default;

    // Called once from Queue::_attach() (itself called from
    // Awaitable<T>::await_suspend()), before the next
    // wait()/wait_timeout() call reaps this operation's CQE.
    void attach(std::coroutine_handle<> h, size_t* value, int* error) noexcept {
        _handle = h;
        _value_ptr = value;
        _error_ptr = error;
    }

    // Turns a raw io_uring completion result (negative -errno, or a
    // non-negative success value) into _value_ptr/_error_ptr and resumes
    // whoever is co_await-ing it -- the same negative-errno convention
    // every single-shot op already used when it passed its raw `result`
    // straight to a `std::function<void(int)>`/split it into a
    // `std::function<void(size_t, int)>` callback. `flags` is the CQE's
    // flags (unused by single-shot ops, which never carry
    // IORING_CQE_F_MORE); multishot subclasses use it.
    //
    // Resuming a rawstd::DetachedTask (the rawio.cpp C shim's adapters
    // are the only thing that ever attaches one via attach()) that then
    // throws doesn't throw back out of resume() itself -- see
    // DetachedTask's own doc comment -- but _dispatch() still needs to
    // check DetachedTask::rethrow_if_pending() right after this call.
    virtual bool keep_alive_after_complete() const noexcept { return false; }

    virtual void complete(int raw_result, unsigned int /*flags*/) {
        if (raw_result >= 0) {
            if (_value_ptr) {
                *_value_ptr = static_cast<size_t>(raw_result);
            }
            if (_error_ptr) {
                *_error_ptr = 0;
            }
        } else {
            if (_value_ptr) {
                *_value_ptr = 0;
            }
            if (_error_ptr) {
                *_error_ptr = -raw_result;
            }
        }

        if (_handle) {
            _handle.resume();
        }
    }
};

// accept()'s Completion: a successful raw result (the new fd) must run
// through setup_fd() before it's usable.
class AcceptCompletion final : public Completion {
public:
    explicit AcceptCompletion(rawstd::TraceEvent trace_event) :
        Completion(std::move(trace_event)) {}

    void complete(int raw_result, unsigned int flags) override {
        Completion::complete(setup_accepted_fd(raw_result), flags);
    }
};

// io_uring has no IORING_OP_STAT -- only IORING_OP_STATX -- so stat()'s
// Completion submits a statx(2) call into a scratch struct statx and, on
// success, downconverts it into the caller's struct stat, which stat()'s
// ABI (see <rawio/queue.hpp>) commits to instead of exposing struct statx
// (and its dirfd/flags/mask parameters) to callers.
void statx_to_stat(const struct statx& stx, struct stat& st) {
    st.st_dev = makedev(stx.stx_dev_major, stx.stx_dev_minor);
    st.st_ino = stx.stx_ino;
    st.st_mode = stx.stx_mode;
    st.st_nlink = stx.stx_nlink;
    st.st_uid = stx.stx_uid;
    st.st_gid = stx.stx_gid;
    st.st_rdev = makedev(stx.stx_rdev_major, stx.stx_rdev_minor);
    st.st_size = static_cast<off_t>(stx.stx_size);
    st.st_blksize = stx.stx_blksize;
    st.st_blocks = static_cast<blkcnt_t>(stx.stx_blocks);
    st.st_atim.tv_sec = stx.stx_atime.tv_sec;
    st.st_atim.tv_nsec = stx.stx_atime.tv_nsec;
    st.st_mtim.tv_sec = stx.stx_mtime.tv_sec;
    st.st_mtim.tv_nsec = stx.stx_mtime.tv_nsec;
    st.st_ctim.tv_sec = stx.stx_ctime.tv_sec;
    st.st_ctim.tv_nsec = stx.stx_ctime.tv_nsec;
}

class StatCompletion final : public Completion {
private:
    struct statx _stx;
    struct stat* _buf;

public:
    StatCompletion(rawstd::TraceEvent trace_event, struct stat* buf) :
        Completion(std::move(trace_event)),
        _stx(),
        _buf(buf) {}

    inline struct statx* stx() noexcept { return &_stx; }

    void complete(int raw_result, unsigned int flags) override {
        if (raw_result >= 0) {
            statx_to_stat(_stx, *_buf);
        }
        Completion::complete(raw_result, flags);
    }
};

// cancel()'s own completion token: fire-and-forget, nothing to resume and
// no result the caller can observe -- the cancellation's actual effect (if
// any) is the target operation's own eventual completion (ECANCELED, or
// its natural result if the cancellation lost the race). -ENOENT (target
// already gone) and -EALREADY (cancellation already in flight) are both
// entirely ordinary outcomes here, not failures worth logging; anything
// else is unexpected enough to warn about.
class CancelCompletion final : public Completion {
public:
    explicit CancelCompletion(rawstd::TraceEvent trace_event) :
        Completion(std::move(trace_event)) {}

    void complete(int raw_result, unsigned int flags) override {
        if (raw_result < 0 && raw_result != -ENOENT &&
            raw_result != -EALREADY) {
            rawstd_warning(
                "Unexpected cancel completion result: %d\n", raw_result
            );
        }
        // Resolve successfully for an awaiter regardless of the raw
        // result -- ENOENT/EALREADY are ordinary outcomes here, not
        // failures, and an awaiter only ever learns that the
        // cancellation request itself has been fully processed, never
        // whether the target was actually found (see cancel()'s doc
        // comment in <rawio/queue.hpp>).
        Completion::complete(0, flags);
    }
};

// timeout()'s own completion token: a plain -ETIME (the CQE result a
// timeout naturally completes with once it fires, absent
// IORING_TIMEOUT_ETIME_SUCCESS -- which is set at submission, but gets
// translated here too rather than relied on alone; observed to not
// actually suppress -ETIME on at least one real kernel/liburing pair this
// was tested against, despite being documented to since 5.15) is this
// op's ordinary successful completion, not a failure -- a caller
// co_await-ing timeout() shouldn't have to special-case ETIME the way
// every other op's caller has to treat it as a real error. ECANCELED
// (from cancel(Event*)) is untouched and still surfaces as a thrown
// exception, exactly like every other op.
class TimeoutCompletion final : public Completion {
public:
    explicit TimeoutCompletion(rawstd::TraceEvent trace_event) :
        Completion(std::move(trace_event)) {}

    void complete(int raw_result, unsigned int flags) override {
        Completion::complete(raw_result == -ETIME ? 0 : raw_result, flags);
    }
};

#ifdef RAWIO_HAVE_SENDMSG_ZC
class SendmsgZcCompletion final : public Completion {
private:
    rawio::uring::Queue& _queue;
    int _fd;
    const msghdr* _msg;
    unsigned int _flags;
    void (*_on_release)(void*) noexcept;
    void* _release_ctx;
    bool _waiting_notif = false;
    bool _need_fallback = false;
    bool _fallback_plain = false;
    int _fallback_error = 0;
    rawio::uring::Queue::PendingZcNode _zc_node;

    static void _finalize_before_exit(void* owner) noexcept {
        auto* self = static_cast<SendmsgZcCompletion*>(owner);
        if (self->_need_fallback) {
            self->_need_fallback = false;
            try {
                self->Completion::complete(self->_fallback_error, 0);
            } catch (...) {
            }
        }
    }

    static void _destroy_owner(void* owner) noexcept {
        delete static_cast<SendmsgZcCompletion*>(owner);
    }

    void _begin_waiting_notif() noexcept {
        if (!_waiting_notif) {
            _waiting_notif = true;
            _queue.inc_pending_zc_notifs();
        }
    }

    void _end_waiting_notif() noexcept {
        if (_waiting_notif) {
            _waiting_notif = false;
            _queue.dec_pending_zc_notifs();
        }
    }

    void _fire_release() noexcept {
        if (_on_release != nullptr) {
            auto fn = _on_release;
            void* ctx = _release_ctx;
            _on_release = nullptr;
            _release_ctx = nullptr;
            fn(ctx);
        }
    }

public:
    SendmsgZcCompletion(
        rawstd::TraceEvent trace_event, rawio::uring::Queue& queue, int fd,
        const msghdr* msg, unsigned int flags,
        void (*on_release)(void*) noexcept, void* release_ctx
    ) :
        Completion(std::move(trace_event)),
        _queue(queue),
        _fd(fd),
        _msg(msg),
        _flags(flags),
        _on_release(on_release),
        _release_ctx(release_ctx) {
        _zc_node.owner = this;
        _zc_node.finalize_before_exit = &_finalize_before_exit;
        _zc_node.destroy = &_destroy_owner;
        _queue.link_zc_notif(&_zc_node);
    }

    ~SendmsgZcCompletion() override {
        _end_waiting_notif();
        _queue.unlink_zc_notif(&_zc_node);
    }

    bool keep_alive_after_complete() const noexcept override {
        return _fallback_plain;
    }

    void complete(int raw_result, unsigned int flags) override {
        if (flags & IORING_CQE_F_NOTIF) {
            _end_waiting_notif();
            if (_need_fallback) {
                _need_fallback = false;
                if (_queue.resubmit_plain_sendmsg(this, _fd, _msg, _flags)) {
                    _fallback_plain = true;
                    return;
                }
                _fire_release();
                Completion::complete(_fallback_error, 0);
                return;
            }
            _fire_release();
            return;
        }

        if (_fallback_plain) {
            _fallback_plain = false;
            _fire_release();
            Completion::complete(raw_result, flags);
            return;
        }

        // Socket or kernel rejected zero-copy (e.g. AF_UNIX returns
        // -EOPNOTSUPP, or RLIMIT_MEMLOCK / optmem limits return -ENOMEM /
        // -ENOBUFS, often still accompanied by IORING_CQE_F_MORE +
        // IORING_CQE_F_NOTIF): transparently resubmit as plain sendmsg().
        if (raw_result == -EOPNOTSUPP || raw_result == -EINVAL ||
            raw_result == -ENOMEM || raw_result == -ENOBUFS) {
            if (flags & IORING_CQE_F_MORE) {
                _need_fallback = true;
                _fallback_error = raw_result;
                _begin_waiting_notif();
                return;
            }
            if (_queue.resubmit_plain_sendmsg(this, _fd, _msg, _flags)) {
                _fallback_plain = true;
                return;
            }
        }

        if (flags & IORING_CQE_F_MORE) {
            _begin_waiting_notif();
            Completion::complete(raw_result, flags);
        } else {
            _fire_release();
            Completion::complete(raw_result, flags);
        }
    }
};
#endif

/*
 * Shared single-slot "pull" backend for poll_multishot()/
 * accept_multishot(): both just deliver a plain int (revents mask, or an
 * accepted fd) per completion, with the same at-most-one-pending-slot +
 * ENOBUFS-on-overflow policy and the same _dispatch_generation same-batch
 * dedup poll_multishot always needed. `OnCompletion` distinguishes them
 * only in how a raw completion result is turned into the delivered value
 * (accept_multishot additionally runs setup_fd() on success).
 *
 * `dedup` controls the _dispatch_generation same-batch check: on for
 * poll_multishot (a same-batch re-notification genuinely can be a stale
 * duplicate -- see uring::Queue::_dispatch_generation), off for
 * accept_multishot (every completion carries a *new* accepted fd, never a
 * duplicate of a prior one, so collapsing same-batch completions would
 * silently drop real connections -- matches today's accept_multishot,
 * which never had generation-dedup logic).
 */
template <typename BackendBase, bool dedup>
class SingleSlotStreamBackend final : public BackendBase {
private:
    rawio::uring::Queue& _q;
    unsigned int _last_generation;

    std::coroutine_handle<> _waiter;
    int* _waiter_out;
    int* _waiter_error;

    bool _has_pending;
    int _pending_value;
    int _pending_error;
    bool _pending_overflow;

    bool _closed;
    bool _terminated;
    int _terminal_error;

    rawio::Event* _event;

public:
    SingleSlotStreamBackend(
        rawio::uring::Queue& q, unsigned int last_generation
    ) :
        _q(q),
        _last_generation(last_generation),
        _waiter(),
        _waiter_out(nullptr),
        _waiter_error(nullptr),
        _has_pending(false),
        _pending_value(0),
        _pending_error(0),
        _pending_overflow(false),
        _closed(false),
        _terminated(false),
        _terminal_error(0),
        _event(nullptr) {}

    inline void set_event(rawio::Event* event) noexcept { _event = event; }

    bool try_produce(int& out, int& error) noexcept override {
        if (_has_pending) {
            out = _pending_value;
            error = _pending_error;
            bool was_error = _pending_error != 0;
            _has_pending = false;
            if (_pending_overflow && !was_error) {
                // Deliver this item now; the overflow that arrived while
                // it sat unconsumed surfaces on the *next* call instead
                // of silently discarding either one.
                _terminated = true;
                _terminal_error = ENOBUFS;
            }
            return true;
        }
        if (_pending_overflow) {
            _pending_overflow = false;
            error = ENOBUFS;
            _terminated = true;
            _terminal_error = ENOBUFS;
            return true;
        }
        if (_terminated) {
            error = _terminal_error;
            return true;
        }
        return false;
    }

    void set_waiter(
        std::coroutine_handle<> h, int* out, int* error
    ) noexcept override {
        _waiter = h;
        _waiter_out = out;
        _waiter_error = error;
    }

    void close() noexcept override {
        _closed = true;
        if (_event != nullptr && !_terminated) {
            try {
                _q.cancel(_event);
            } catch (...) {
            }
        }
    }

    rawio::Event* event() const noexcept override { return _event; }

    // Called from the uring completion path (see poll_multishot()/
    // accept_multishot() below) with the already-setup_fd()-resolved,
    // negative-errno-or-non-negative-value convention. Resuming a
    // rawstd::DetachedTask here that then throws is handled the same way
    // as Completion::complete() above -- see its comment and
    // DetachedTask's own doc comment.
    void on_completion(int value, int error) {
        if (_closed) {
            return;
        }
        if constexpr (dedup) {
            if (_last_generation == _q.dispatch_generation()) {
                // Same-batch duplicate wakeup, see uring::Queue's
                // _dispatch_generation doc comment.
                return;
            }
            _last_generation = _q.dispatch_generation();
        }

        if (_waiter) {
            auto h = std::exchange(_waiter, nullptr);
            *_waiter_out = value;
            *_waiter_error = error;
            _waiter_out = nullptr;
            _waiter_error = nullptr;
            if (error) {
                _terminated = true;
                _terminal_error = error;
            }
            h.resume();
            return;
        }

        if (_has_pending) {
            // Consumer hasn't picked up the previous delivery yet: remember
            // the overflow, to be reported once it does (see
            // try_produce()).
            _pending_overflow = true;
            return;
        }

        if (error) {
            _terminated = true;
            _terminal_error = error;
        }
        _has_pending = true;
        _pending_value = value;
        _pending_error = error;
    }

    // Called after on_completion() for a successful completion without
    // IORING_CQE_F_MORE: the kernel has ended this registration on its own
    // (e.g. it couldn't post the next completion to a full completion
    // ring), and its Completion is gone. Whatever was delivered stays
    // delivered; the stream then fails with ENOBUFS -- the same overflow
    // error it reports otherwise -- instead of waiting for completions
    // that will never come.
    void on_ended() {
        _event = nullptr;
        if (_closed || _terminated) {
            return;
        }
        if (_has_pending) {
            _pending_overflow = true;
            return;
        }
        _terminated = true;
        _terminal_error = ENOBUFS;
        if (_waiter) {
            auto h = std::exchange(_waiter, nullptr);
            *_waiter_out = 0;
            *_waiter_error = ENOBUFS;
            _waiter_out = nullptr;
            _waiter_error = nullptr;
            h.resume();
        }
    }
};

using PollMultishotBackend =
    SingleSlotStreamBackend<rawio::PollStream::Backend, /*dedup=*/true>;
using AcceptMultishotBackend =
    SingleSlotStreamBackend<rawio::AcceptStream::Backend, /*dedup=*/false>;
// timeout_multishot()'s backend: every tick is a genuinely new occurrence
// (never a same-batch duplicate of a prior one the way a coalescing fd's
// poll readiness can be), so no dedup, matching accept_multishot().
using TimeoutMultishotBackend =
    SingleSlotStreamBackend<rawio::TimeoutStream::Backend, /*dedup=*/false>;

// poll_multishot()'s Completion: each CQE just carries a plain revents
// mask (or an error) into the shared single-slot backend.
class PollMultishotCompletion final : public Completion {
private:
    std::shared_ptr<PollMultishotBackend> _backend;

public:
    PollMultishotCompletion(
        rawstd::TraceEvent trace_event,
        std::shared_ptr<PollMultishotBackend> backend
    ) :
        Completion(std::move(trace_event)),
        _backend(std::move(backend)) {}

    void complete(int raw_result, unsigned int flags) override {
        if (raw_result >= 0) {
            _backend->on_completion(raw_result, 0);
            if (!(flags & IORING_CQE_F_MORE)) {
                _backend->on_ended();
            }
        } else {
            _backend->on_completion(0, -raw_result);
        }
    }
};

// accept_multishot()'s Completion: same shape as PollMultishotCompletion,
// except a successful raw result (the new fd) must run through
// setup_accepted_fd() first, exactly like accept()'s AcceptCompletion.
class AcceptMultishotCompletion final : public Completion {
private:
    std::shared_ptr<AcceptMultishotBackend> _backend;

public:
    AcceptMultishotCompletion(
        rawstd::TraceEvent trace_event,
        std::shared_ptr<AcceptMultishotBackend> backend
    ) :
        Completion(std::move(trace_event)),
        _backend(std::move(backend)) {}

    void complete(int raw_result, unsigned int flags) override {
        raw_result = setup_accepted_fd(raw_result);
        if (raw_result >= 0) {
            _backend->on_completion(raw_result, 0);
            if (!(flags & IORING_CQE_F_MORE)) {
                _backend->on_ended();
            }
        } else {
            _backend->on_completion(0, -raw_result);
        }
    }
};

// timeout_multishot()'s Completion: each CQE is either a natural tick
// (-ETIME, or 0 if IORING_TIMEOUT_ETIME_SUCCESS suppressed it -- see
// TimeoutCompletion's own comment above for why both are translated here
// rather than relied on the flag alone) or a genuine error (ECANCELED from
// cancel(), the only expected one), fed into the shared single-slot
// backend as a plain "tick" value of 0 -- unlike a poll/accept completion,
// a tick carries no meaningful payload of its own.
class TimeoutMultishotCompletion final : public Completion {
private:
    std::shared_ptr<TimeoutMultishotBackend> _backend;

public:
    TimeoutMultishotCompletion(
        rawstd::TraceEvent trace_event,
        std::shared_ptr<TimeoutMultishotBackend> backend
    ) :
        Completion(std::move(trace_event)),
        _backend(std::move(backend)) {}

    void complete(int raw_result, unsigned int flags) override {
        if (raw_result == -ETIME || raw_result >= 0) {
            _backend->on_completion(0, 0);
            if (!(flags & IORING_CQE_F_MORE)) {
                _backend->on_ended();
            }
        } else {
            _backend->on_completion(0, -raw_result);
        }
    }
};

// recv_multishot()'s Completion: unlike the other two multishot ops,
// BufferRing::on_arrival() also needs the CQE's flags (buffer-ring
// bookkeeping), so `flags` is forwarded rather than ignored.
class RecvMultishotCompletion final : public Completion {
private:
    std::shared_ptr<rawio::uring::BufferRing> _buffer;

public:
    RecvMultishotCompletion(
        rawstd::TraceEvent trace_event,
        std::shared_ptr<rawio::uring::BufferRing> buffer
    ) :
        Completion(std::move(trace_event)),
        _buffer(std::move(buffer)) {}

    void complete(int raw_result, unsigned int flags) override {
        _buffer->on_arrival(raw_result, flags);
    }
};

} // namespace

namespace rawio {
namespace uring {

Queue::Queue(unsigned int depth) :
    rawio::Queue(depth),
    _dispatch_generation(0),
    _dispatching(0),
    _supports_sendmsg_zc(false),
    _closing(false),
    _pending_zc_notifs(0),
    _pending_zc_head(nullptr) {
    int res = io_uring_queue_init(
        depth, &_ring, IORING_SETUP_SUBMIT_ALL | IORING_SETUP_COOP_TASKRUN
    );
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    };
#ifdef RAWIO_HAVE_SENDMSG_ZC
    if (io_uring_probe* probe = io_uring_get_probe_ring(&_ring)) {
        _supports_sendmsg_zc =
            io_uring_opcode_supported(probe, IORING_OP_SENDMSG_ZC) != 0;
        io_uring_free_probe(probe);
    }
#endif
}

Queue::~Queue() {
    _closing = true;
    int res = io_uring_submit(&_ring);
    if (res < 0) {
        rawstd_error("Failed to submit sqes: %s\n", strerror(-res));
    } else {
        io_uring_sync_cancel_reg req = {};
        req.flags = IORING_ASYNC_CANCEL_ANY;
        res = io_uring_register_sync_cancel(&_ring, &req);
        if (res < 0) {
            rawstd_error("Failed to cancel sqes: %s\n", strerror(-res));
        } else {
            while (true) {
                try {
                    wait_timeout(0);
                } catch (const std::system_error& e) {
                    if (e.code().value() == ETIME) {
                        // Nothing left to reap -- the drain below is done.
                        break;
                    }
                    if (e.code().value() != ECANCELED) {
                        // Logged, not thrown further -- the loop below
                        // just stops draining and control returns to the
                        // destructor's own caller normally either way, so
                        // this doesn't rise to the level of an error.
                        rawstd_warning("Failed to wait: %s\n", e.what());
                        break;
                    }
                    // ECANCELED: one of the ops io_uring_register_sync_
                    // cancel() above asked to cancel just got dispatched --
                    // exactly what was asked for, not a failure. _dispatch()
                    // stops at the first completion that throws (see its
                    // own doc comment), so there may be more still-pending
                    // cancellations left in the ring; keep draining instead
                    // of stopping here.
                } catch (const std::exception& e) {
                    rawstd_warning("Failed to wait: %s\n", e.what());
                    break;
                }
            }
        }
    }

    for (int attempts = 0; _pending_zc_notifs > 0 && attempts < 50;
         ++attempts) {
        try {
            wait_timeout(10);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME && e.code().value() != ECANCELED) {
                break;
            }
        } catch (...) {
            break;
        }
    }

    // Finalize any fallback awaiters whose ZC rejection arrived with F_MORE
    // before ring exit; payload release callbacks are intentionally NOT fired
    // for completions whose kernel notification never arrived, because the
    // socket may still hold references to their zero-copy pages past ring exit.
    // Re-scan from _pending_zc_head under _dispatching so resumed continuations
    // cannot invalidate a saved next pointer.
    if (_pending_zc_head != nullptr) {
        size_t unconfirmed = _pending_zc_notifs;
        ++_dispatching;
        while (true) {
            PendingZcNode* target = nullptr;
            for (PendingZcNode* node = _pending_zc_head; node != nullptr;
                 node = node->next) {
                if (!node->finalized) {
                    node->finalized = true;
                    target = node;
                    break;
                }
            }
            if (target == nullptr) {
                break;
            }
            target->finalize_before_exit(target->owner);
        }
        --_dispatching;
        if (unconfirmed > 0) {
            rawstd_warning(
                "Queue destroyed with %zu unconfirmed zero-copy "
                "notification(s); withholding buffer release\n",
                unconfirmed
            );
        }
    }

    io_uring_queue_exit(&_ring);

    // Free any remaining ZC completion objects after ring teardown without
    // firing release callbacks for unconfirmed kernel pages.
    while (_pending_zc_head != nullptr) {
        PendingZcNode* node = _pending_zc_head;
        unlink_zc_notif(node);
        node->destroy(node->owner);
    }
}

void Queue::_dispatch() {
    std::exception_ptr pending;

    ++_dispatch_generation;

    // Each entry leaves the ring before its completion runs: that may wait on
    // this queue again (a destructor closing what it holds), which must not
    // meet the same entry. The count bounds this call to what is ready now.
    for (unsigned int nr = io_uring_cq_ready(&_ring); nr > 0; --nr) {
        io_uring_cqe* cqe = nullptr;
        if (io_uring_peek_cqe(&_ring, &cqe) != 0) {
            // A wait inside an earlier completion took the rest.
            break;
        }
        const int result = cqe->res;
        const unsigned int flags = cqe->flags;
        Completion* raw_c =
            static_cast<Completion*>(io_uring_cqe_get_data(cqe));
        // If IORING_CQE_F_MORE is set, the kernel retains ownership until a
        // later CQE without F_MORE arrives. Do not hold a unique_ptr across
        // complete(): a nested wait() inside complete() can reap and destroy
        // raw_c before we return here.
        std::unique_ptr<Completion> owned(
            (flags & IORING_CQE_F_MORE) ? nullptr : raw_c
        );
        io_uring_cqe_seen(&_ring, cqe);

        rawstd_trace("cqe->res = %d\n", result);

        RAWSTD_TRACE_EVENT_MESSAGE(
            raw_c->trace_event, "result = %d, flags = %u\n", result, flags
        );

        ++_dispatching;
        try {
            raw_c->complete(result, flags);
            // complete() may have resumed a rawstd::DetachedTask that
            // threw -- see DetachedTask's own doc comment for why
            // that can't be delivered by rethrowing directly out of
            // complete()/resume() itself, and rethrow_if_pending()'s
            // for why this is one of only two places that need to
            // check.
            rawstd::DetachedTask::rethrow_if_pending();
        } catch (...) {
            rawstd_trace("complete error\n");
            // A callback throwing must not abandon the rest of this
            // completion batch: every other cqe still in it owns a
            // heap-allocated Completion (or, for a multishot op, needs its
            // ownership released below) that would otherwise wait for the
            // next call. Run the whole batch and
            // re-raise the first exception once it is fully drained.
            if (!pending) {
                pending = std::current_exception();
            }
        }
        --_dispatching;

        if (owned && owned->keep_alive_after_complete()) {
            owned.release();
        }
    }

    if (pending) {
        std::rethrow_exception(pending);
    }
}

const std::string& Queue::engine_name() {
    return ::engine_name;
}

io_uring_sqe* Queue::_get_sqe() {
    io_uring_sqe* sqe = io_uring_get_sqe(&_ring);
    if (sqe == nullptr) {
        /*
         * The submission ring is full of not yet submitted entries: flush
         * them and retry. Small rings (sized to the caller's iodepth)
         * overflow easily when completion callbacks prepare follow-up
         * operations before the next wait submits the backlog.
         */
        int res = io_uring_submit(&_ring);
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
        sqe = io_uring_get_sqe(&_ring);
        if (sqe == nullptr) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOBUFS);
        }
    }
    return sqe;
}

void Queue::setup_fd(int fd) {
    int res;

    // Belt-and-suspenders: accept()/accept_multishot() above already
    // request SOCK_CLOEXEC atomically, but this also covers fds handed to
    // setup_fd() from a plain socket() call (e.g. the ost backend's
    // outgoing connection, src/ost_backend.cpp) -- without it, such a
    // socket stays open across the fork()+exec() the LVM/ZFS backends use
    // to shell out to lvcreate/zfs/etc. (src/subprocess.cpp).
    res = rawstd_socket_set_cloexec(fd);
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    // No-op on Linux (send()/sendmsg() suppress SIGPIPE per-call via
    // MSG_NOSIGNAL instead); kept for parity with the libc backend, which
    // also runs on macOS, where this is the only way to suppress it.
    res = rawstd_socket_set_nosigpipe(fd);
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

rawio::Awaitable<int> Queue::open(const char* path, int flags, mode_t mode) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "flags = %d, mode = %u\n", flags, mode);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_openat(sqe, AT_FDCWD, path, flags, mode);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<int> Queue::close(int fd) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "%s\n", "");
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_close(sqe, fd);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<int> Queue::shutdown(int fd, int how) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, how = %d\n", fd, how);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_shutdown(sqe, fd, how);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<int> Queue::poll(int fd, unsigned int mask) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, mask = %u\n", fd, mask);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_poll_add(sqe, fd, mask);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::PollStream Queue::poll_multishot(int fd, unsigned int mask) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, mask = %u\n", fd, mask);
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_poll_multishot(sqe, fd, mask);

    auto backend =
        std::make_shared<PollMultishotBackend>(*this, _dispatch_generation);
    auto c = std::make_unique<PollMultishotCompletion>(
        std::move(trace_event), backend
    );
    io_uring_sqe_set_data(sqe, c.get());
    backend->set_event(static_cast<rawio::Event*>(c.release()));

    return rawio::PollStream(std::move(backend));
}

rawio::Awaitable<int>
Queue::accept(int fd, sockaddr* addr, socklen_t* addrlen) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<AcceptCompletion>(std::move(trace_event));
    io_uring_prep_accept(sqe, fd, addr, addrlen, SOCK_CLOEXEC);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::AcceptStream Queue::accept_multishot(int fd) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd);
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_multishot_accept(sqe, fd, nullptr, nullptr, SOCK_CLOEXEC);

    auto backend =
        std::make_shared<AcceptMultishotBackend>(*this, _dispatch_generation);
    auto c = std::make_unique<AcceptMultishotCompletion>(
        std::move(trace_event), backend
    );
    io_uring_sqe_set_data(sqe, c.get());
    backend->set_event(static_cast<rawio::Event*>(c.release()));

    return rawio::AcceptStream(std::move(backend));
}

rawio::Awaitable<int>
Queue::connect(int fd, const sockaddr* addr, socklen_t addrlen) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd);
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_connect(sqe, fd, addr, addrlen);
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<size_t> Queue::read(int fd, void* buf, size_t size) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, size = %zu\n", fd, size);
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_read(sqe, fd, buf, size, 0);
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t> Queue::readv(int fd, iovec* iov, unsigned int niov) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, niov = %zu\n", fd, niov);
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_readv(sqe, fd, iov, niov, 0);
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t>
Queue::pread(int fd, void* buf, size_t size, off_t offset) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, size = %zu, offset = %jd\n", fd, size, (intmax_t)offset
    );
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_read(sqe, fd, buf, size, offset);
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t>
Queue::preadv(int fd, iovec* iov, unsigned int niov, off_t offset) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, niov = %u, offset = %jd\n", fd, niov, (intmax_t)offset
    );
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_readv(sqe, fd, iov, niov, offset);
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t>
Queue::recv(int fd, void* buf, size_t size, unsigned int flags) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, size = %zu, flags = %u\n", fd, size, flags
    );
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_recv(sqe, fd, buf, size, flags);
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::RecvStream Queue::recv_multishot(
    int fd, size_t entry_size, unsigned int entries, size_t size,
    unsigned int flags
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|',
        "fd = %d, entry_size = %zu, entries = %u, size = %zu, flags = %u\n", fd,
        entry_size, entries, size, flags
    );
    std::shared_ptr<BufferRing> buffer =
        std::make_shared<BufferRing>(*this, _ring, entry_size, entries);
    buffer->set_source(fd, flags);

    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_recv_multishot(sqe, fd, nullptr, 0, flags);
    sqe->flags |= IOSQE_BUFFER_SELECT;
    sqe->buf_group = buffer->id();
    auto c = std::make_unique<RecvMultishotCompletion>(
        std::move(trace_event), buffer
    );
    io_uring_sqe_set_data(sqe, c.get());
    buffer->set_event(static_cast<rawio::Event*>(c.release()));

    return rawio::RecvStream(std::move(buffer));
}

void Queue::resubmit_recv_multishot(
    std::shared_ptr<BufferRing> buffer, int fd, unsigned int flags
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, buffer group = %u, flags = %u\n", fd, buffer->id(), flags
    );
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_recv_multishot(sqe, fd, nullptr, 0, flags);
    sqe->flags |= IOSQE_BUFFER_SELECT;
    sqe->buf_group = buffer->id();
    auto c = std::make_unique<RecvMultishotCompletion>(
        std::move(trace_event), buffer
    );
    io_uring_sqe_set_data(sqe, c.get());
    buffer->set_event(static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<size_t>
Queue::recvmsg(int fd, msghdr* msg, unsigned int flags) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, niov = %zu, flags = %u\n", fd, msg->msg_iovlen, flags
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_recvmsg(sqe, fd, msg, flags);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t> Queue::write(int fd, const void* buf, size_t size) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, size = %zu\n", fd, size);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_write(sqe, fd, buf, size, 0);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t>
Queue::writev(int fd, const iovec* iov, unsigned int niov) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, niov = %u\n", fd, niov);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_writev(sqe, fd, iov, niov, 0);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t>
Queue::pwrite(int fd, const void* buf, size_t size, off_t offset, bool sync) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, size = %zu, offset = %jd, sync = %d\n", fd, size,
        (intmax_t)offset, sync
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_write(sqe, fd, buf, size, offset);
    if (sync) {
        sqe->rw_flags |= RWF_DSYNC;
    }
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t> Queue::pwritev(
    int fd, const iovec* iov, unsigned int niov, off_t offset, bool sync
) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, niov = %u, offset = %jd, sync = %d\n", fd, niov,
        (intmax_t)offset, sync
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_writev(sqe, fd, iov, niov, offset);
    if (sync) {
        sqe->rw_flags |= RWF_DSYNC;
    }
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<int> Queue::fsync(int fd, bool datasync) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "fd = %d, datasync = %d\n", fd, datasync);
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_fsync(sqe, fd, datasync ? IORING_FSYNC_DATASYNC : 0);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<int> Queue::stat(const char* path, struct stat* buf) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "%s\n", "");
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<StatCompletion>(std::move(trace_event), buf);
    io_uring_prep_statx(sqe, AT_FDCWD, path, 0, STATX_BASIC_STATS, c->stx());
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<int> Queue::unlink(const char* path) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "%s\n", "");
    io_uring_sqe* sqe = io_uring_get_sqe(&_ring);
    if (sqe == nullptr) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOBUFS);
    }
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_unlink(sqe, path, 0);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<int>
Queue::fallocate(int fd, int mode, off_t offset, off_t len) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, mode = %d, offset = %jd, len = %jd\n", fd, mode,
        (intmax_t)offset, (intmax_t)len
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_fallocate(sqe, fd, mode, offset, len);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<int>(this, static_cast<rawio::Event*>(c.release()));
}

rawio::Awaitable<size_t>
Queue::send(int fd, const void* buf, size_t size, unsigned int flags) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, size = %zu, flags = %u\n", fd, size, flags
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_send(sqe, fd, buf, size, flags);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<size_t>
Queue::sendmsg(int fd, const msghdr* msg, unsigned int flags) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, niov = %zu, flags = %u\n", fd, msg->msg_iovlen, flags
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<Completion>(std::move(trace_event));
    io_uring_prep_sendmsg(sqe, fd, msg, flags);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

bool Queue::resubmit_plain_sendmsg(
    void* completion, int fd, const msghdr* msg, unsigned int flags
) noexcept {
    if (_closing) {
        return false;
    }
    try {
        io_uring_sqe* sqe = _get_sqe();
        io_uring_prep_sendmsg(sqe, fd, msg, flags);
        io_uring_sqe_set_data(sqe, completion);
        return true;
    } catch (...) {
        return false;
    }
}

rawio::Awaitable<size_t> Queue::sendmsg_zc(
    int fd, const msghdr* msg, unsigned int flags,
    void (*on_release)(void*) noexcept, void* release_ctx
) {
#ifdef RAWIO_HAVE_SENDMSG_ZC
    if (!_supports_sendmsg_zc) {
        RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
    }
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        '|', "fd = %d, niov = %zu, flags = %u (zc)\n", fd, msg->msg_iovlen,
        flags
    );
    io_uring_sqe* sqe = _get_sqe();
    auto c = std::make_unique<SendmsgZcCompletion>(
        std::move(trace_event), *this, fd, msg, flags, on_release, release_ctx
    );
    io_uring_prep_sendmsg_zc(sqe, fd, msg, flags);
    io_uring_sqe_set_data(sqe, c.get());

    return rawio::Awaitable<size_t>(
        this, static_cast<rawio::Event*>(c.release())
    );
#else
    (void)fd;
    (void)msg;
    (void)flags;
    (void)on_release;
    (void)release_ctx;
    RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
#endif
}

// Unlike every op above, this one's timer has to start counting the moment
// timeout() is called, not whenever the caller next happens to enter
// wait()/wait_timeout() -- so, like cancel() below (see its own comment),
// this submits the SQE immediately instead of leaving it for the next
// io_uring_submit_and_wait() to flush. `count = 0` -- the batching count
// that lets a plain IORING_OP_TIMEOUT double as "wait for N *other*
// completions or this timeout, whichever first" (what wait_timeout()'s
// io_uring_submit_and_wait_timeout() call uses under the hood) doesn't
// apply here: this is a standalone timer, indifferent to whatever else
// completes on the ring meanwhile. IORING_TIMEOUT_ETIME_SUCCESS documents
// that natural expiry completes with res=0 instead of -ETIME, but
// TimeoutCompletion (above) does that translation itself too rather than
// relying on the flag alone -- so awaiting this resolves without throwing
// either way; ECANCELED, from cancel(), remains the only way it ever
// throws. No IORING_TIMEOUT_ABS/BOOTTIME/REALTIME flag -- `ts` is a plain
// relative duration against CLOCK_MONOTONIC, exactly what a wait timeout
// needs.
rawio::Awaitable<void> Queue::timeout(unsigned int usec) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "usec = %u\n", usec);
    io_uring_sqe* sqe = _get_sqe();
    __kernel_timespec ts = {
        .tv_sec = usec / 1'000'000u,
        .tv_nsec = 1000ll * static_cast<long long>(usec % 1'000'000u),
    };
    auto c = std::make_unique<TimeoutCompletion>(std::move(trace_event));
    io_uring_prep_timeout(sqe, &ts, /*count=*/0, IORING_TIMEOUT_ETIME_SUCCESS);
    io_uring_sqe_set_data(sqe, c.get());

    int res = io_uring_submit(&_ring);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    return rawio::Awaitable<void>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

// Multishot counterpart of timeout() above: IORING_TIMEOUT_MULTISHOT keeps
// the kernel re-arming the same registration at the same relative interval
// after each tick (IORING_CQE_F_MORE-driven, exactly like poll_multishot()/
// accept_multishot()/recv_multishot() -- see _dispatch()'s generic F_MORE
// handling), rather than a fresh io_uring_prep_timeout() call per tick.
// Submits immediately for the same reason timeout() does: the clock for
// the first tick starts now, not whenever the caller gets around to
// co_await-ing it.
rawio::TimeoutStream Queue::timeout_multishot(unsigned int usec) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "usec = %u\n", usec);
    io_uring_sqe* sqe = io_uring_get_sqe(&_ring);
    if (sqe == nullptr) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOBUFS);
    }
    __kernel_timespec ts = {
        .tv_sec = usec / 1'000'000u,
        .tv_nsec = 1000ll * static_cast<long long>(usec % 1'000'000u),
    };
    io_uring_prep_timeout(
        sqe, &ts, /*count=*/0,
        IORING_TIMEOUT_MULTISHOT | IORING_TIMEOUT_ETIME_SUCCESS
    );

    auto backend =
        std::make_shared<TimeoutMultishotBackend>(*this, _dispatch_generation);
    auto c = std::make_unique<TimeoutMultishotCompletion>(
        std::move(trace_event), backend
    );
    io_uring_sqe_set_data(sqe, c.get());

    int res = io_uring_submit(&_ring);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    backend->set_event(static_cast<rawio::Event*>(c.release()));

    return rawio::TimeoutStream(std::move(backend));
}

// Both overloads below submit an IORING_OP_ASYNC_CANCEL request and return
// as soon as it's submitted -- unlike io_uring_register_sync_cancel() (the
// previous implementation), submitting an SQE never reaps completions off
// this ring, so this is safe to call from anywhere, including from a
// Completion::complete() callback invoked by _dispatch() itself while it's
// still mid-batch (e.g. a coroutine's destructor unwinding synchronously
// as a side effect of a completion it didn't ask for). Awaiting the
// returned Awaitable<void> is optional -- see cancel()'s doc comment in
// <rawio/queue.hpp>; CancelCompletion above always resolves it
// successfully, whatever the cancel op's own raw result. The target
// operation's own eventual completion (ECANCELED, or its natural result if
// the cancellation lost the race) is the only place the caller can observe
// the actual effect.
rawio::Awaitable<void> Queue::cancel(rawio::Event* event) {
    rawstd::TraceEvent trace_event =
        RAWSTD_TRACE_EVENT('|', "event = %p\n", event);
    // Allocated first: a reserved entry must not be left without one.
    auto c = std::make_unique<CancelCompletion>(std::move(trace_event));
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_cancel(sqe, event, 0);
    io_uring_sqe_set_data(sqe, c.get());

    // An entry that could not be submitted stays in the ring and goes with
    // the next submission: its completion must live until then.
    int res = io_uring_submit(&_ring);
    if (res < 0) {
        rawstd_warning("io_uring_submit(): %s\n", std::strerror(-res));
    }

    return rawio::Awaitable<void>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<void> Queue::cancel(int fd) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "fd = %d\n", fd);
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_cancel_fd(sqe, fd, IORING_ASYNC_CANCEL_ALL);
    auto c = std::make_unique<CancelCompletion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    int res = io_uring_submit(&_ring);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    return rawio::Awaitable<void>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

rawio::Awaitable<void> Queue::cancel_all() {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('|', "%s\n", "all");
    io_uring_sqe* sqe = _get_sqe();
    io_uring_prep_cancel64(sqe, 0, IORING_ASYNC_CANCEL_ANY);
    auto c = std::make_unique<CancelCompletion>(std::move(trace_event));
    io_uring_sqe_set_data(sqe, c.get());

    int res = io_uring_submit(&_ring);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    return rawio::Awaitable<void>(
        this, static_cast<rawio::Event*>(c.release())
    );
}

void Queue::submit() noexcept {
    // Callers have already attached their buffers and continuations. Leave
    // unconsumed SQEs for wait() to retry after a short submit or an error.
    if (io_uring_sq_ready(&_ring)) {
        [[maybe_unused]] int res = io_uring_submit(&_ring);
        rawstd_trace("io_uring_submit(): res = %d\n", res);
    }
}

void Queue::wait() {
    rawstd_trace("io_uring_submit_and_wait()\n");
    // Ideally used with a ring setup with
    // IORING_SETUP_SINGLE_ISSUER|IORING_SETUP_DEFER_TASKRUN as that will
    // greatly reduce the number of context switches that an application
    // will see waiting on multiple requests.
    int res = io_uring_submit_and_wait(&_ring, 1);
    rawstd_trace("io_uring_submit_and_wait(): res = %d\n", res);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    _dispatch();
}

void Queue::wait_timeout(unsigned int msec) {
    io_uring_cqe* cqe = nullptr;
    __kernel_timespec ts = {
        .tv_sec = msec / 1000, .tv_nsec = 1000000u * (msec % 1000)
    };
    rawstd_trace("io_uring_submit_and_wait_timeout()\n");
    int res = io_uring_submit_and_wait_timeout(&_ring, &cqe, 1, &ts, nullptr);
    rawstd_trace("io_uring_submit_and_wait_timeout(): res = %d\n", res);
    if (res >= 0 && cqe == nullptr) {
        // A wait that had something to submit reports how much it did, not
        // why it ended: wait again, with nothing left to submit.
        res = io_uring_wait_cqe_timeout(&_ring, &cqe, &ts);
    }
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    _dispatch();
}

void Queue::_attach(
    rawio::Event* event, std::coroutine_handle<> h, size_t* value, int* error
) noexcept {
    static_cast<Completion*>(event)->attach(h, value, error);
}

} // namespace uring
} // namespace rawio
