#include <vhost/virtqueue.hpp>

#include "device.hpp"
#include <stdheaders/linux/virtio_ring.h>

#include <rawstd/coro.hpp>
#include <rawstd/endian.h>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>

#include <rawstor/rawio.h>

#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <stdexcept>
#include <vector>

#include <cerrno>
#include <cstring>

// ---------------------------------------------------------------------
// This file owns two things: the ring mechanism (unchanged from before
// VirtQueue owned a thread -- set_vring_size/set_vring_base/
// set_vring_addr(AddressTranslator, ...)/pop/push/should_notify, still
// plain and synchronous, still unit-tested directly against a bare
// VirtQueue in vhost/tests/test_virtqueue.cpp), and the cross-thread
// *policy* that lets Device's control-plane thread safely reach a
// VirtQueue that owns and is driven by its own OS thread:
//
//   - post_*()/get_vring_base()/pause()/resume(), called only from the
//     control-plane thread on a running() VirtQueue, enqueue a Command
//     into `_cmds` (guarded by `_cmd_mutex`) and wake the owning
//     thread's reactor via a self-pipe (`_wake_pipe`, a rawstd::Pipe --
//     a plain pipe rather than eventfd(), matching CLAUDE.md's
//     portability guidance outside librawio's io_uring backend).
//     get_vring_base()/pause() additionally block on a std::promise/
//     future pair (Reply<T>) until the owning thread has actually
//     applied the command -- acceptable only because both are rare,
//     off-the-hot-path control-plane operations (see their own doc
//     comments in virtqueue.hpp).
//   - The owning thread's reactor (_run(), in virtqueue_worker.cpp) keeps
//     a read armed on `_wake_pipe`'s read end via this same VirtQueue's
//     own `_queue`, mirroring kick_fd's arm_kick()/kick_cb rearm pattern
//     below. Each wakeup drains and applies every queued Command in
//     order (drain_commands()/_apply()), then rearms.
//
// Every _apply() overload runs exclusively on the owning thread, so it's
// free to touch `_kick_fd`/`_queue` et al. directly with no locking of
// its own -- the whole point of routing through the command queue is
// that nothing else ever does.
// ---------------------------------------------------------------------

namespace {

using rawstor::vhost::Device;
using rawstor::vhost::VirtQueue;

void close_fd(int fd, const char* what) {
    rawstd_info("fd %d: Close (%s)\n", fd, what);
    if (close(fd) == -1) {
        int error = errno;
        errno = 0;
        rawstd_error(
            "VirtQueue: close(%s) failed: %s\n", what, strerror(error)
        );
    }
}

struct KickCtx {
    VirtQueue* vq;
    uint64_t value;
};

int kick_cb(ssize_t result, void* data) {
    std::unique_ptr<KickCtx> ctx(static_cast<KickCtx*>(data));

    // The armed read this callback belongs to has now completed one way
    // or another; clear it up front so a re-arm below (or a later call
    // to arm_kick()) is not mistaken for one already in flight.
    ctx->vq->clear_kick_armed();

    if (result == -ECANCELED) {
        return 0;
    }

    if (result < 0) {
        rawstd_error("vhost: kick_fd read failed: %s\n", strerror(-result));
        return 0;
    }

    if (static_cast<size_t>(result) != sizeof(ctx->value)) {
        rawstd_error("vhost: unexpected kick_fd read size: %zd\n", result);
        return 0;
    }

    VirtQueue* vq = ctx->vq;

    try {
        vq->process_queue();
    } catch (const std::exception& e) {
        rawstd_error("vhost: error processing virtqueue: %s\n", e.what());
    }

    try {
        vq->arm_kick();
    } catch (const std::exception& e) {
        rawstd_error("vhost: failed to rearm kick_fd: %s\n", e.what());
    }

    return 0;
}

struct WakeCtx {
    VirtQueue* vq;
    char byte;
};

int wake_cb(ssize_t result, void* data) {
    std::unique_ptr<WakeCtx> ctx(static_cast<WakeCtx*>(data));

    if (result == -ECANCELED) {
        return 0;
    }

    if (result < 0) {
        rawstd_error("vhost: wake_fd read failed: %s\n", strerror(-result));
        return 0;
    }

    VirtQueue* vq = ctx->vq;

    vq->drain_commands();

    try {
        vq->arm_wake();
    } catch (const std::exception& e) {
        rawstd_error("vhost: failed to rearm wake_fd: %s\n", e.what());
    }

    return 0;
}

} // namespace

namespace rawstor {
namespace vhost {

void VirtQueue::_prime_call_fd() noexcept {
    if (_call_fd == -1) {
        return;
    }

    /*
     * The front-end's interrupt route for call_fd (e.g. a KVM irqfd) is
     * not necessarily wired up the instant it hands us the fd or
     * (re-)enables the queue -- notably across a reconnect/
     * renegotiation, where SET_VRING_ENABLE toggles off and back on
     * around a new SET_VRING_ADDR without necessarily replacing
     * call_fd itself. A notify() landing in that gap increments the
     * eventfd's counter without ever triggering an interrupt, and
     * nothing re-checks a stale non-zero counter once the route is
     * finally established, so the driver would wait for that
     * completion forever. Priming here mirrors libvhost-user's
     * vu_set_vring_call_exec(), which does the same "in case of I/O
     * hang after reconnecting" -- except we also do it on every enable,
     * since re-enabling appears to re-establish the route just as a
     * fresh SET_VRING_CALL does.
     */
    uint64_t one = 1;
    if (write(_call_fd, &one, sizeof(one)) != sizeof(one)) {
        rawstd_error(
            "vhost: failed to prime call_fd %d: %s\n", _call_fd, strerror(errno)
        );
    }
}

VirtQueue::~VirtQueue() {
    if (running()) {
        stop();
    }

    if (_kick_fd != -1) {
        close_fd(_kick_fd, "kick_fd");
    }
    if (_call_fd != -1) {
        close_fd(_call_fd, "call_fd");
    }
    if (_err_fd != -1) {
        close_fd(_err_fd, "err_fd");
    }
    // _wake_pipe closes both its own ends itself (rawstd::Pipe's
    // destructor) if start() ever created it.
}

void VirtQueue::start(
    const std::string& target, unsigned int queue_size, bool readonly,
    bool force
) {
    _wake_pipe.emplace(rawstd::Pipe::Mode::NonBlocking);

    std::promise<void> ready;
    std::future<void> ready_future = ready.get_future();

    // SIGINT/SIGTERM are process-wide: the kernel delivers them to some
    // arbitrary thread that doesn't have them blocked, which could just
    // as well be this new worker thread as the control-plane thread
    // that actually knows how to act on them (Device::loop()'s EINTR
    // handling). A signal landing on a worker thread would just make
    // that one rawio_wait() return EINTR -- harmlessly retried, see
    // _run() -- while the rest of the process never learns the signal
    // arrived at all, so shutdown would hang instead of happening. Block
    // every signal on this (control-plane) thread before spawning, so
    // the child inherits an all-blocked mask, then restore this
    // thread's own mask right after -- standard "spawn workers with
    // signals blocked" idiom.
    sigset_t all_signals, old_mask;
    sigfillset(&all_signals);
    pthread_sigmask(SIG_BLOCK, &all_signals, &old_mask);

    _thread = std::thread(
        &VirtQueue::_run, this, target, queue_size, readonly, force,
        std::move(ready)
    );

    pthread_sigmask(SIG_SETMASK, &old_mask, nullptr);

    // Propagates whatever exception _run() hit trying to create
    // _queue/_object -- in which case _run() has already returned (the
    // thread function exits without entering its reactor loop), so
    // join() right after rethrowing below leaves this VirtQueue back in
    // its not-started state (running() false) rather than leaking a
    // detached thread.
    try {
        ready_future.get();
    } catch (...) {
        _thread.join();
        throw;
    }
}

void VirtQueue::stop() noexcept {
    if (!running()) {
        return;
    }
    _post(Shutdown{});
    _thread.join();
}

void VirtQueue::_post(Command cmd) {
    {
        std::lock_guard<std::mutex> lock(_cmd_mutex);
        _cmds.push_back(std::move(cmd));
    }
    char b = 1;
    // Best effort: the pipe is non-blocking and its buffer is many
    // orders of magnitude larger than the command traffic this ever
    // sees, so EAGAIN here just means a wakeup byte from an earlier
    // _post() is already pending -- the command we just enqueued will
    // still be drained by the wakeup that byte causes, so it's not an
    // error, merely redundant.
    ssize_t res = write(_wake_pipe->write_fd(), &b, 1);
    if (res == -1 && errno != EAGAIN) {
        rawstd_error(
            "vhost: failed to wake virtqueue worker: %s\n", strerror(errno)
        );
    }
    errno = 0;
}

void VirtQueue::post_set_vring_size(unsigned int size) {
    _post(SetVringSize{size});
}

void VirtQueue::post_set_vring_base(uint16_t idx) {
    _post(SetVringBase{idx});
}

void VirtQueue::post_set_kick_fd(int fd) {
    _post(SetKickFd{fd});
}

void VirtQueue::post_set_call_fd(int fd) {
    _post(SetCallFd{fd});
}

void VirtQueue::post_set_err_fd(int fd) {
    _post(SetErrFd{fd});
}

void VirtQueue::post_set_vring_addr(const vhost_vring_addr& vra) {
    _post(SetVringAddr{vra});
}

void VirtQueue::post_set_enabled(bool enabled) {
    _post(SetEnabled{enabled});
}

void VirtQueue::post_set_inflight(InflightRegion* region) {
    _post(SetInflight{region});
}

uint16_t VirtQueue::get_vring_base() {
    GetVringBase cmd;
    std::future<uint16_t> f = cmd.reply.promise.get_future();
    _post(std::move(cmd));
    return f.get();
}

void VirtQueue::pause() {
    Pause cmd;
    std::future<void> f = cmd.reply.promise.get_future();
    _post(std::move(cmd));
    f.get();
}

void VirtQueue::resume() {
    _post(Resume{});
}

void VirtQueue::reopen(std::function<void(std::exception_ptr)> done) {
    _post(Reopen{std::move(done)});
}

void VirtQueue::post_run(std::function<void()> fn) {
    _post(RunTask{std::move(fn)});
}

void VirtQueue::drain_commands() {
    std::deque<Command> local;
    {
        std::lock_guard<std::mutex> lock(_cmd_mutex);
        local.swap(_cmds);
    }
    for (Command& cmd : local) {
        std::visit([this](auto&& c) { _apply(std::move(c)); }, std::move(cmd));
    }
}

void VirtQueue::_apply(SetVringSize&& cmd) {
    set_vring_size(cmd.size);
}

void VirtQueue::_apply(SetVringBase&& cmd) {
    set_vring_base(cmd.idx);
}

void VirtQueue::_apply(SetKickFd&& cmd) {
    _set_kick_fd(cmd.fd);
}

void VirtQueue::_apply(SetCallFd&& cmd) {
    _set_call_fd(cmd.fd);
}

void VirtQueue::_apply(SetErrFd&& cmd) {
    _set_err_fd(cmd.fd);
}

void VirtQueue::_apply(SetVringAddr&& cmd) {
    Device& device = *_device;
    set_vring_addr(
        [&device](uint64_t addr) { return device.userspace_va_to_va(addr); },
        cmd.vra
    );
}

void VirtQueue::_apply(SetEnabled&& cmd) {
    _set_enabled(cmd.enabled);
}

void VirtQueue::_apply(SetInflight&& cmd) {
    set_inflight(cmd.region);
}

void VirtQueue::_apply(GetVringBase&& cmd) {
    _set_enabled(false);
    // The front-end hands the ring to another back-end (live migration)
    // or restarts it with the index we report; a request still running
    // here would neither be resubmitted there nor stay out of the way of
    // the writes it makes, so the answer waits for every one of them to
    // complete and publish.
    if (_inflight == 0) {
        cmd.reply.promise.set_value(_last_avail_idx);
    } else {
        _pending_vring_bases.push_back(std::move(cmd.reply));
    }
}

void VirtQueue::_release_drain_waiters() {
    if (_inflight != 0) {
        return;
    }
    for (Reply<void>& reply : _pending_pauses) {
        reply.promise.set_value();
    }
    _pending_pauses.clear();
    for (Reply<uint16_t>& reply : _pending_vring_bases) {
        reply.promise.set_value(_last_avail_idx);
    }
    _pending_vring_bases.clear();
}

void VirtQueue::_apply(Pause&& cmd) {
    _paused = true;
    if (_inflight == 0) {
        cmd.reply.promise.set_value();
    } else {
        _pending_pauses.push_back(std::move(cmd.reply));
    }
}

void VirtQueue::_apply(Resume&& /*cmd*/) {
    _paused = false;
    try {
        process_queue();
    } catch (const std::exception& e) {
        rawstd_error("vhost: error processing virtqueue: %s\n", e.what());
    }
}

void VirtQueue::_apply(Reopen&& cmd) {
    _pending_reopens.push_back(std::move(cmd.done));
}

void VirtQueue::_apply(RunTask&& cmd) {
    // `fn` may itself launch a DetachedTask (e.g. flush_object_task()
    // via post_run(), see virtqueue_worker.cpp's flush_task()) --
    // rethrow whatever it left pending, same as every other _apply()
    // overload that can.
    cmd.fn();
    rawstd::DetachedTask::rethrow_if_pending();
}

void VirtQueue::_apply(Shutdown&& /*cmd*/) {
    _stop_requested = true;
}

void VirtQueue::arm_kick() {
    rawstd_debug(
        "vhost: arm_kick(vq=%zu): kick_armed=%d kick_fd=%d\n", _index,
        _kick_armed, _kick_fd
    );

    if (_kick_armed || _kick_fd == -1) {
        return;
    }

    std::unique_ptr<KickCtx> ctx = std::make_unique<KickCtx>();
    ctx->vq = this;
    ctx->value = 0;

    int res = rawio_read(
        _queue, _kick_fd, &ctx->value, sizeof(ctx->value), kick_cb, ctx.get()
    );
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    _kick_armed = true;
    ctx.release();
}

void VirtQueue::arm_wake() {
    std::unique_ptr<WakeCtx> ctx = std::make_unique<WakeCtx>();
    ctx->vq = this;
    ctx->byte = 0;

    int res = rawio_read(
        _queue, _wake_pipe->read_fd(), &ctx->byte, 1, wake_cb, ctx.get()
    );
    if (res) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    ctx.release();
}

void VirtQueue::_set_kick_fd(int fd) {
    if (_kick_fd != -1) {
        int res = rawio_cancel_all(_queue, _kick_fd);
        if (res && res != -ENOENT) {
            rawstd_error(
                "vhost: failed to cancel pending kick_fd ops: %s\n",
                strerror(-res)
            );
        }
        close_fd(_kick_fd, "kick_fd");
    }

    _kick_fd = fd;
    _kick_armed = false;

    if (_enable_count > 0 && _kick_fd != -1) {
        arm_kick();
    }
}

void VirtQueue::_set_call_fd(int fd) {
    if (_call_fd != -1) {
        close_fd(_call_fd, "call_fd");
    }
    _call_fd = fd;
    _prime_call_fd();
}

void VirtQueue::_set_err_fd(int fd) {
    if (_err_fd != -1) {
        close_fd(_err_fd, "err_fd");
    }
    _err_fd = fd;
}

void VirtQueue::set_vring_addr(
    const AddressTranslator& translate, const vhost_vring_addr& vra
) {
    _ring.set_addr(translate, vra);

    /*
     * Fresh (or reconnecting) rings start with used->idx already reflecting
     * how far the device had progressed; adopt it so that our next push()
     * publishes at the correct position instead of clobbering entries the
     * driver has not consumed yet.
     */
    _used_idx = RAWSTD_LE16TOH(_ring.used_idx());

    /*
     * The driver's used_event in this (possibly brand new) ring memory
     * cannot be assumed consistent with our freshly-adopted _used_idx;
     * force the next completion to notify unconditionally rather than
     * risk should_notify() silently agreeing to skip it forever.
     */
    _signalled_used_valid = false;
    _notify_pending = false;
}

void VirtQueue::_set_enabled(bool enabled) {
    if (enabled) {
        if (_enable_count++ > 0) {
            return;
        }

        _prime_call_fd();
        arm_kick();
        return;
    }

    if (_enable_count == 0) {
        return;
    }

    if (--_enable_count > 0) {
        return;
    }

    if (_kick_fd != -1) {
        int res = rawio_cancel_all(_queue, _kick_fd);
        if (res && res != -ENOENT) {
            rawstd_error(
                "vhost: failed to cancel pending kick_fd ops: %s\n",
                strerror(-res)
            );
        }
        _kick_armed = false;
    }
}

std::unique_ptr<DescChain> VirtQueue::pop(const Device& device) {
    std::unique_ptr<DescChain> chain =
        pop([&device](uint64_t addr) { return device.guest_phys_to_va(addr); });

    /*
     * Mirrors libvhost-user's vu_queue_pop(): with EVENT_IDX negotiated,
     * the device must tell the driver (via avail_event, the used ring's
     * counterpart to used_event) not to bother kicking again until
     * last_avail_idx has moved past this point. Without this, the driver
     * may legitimately decide -- based on its own EVENT_IDX arithmetic
     * against a stale avail_event -- that a later kick is unnecessary,
     * and we would then wait forever for a kick that never comes.
     */
    if (chain && device.event_idx_negotiated()) {
        _ring.set_avail_event(RAWSTD_LE16TOH(_last_avail_idx));
        std::shared_ptr<DirtyLog> log = device.dirty_log();
        if (log != nullptr) {
            _ring.log_avail_event(*log);
        }
    }

    return chain;
}

std::unique_ptr<DescChain> VirtQueue::pop(const AddressTranslator& translate) {
    unsigned int num = _ring.num();
    if (num == 0 || !_ring.mapped()) {
        return nullptr;
    }

    if (_inflight_check_pending) {
        _check_inflight();
    }

    if (!_resubmit.empty()) {
        uint16_t head = _resubmit.front();
        _resubmit.pop_front();
        return _read_chain(head, translate);
    }

    uint16_t avail_idx = RAWSTD_LE16TOH(_ring.avail_idx());
    if (_last_avail_idx == avail_idx) {
        return nullptr;
    }

    uint16_t head = RAWSTD_LE16TOH(_ring.avail_ring(_last_avail_idx));
    _last_avail_idx = static_cast<uint16_t>(_last_avail_idx + 1);

    if (head >= num) {
        throw std::runtime_error("vhost: descriptor head out of range");
    }

    if (_inflight_log != nullptr) {
        // Marked before the chain is even parsed: a head popped but
        // dropped as malformed still counts as popped-and-not-completed,
        // which is what _check_inflight() derives last_avail_idx from.
        _inflight_log->desc[head].counter = _inflight_counter++;
        _inflight_log->desc[head].inflight = 1;
    }

    return _read_chain(head, translate);
}

std::unique_ptr<DescChain>
VirtQueue::_read_chain(uint16_t head, const AddressTranslator& translate) {
    unsigned int num = _ring.num();
    if (head >= num) {
        throw std::runtime_error("vhost: descriptor head out of range");
    }

    std::unique_ptr<DescChain> chain;
    if (!_chain_pool.empty()) {
        chain = std::move(_chain_pool.back());
        _chain_pool.pop_back();
        chain->readable.clear();
        chain->writable.clear();
        chain->writable_gpa.clear();
    } else {
        chain = std::make_unique<DescChain>();
    }
    chain->head = head;

    const vring_desc* table = nullptr;
    unsigned int table_size = num;
    bool indirect = false;
    uint16_t idx = head;

    for (unsigned int steps = 0;; ++steps) {
        if (steps > table_size) {
            throw std::runtime_error(
                "vhost: descriptor chain too long or cyclic"
            );
        }

        vring_desc d = indirect ? table[idx] : _ring.desc(idx);
        uint16_t flags = RAWSTD_LE16TOH(d.flags);

        if (flags & VRING_DESC_F_INDIRECT) {
            if (indirect) {
                throw std::runtime_error(
                    "vhost: nested indirect descriptors are not allowed"
                );
            }

            uint32_t len = RAWSTD_LE32TOH(d.len);
            if (len == 0 || len % sizeof(vring_desc) != 0) {
                throw std::runtime_error(
                    "vhost: invalid indirect descriptor table length"
                );
            }

            uint64_t addr = RAWSTD_LE64TOH(d.addr);
            void* va = translate(addr);
            if (va == nullptr) {
                throw std::runtime_error(
                    "vhost: invalid indirect descriptor table address"
                );
            }

            table = static_cast<const vring_desc*>(va);
            table_size = len / sizeof(vring_desc);
            indirect = true;
            idx = 0;
            steps = 0;
            continue;
        }

        uint64_t addr = RAWSTD_LE64TOH(d.addr);
        uint32_t len = RAWSTD_LE32TOH(d.len);

        if (len > 0) {
            void* va = translate(addr);
            if (va == nullptr) {
                throw std::runtime_error("vhost: invalid descriptor address");
            }

            iovec iov;
            iov.iov_base = va;
            iov.iov_len = len;

            if (flags & VRING_DESC_F_WRITE) {
                chain->writable.push_back(iov);
                chain->writable_gpa.emplace_back(addr, len);
            } else {
                chain->readable.push_back(iov);
            }
        }

        if (!(flags & VRING_DESC_F_NEXT)) {
            break;
        }

        idx = RAWSTD_LE16TOH(d.next);
        if (idx >= table_size) {
            throw std::runtime_error("vhost: descriptor next out of range");
        }
    }

    return chain;
}

void VirtQueue::log_chain(DirtyLog& log, const DescChain& chain) noexcept {
    for (const auto& [gpa, len] : chain.writable_gpa) {
        log.mark(gpa, len);
    }
}

void VirtQueue::push(uint16_t head, uint32_t len, DirtyLog* log) {
    if (_inflight_log != nullptr) {
        _inflight_log->last_batch_head = head;
        std::atomic_thread_fence(std::memory_order_release);
    }

    uint16_t pos = _used_idx;

    _ring.set_used(
        pos, RAWSTD_LE32TOH(static_cast<uint32_t>(head)), RAWSTD_LE32TOH(len)
    );

    if (log != nullptr) {
        _ring.log_used_elem(*log, pos);
    }

    _used_idx = static_cast<uint16_t>(_used_idx + 1);

    /*
     * Publish the new used->idx only after the used ring entry above is
     * visible: the driver may start reading as soon as it observes idx
     * change.
     */
    __sync_synchronize();
    _ring.set_used_idx(RAWSTD_LE16TOH(_used_idx));

    if (log != nullptr) {
        _ring.log_used_idx(*log);
    }

    if (_inflight_log != nullptr) {
        std::atomic_thread_fence(std::memory_order_release);
        _inflight_log->desc[head].inflight = 0;
        std::atomic_thread_fence(std::memory_order_release);
        _inflight_log->used_idx = _used_idx;
    }
}

void VirtQueue::set_inflight(InflightRegion* region) noexcept {
    _inflight_log = region;
    _inflight_check_pending = region != nullptr;
    _resubmit.clear();
}

void VirtQueue::_check_inflight() {
    _inflight_check_pending = false;
    InflightRegion* log = _inflight_log;

    if (log->desc_num < _ring.num()) {
        rawstd_error(
            "vhost: vq %zu: in-flight log holds %u heads, ring has %u; "
            "not tracking in-flight requests\n",
            _index, static_cast<unsigned int>(log->desc_num), _ring.num()
        );
        _inflight_log = nullptr;
        return;
    }

    if (log->version == 0) {
        log->version = inflight_version;
        return;
    }

    uint16_t used_idx = RAWSTD_LE16TOH(_ring.used_idx());
    _used_idx = used_idx;

    // Died after publishing used->idx for last_batch_head but before
    // recording that here: that head did complete.
    if (log->used_idx != used_idx) {
        if (log->last_batch_head < log->desc_num) {
            log->desc[log->last_batch_head].inflight = 0;
        }
        std::atomic_thread_fence(std::memory_order_release);
        log->used_idx = used_idx;
    }

    // A head is only ever marked once popped, so always below the ring
    // size; one beyond it is garbage (or a log written for a bigger
    // ring) that must not reach _read_chain().
    std::vector<uint16_t> heads;
    for (uint16_t i = 0; i < log->desc_num; ++i) {
        if (!log->desc[i].inflight) {
            continue;
        }
        if (i >= _ring.num()) {
            rawstd_warning(
                "vhost: vq %zu: dropping in-flight head %u beyond ring size "
                "%u\n",
                _index, static_cast<unsigned int>(i), _ring.num()
            );
            log->desc[i].inflight = 0;
            continue;
        }
        heads.push_back(i);
    }
    std::sort(heads.begin(), heads.end(), [log](uint16_t a, uint16_t b) {
        return log->desc[a].counter < log->desc[b].counter;
    });

    // Everything popped either completed (counted in used->idx) or is
    // still in flight.
    _last_avail_idx = static_cast<uint16_t>(used_idx + heads.size());
    _inflight_counter = heads.empty() ? 0 : log->desc[heads.back()].counter + 1;
    _resubmit.assign(heads.begin(), heads.end());

    if (!heads.empty()) {
        rawstd_info(
            "vhost: vq %zu: resubmitting %zu request(s) left in flight\n",
            _index, heads.size()
        );
    }
}

bool VirtQueue::should_notify(bool event_idx_negotiated) noexcept {
    /*
     * Make sure we observe the driver's latest avail->flags / used_event
     * before deciding whether to skip the notification.
     */
    __sync_synchronize();

    if (event_idx_negotiated) {
        bool was_valid = _signalled_used_valid;
        _signalled_used_valid = true;

        if (!was_valid) {
            return true;
        }

        uint16_t event = RAWSTD_LE16TOH(_ring.used_event());
        uint16_t new_idx = _used_idx;
        uint16_t old_idx = static_cast<uint16_t>(_used_idx - 1);
        return static_cast<uint16_t>(new_idx - event - 1) <
               static_cast<uint16_t>(new_idx - old_idx);
    }

    return !(RAWSTD_LE16TOH(_ring.avail_flags()) & VRING_AVAIL_F_NO_INTERRUPT);
}

void VirtQueue::notify(bool event_idx_negotiated) {
    if (_call_fd == -1) {
        rawstd_debug("vhost: notify: no call_fd, skipping\n");
        return;
    }

    if (!should_notify(event_idx_negotiated)) {
        rawstd_debug("vhost: notify: should_notify() is false, skipping\n");
        return;
    }

    rawstd_debug("vhost: notify: writing call_fd %d\n", _call_fd);

    uint64_t one = 1;
    ssize_t n = ::write(_call_fd, &one, sizeof(one));
    if (n < 0 && errno != EAGAIN) {
        rawstd_error("vhost: failed to notify call_fd: %s\n", strerror(errno));
    }
}

void VirtQueue::flush_notify() noexcept {
    if (!_notify_pending) {
        return;
    }
    _notify_pending = false;

    if (_call_fd == -1 || _device == nullptr) {
        return;
    }

    const bool event_idx = _device->event_idx_negotiated();
    __sync_synchronize();
    bool need = false;
    if (event_idx) {
        bool was_valid = _signalled_used_valid;
        _signalled_used_valid = true;
        if (!was_valid) {
            need = true;
        } else {
            uint16_t event = RAWSTD_LE16TOH(_ring.used_event());
            uint16_t new_idx = _used_idx;
            uint16_t old_idx = _notify_old_idx;
            need = static_cast<uint16_t>(new_idx - event - 1) <
                   static_cast<uint16_t>(new_idx - old_idx);
        }
    } else {
        need = !(RAWSTD_LE16TOH(_ring.avail_flags()) &
                 VRING_AVAIL_F_NO_INTERRUPT);
    }
    if (!need) {
        return;
    }

    uint64_t one = 1;
    ssize_t n = ::write(_call_fd, &one, sizeof(one));
    if (n < 0 && errno != EAGAIN) {
        rawstd_error("vhost: failed to notify call_fd: %s\n", strerror(errno));
    }
}

void VirtQueue::recycle_chain(std::unique_ptr<DescChain> chain) noexcept {
    if (chain && _chain_pool.size() < 512) {
        _chain_pool.push_back(std::move(chain));
    }
}

} // namespace vhost
} // namespace rawstor
