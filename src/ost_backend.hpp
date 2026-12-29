#ifndef RAWSTOR_OST_BACKEND_HPP
#define RAWSTOR_OST_BACKEND_HPP

#include "wire_backend.hpp"

#include <cerrno>
#include <coroutine>
#include <cstddef>
#include <system_error>

namespace rawstor {
namespace ost {

// Per-connection inflight write byte window (2.5 MiB default). Caps inflight
// write payload bytes below Linux's default 4 MiB tcp_wmem so high-QD large
// writes do not saturate Send-Q and trigger convoy oscillation.
class WriteWindow final {
public:
    static constexpr size_t default_limit = 5u << 19; // 2.5 MiB

    struct Waiter {
        size_t size;
        std::coroutine_handle<> handle;
        Waiter* prev;
        Waiter* next;
        bool queued;
        bool aborted;
    };

    class Acquire final {
    private:
        WriteWindow& _window;
        Waiter _waiter;

    public:
        Acquire(WriteWindow& window, size_t size) noexcept :
            _window(window),
            _waiter{size, {}, nullptr, nullptr, false, false} {}
        Acquire(const Acquire&) = delete;
        Acquire& operator=(const Acquire&) = delete;
        ~Acquire() {
            if (_waiter.queued) {
                _window._unlink(&_waiter);
            }
        }

        bool await_ready() noexcept {
            if (_window._closed) {
                _waiter.aborted = true;
                return true;
            }
            if (_window._limit == 0 || _waiter.size == 0) {
                return true;
            }
            if (_window._head == nullptr &&
                (_window._inflight == 0 ||
                 _window._inflight + _waiter.size <= _window._limit)) {
                _window._inflight += _waiter.size;
                return true;
            }
            return false;
        }

        void await_suspend(std::coroutine_handle<> h) noexcept {
            _waiter.handle = h;
            _window._push_back(&_waiter);
        }

        void await_resume() {
            if (_waiter.aborted) {
                throw std::system_error(ECONNABORTED, std::generic_category());
            }
        }
    };

private:
    size_t _limit;
    size_t _inflight = 0;
    size_t _waiting = 0;
    bool _closed = false;
    Waiter* _head = nullptr;
    Waiter* _tail = nullptr;

    void _push_back(Waiter* w) noexcept {
        w->prev = _tail;
        w->next = nullptr;
        w->queued = true;
        if (_tail != nullptr) {
            _tail->next = w;
        } else {
            _head = w;
        }
        _tail = w;
        ++_waiting;
    }

    void _unlink(Waiter* w) noexcept {
        if (w->prev != nullptr) {
            w->prev->next = w->next;
        } else {
            _head = w->next;
        }
        if (w->next != nullptr) {
            w->next->prev = w->prev;
        } else {
            _tail = w->prev;
        }
        w->prev = nullptr;
        w->next = nullptr;
        w->queued = false;
        --_waiting;
    }

public:
    explicit WriteWindow(size_t limit = default_limit) noexcept :
        _limit(limit) {}

    Acquire acquire(size_t size) noexcept { return Acquire(*this, size); }

    void release(size_t size) noexcept {
        if (_limit == 0 || size == 0) {
            return;
        }
        _inflight -= size;
        while (!_closed && _head != nullptr) {
            Waiter* w = _head;
            if (_inflight != 0 && _inflight + w->size > _limit) {
                break;
            }
            _unlink(w);
            _inflight += w->size;
            w->handle.resume();
        }
    }

    void close() noexcept {
        _closed = true;
        while (_head != nullptr) {
            Waiter* w = _head;
            _unlink(w);
            w->aborted = true;
            w->handle.resume();
        }
    }

    size_t inflight() const noexcept { return _inflight; }
    size_t waiting() const noexcept { return _waiting; }
};

class Backend final : public wire::Backend {
private:
    WriteWindow _write_window;

    rawstd::Task<void> _connect() override;

    rawstd::Task<size_t> _write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch,
        bool resync
    );

    rawstd::Task<size_t> _pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync,
        uint64_t epoch, bool resync
    );

public:
    using wire::Backend::Backend;

    rawstd::Task<void> close() override;

    rawstd::Task<void> list_chunks(
        RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
        RawstdUUID& token, std::optional<RawstdUUID> account = std::nullopt,
        RawstdUUID version_id = {}, std::string held_by = {}
    ) override;

    rawstd::Task<void> create(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstorObjectSpec& sp,
        RawstorMemberRole member_role, const RawstdUUID& owner
    ) override;

    rawstd::Task<void> remove(
        const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset
    ) override;

    rawstd::Task<void> release(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& plan_id
    ) override;

    rawstd::Task<void> set_owner(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& owner
    ) override;

    rawstd::Task<void> remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> commit_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
        uint64_t size
    ) override;

    rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset) override;

    rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    ) override;

    rawstd::Task<void> leave() override;

    rawstd::Task<bool> sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, bool proposed,
        RawstorObjectMeta& meta
    ) override;

    rawstd::Task<bool> sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, bool proposed,
        RawstorObjectMeta& meta
    ) override;

    rawstd::Task<void> set_object(
        const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
        int flags
    ) override;

    rawstd::Task<void> set_version(
        const RawstdUUID& session_id, const RawstdUUID& object_id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> freeze(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& token,
        uint64_t lease_ms
    ) override;

    rawstd::Task<void> thaw(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& token
    ) override;

    rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) override;

    rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) override;

    rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> resync_pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t>
    discard(size_t size, uint64_t offset, uint64_t epoch) override;

    rawstd::Task<size_t> write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> resync_write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<void> flush(uint64_t epoch) override;
};

} // namespace ost
} // namespace rawstor

#endif // RAWSTOR_OST_BACKEND_HPP
