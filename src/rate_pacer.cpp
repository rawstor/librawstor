#include "rate_pacer.hpp"

#include "opts.h"

#include <rawio/awaitable.hpp>

#include <rawstd/gpp.hpp>

#include <algorithm>
#include <chrono>

#include <cerrno>

namespace {

// How often a wait looks at its flag, and whether its turn has moved up.
const uint64_t poll_usec = 100000;

uint64_t now_ns() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()
        )
            .count()
    );
}

} // namespace

namespace rawstor {

// A turn from its reservation until the wait for it is over, however it ends.
// A turn not taken is given back.
class RatePacer::Wait final {
private:
    RatePacer& _pacer;
    std::list<Turn>::iterator _turn;
    bool _taken = false;

public:
    Wait(RatePacer& pacer, size_t bytes) : _pacer(pacer) {
        const uint64_t cost =
            static_cast<uint64_t>(bytes) * 1000000000ull / pacer._rate;
        std::lock_guard<std::mutex> lock(pacer._mutex);
        const uint64_t start = std::max(now_ns(), pacer._deadline);
        _turn = pacer._waiting.insert(pacer._waiting.end(), {start, cost});
        pacer._deadline = start + cost;
    }

    Wait(const Wait&) = delete;
    Wait& operator=(const Wait&) = delete;

    // What is left of a turn given back is free: the ones reserved after it
    // begin that much earlier. The part of it already gone by is not, or what
    // was taken since would be forgiven.
    ~Wait() {
        std::lock_guard<std::mutex> lock(_pacer._mutex);
        const uint64_t from = std::max(now_ns(), _turn->start);
        const uint64_t end = _turn->start + _turn->cost;
        if (!_taken && end > from) {
            const uint64_t left = end - from;
            for (auto it = std::next(_turn); it != _pacer._waiting.end();
                 ++it) {
                it->start -= left;
            }
            _pacer._deadline -= left;
        }
        _pacer._waiting.erase(_turn);
    }

    void take() noexcept { _taken = true; }

    uint64_t start() const {
        std::lock_guard<std::mutex> lock(_pacer._mutex);
        return _turn->start;
    }
};

RatePacer::RatePacer(unsigned int rate) : _rate(rate), _deadline(0) {
}

rawstd::Task<void> RatePacer::acquire(
    rawio::Queue& queue, size_t bytes, const volatile int* cancel,
    const std::function<rawstd::Task<void>()>* waiting
) {
    if (_rate == 0 || bytes == 0) {
        co_return;
    }
    Wait wait(*this, bytes);
    for (;;) {
        if (cancel != nullptr &&
            __atomic_load_n(cancel, __ATOMIC_RELAXED) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
        }
        if (waiting != nullptr) {
            co_await (*waiting)();
        }
        const uint64_t now = now_ns();
        const uint64_t start = wait.start();
        if (now >= start) {
            wait.take();
            co_return;
        }
        const uint64_t usec =
            std::clamp<uint64_t>((start - now) / 1000, 1, poll_usec);
        co_await queue.timeout(static_cast<unsigned int>(usec));
    }
}

std::shared_ptr<RatePacer> shared_copy_pacer() {
    static std::mutex mu;
    static std::weak_ptr<RatePacer> slot;
    std::lock_guard<std::mutex> lock(mu);
    std::shared_ptr<RatePacer> pacer = slot.lock();
    if (!pacer) {
        pacer = std::make_shared<RatePacer>(rawstor_opts_copy_rate());
        slot = pacer;
    }
    return pacer;
}

} // namespace rawstor
