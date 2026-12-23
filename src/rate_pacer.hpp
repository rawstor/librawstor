#ifndef RAWSTOR_RATE_PACER_HPP
#define RAWSTOR_RATE_PACER_HPP

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>

namespace rawstor {

/**
 * Paces a copy to a byte rate. Everything that copies under one pacer shares
 * its rate, whichever thread and queue it runs on; each kind of copy (between
 * the members of a chunk, an export) has a pacer of its own.
 *
 * A copier calls acquire() with the size of the block it is about to move and
 * moves it when the call returns. A call that fits the rate returns at once;
 * one that does not waits, on the caller's own queue, for the time the blocks
 * before it still owe. A wait that ends before its turn gives the turn back,
 * and the ones behind it move up. The time the copy itself takes counts, so a
 * copier whose blocks are slow to move is not waited for at all. An idle time
 * is not saved up: there is no burst after it.
 */
class RatePacer final {
private:
    // The stretch of time one acquire() has taken, on the steady clock.
    struct Turn {
        uint64_t start;
        uint64_t cost;
    };

    class Wait;

    const unsigned int _rate;
    std::mutex _mutex;
    // When the blocks acquired so far are paid for.
    uint64_t _deadline;
    // The turns still waited for, in their order.
    std::list<Turn> _waiting;

public:
    /**
     * @param rate  Bytes per second; zero is no limit.
     */
    explicit RatePacer(unsigned int rate);

    RatePacer(const RatePacer&) = delete;
    RatePacer(RatePacer&&) = delete;
    RatePacer& operator=(const RatePacer&) = delete;
    RatePacer& operator=(RatePacer&&) = delete;

    /**
     * Takes the time `bytes` need at the rate and returns when the caller may
     * move them. The wait is on `queue` and can be cancelled with
     * Task::cancel(): it throws then, as Queue::timeout() does, and the
     * caller is not to copy.
     *
     * With `cancel`, a flag the caller sets from anywhere, the wait looks at it
     * every tenth of a second and throws ECANCELED once it is not zero.
     *
     * `waiting` is awaited as often, for what the caller has to keep doing
     * meanwhile; what is left of the turn is given back if it throws.
     */
    rawstd::Task<void> acquire(
        rawio::Queue& queue, size_t bytes, const volatile int* cancel = nullptr,
        const std::function<rawstd::Task<void>()>* waiting = nullptr
    );

    // Whether there is a rate: with none, acquire() never waits.
    bool limited() const noexcept { return _rate != 0; }
};

/**
 * The pacer of every copy between the members of chunks running in the process
 * (resync, heal, versions), at the rate rawstor_opts_copy_rate() has when the
 * first of them starts. It is gone with the last that holds it, what is still
 * owed to the rate with it: whatever runs copies one after another holds it
 * across them.
 */
std::shared_ptr<RatePacer> shared_copy_pacer();

} // namespace rawstor

#endif // RAWSTOR_RATE_PACER_HPP
