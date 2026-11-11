#ifndef RAWSTD_CASPAXOS_HPP
#define RAWSTD_CASPAXOS_HPP

#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>

#include <algorithm>
#include <compare>
#include <exception>
#include <functional>
#include <limits>
#include <optional>
#include <random>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <cerrno>

#include <cstdint>

/*
 * CASPaxos: a single-value register replicated over a set of acceptors,
 * changed by any number of proposers without a leader (Rystsov,
 * "CASPaxos: Replicated State Machines without logs"). A change is decided
 * once a majority of acceptors accepted it.
 *
 * Acceptor rules and coroutine-based proposers are independent of the
 * value type and transport. Acceptors persist their state before replying
 * and include it in every reply, including refusals.
 */

namespace rawstd {
namespace caspaxos {

// A proposal number. Compared by counter, then by proposer id, so two
// proposers never share one. The default (all zero) is below every
// ballot a proposer uses.
struct Ballot {
    uint64_t counter = 0;
    uint64_t proposer = 0;

    auto operator<=>(const Ballot&) const = default;
};

// One acceptor's state. Restored from storage before processing requests;
// the caller persists a successful transition before sending its reply.
template <typename V>
class Acceptor final {
private:
    Ballot _promised;
    Ballot _accepted;
    V _value;

public:
    Acceptor(Ballot promised = {}, Ballot accepted = {}, V value = {}) :
        _promised(promised),
        _accepted(accepted),
        _value(std::move(value)) {}

    // A request moves the acceptor's counters forward by at most this much
    // (see within_jump()).
    static constexpr uint64_t max_jump = uint64_t(1) << 28;

    // Whether `ballot` is within reach of the acceptor: its counter is not
    // more than max_jump above the highest the acceptor holds. A proposer
    // raises its counter by one per attempt, from the counters the
    // acceptors report, so a legitimate ballot is as far ahead as the
    // acceptor is behind its peers -- decisions it missed. A request further
    // ahead could only exhaust the counter space: the acceptor would
    // promise it and refuse every ballot below, and no proposer could go on.
    bool within_jump(const Ballot& ballot) const noexcept {
        uint64_t base = std::max(_promised.counter, _accepted.counter);
        return ballot.counter <= base || ballot.counter - base <= max_jump;
    }

    const Ballot& promised() const noexcept { return _promised; }
    const Ballot& accepted() const noexcept { return _accepted; }
    const V& value() const noexcept { return _value; }

    // Promise only a ballot above both the promise and accepted ballot.
    bool prepare(const Ballot& ballot) noexcept {
        if (!(_promised < ballot) || !(_accepted < ballot)) {
            return false;
        }
        _promised = ballot;
        return true;
    }

    // Accept above the accepted ballot and not below the promise. Also
    // promise next, allowing this proposer to skip its next prepare.
    bool accept(const Ballot& ballot, const V& value, const Ballot& next = {}) {
        if (ballot < _promised || !(_accepted < ballot)) {
            return false;
        }
        _value = value;
        _accepted = ballot;
        _promised = ballot < next ? next : ballot;
        return true;
    }
};

// A transport reply includes the actual state even on refusal.
template <typename V>
struct Reply {
    bool ok;
    Acceptor<V> state;
};

// How long to wait before the round that follows the refused one number
// `attempt`, from 1: random, so that competing proposers stop meeting, under a
// ceiling that doubles with each refusal.
inline unsigned int retry_delay_usec(size_t attempt) {
    constexpr unsigned int base = 4000;
    constexpr unsigned int max = 256000;
    unsigned int ceiling = base;
    for (size_t i = 1; i < attempt && ceiling < max; ++i) {
        ceiling *= 2;
    }
    static thread_local std::mt19937 rng{std::random_device{}()};
    return std::uniform_int_distribution<unsigned int>(1, ceiling)(rng);
}
// What the first phase of a change decided: the ballot the members promised
// and the value with the highest accepted ballot among them.
template <typename V>
struct Prepared {
    Ballot ballot;
    V value;
};

// One instance drives one fixed register. Its nonzero id must be unique
// among live proposers; calls must be serialized on the caller's queue.
// Transport supplies Task<Reply<V>> prepare(index, ballot) and
// accept(index, ballot, value, next). Requests must complete or time out.
// A failed change can have reached storage: retry functions must tolerate
// a value already containing their change and must have no side effects.
template <typename V>
class Proposer final {
public:
    // Whether the acceptors marked in the vector, by index, are enough to
    // decide: a prepare and an accept each need them. It must grow only with
    // the marked set, and two sets it accepts must share an acceptor, or two
    // values can be decided. The default is a majority of all the acceptors.
    using Quorum = std::function<bool(const std::vector<bool>&)>;

private:
    struct Result {
        std::optional<Reply<V>> reply;
        std::exception_ptr error;
    };
    struct Round {
        size_t ok = 0;
        // The acceptors that answered ok, by index.
        std::vector<bool> acked;
        bool refused = false;
        std::optional<Acceptor<V>> latest;
    };

    const uint64_t _id;
    const size_t _members;
    Quorum _quorum;
    uint64_t _counter = 0;
    std::optional<Ballot> _next;
    std::optional<Ballot> _decided;
    std::optional<V> _value;
    bool _busy = false;

    template <typename Request>
    static Task<void> _request(Request request, size_t index, Result& result) {
        try {
            result.reply = co_await request(index);
        } catch (...) {
            result.error = std::current_exception();
        }
    }

    template <typename Request>
    Task<Round> _round(Request request) {
        std::vector<Result> results(_members);
        std::vector<Task<void>> tasks;
        tasks.reserve(_members);
        for (size_t i = 0; i < _members; ++i) {
            tasks.push_back(_request(request, i, results[i]));
        }
        // Drain every request before propagating an error or destroying
        // tasks: other requests may still be using this round's arguments.
        for (auto& task : tasks) {
            co_await task;
        }
        Round round;
        round.acked.assign(_members, false);
        for (size_t i = 0; i < _members; ++i) {
            const Result& result = results[i];
            if (result.error) {
                try {
                    std::rethrow_exception(result.error);
                } catch (const std::system_error& e) {
                    if (e.code().value() == ECANCELED) {
                        throw;
                    }
                }
                continue;
            }
            const Reply<V>& reply = *result.reply;
            _counter = std::max(
                _counter, std::max(
                              reply.state.promised().counter,
                              reply.state.accepted().counter
                          )
            );
            if (!reply.ok) {
                round.refused = true;
                continue;
            }
            ++round.ok;
            round.acked[i] = true;
            if (!round.latest ||
                round.latest->accepted() < reply.state.accepted()) {
                round.latest = reply.state;
            }
        }
        co_return round;
    }

    bool _has_quorum(const Round& round) const {
        return _quorum ? _quorum(round.acked) : round.ok > _members / 2;
    }

public:
    Proposer(uint64_t id, size_t members) : _id(id), _members(members) {
        if (id == 0 || members == 0) {
            throw std::invalid_argument(
                "CASPaxos needs a proposer id and acceptors"
            );
        }
    }
    Proposer(const Proposer&) = delete;
    Proposer& operator=(const Proposer&) = delete;

    // Replaces the quorum of the next rounds; an empty one is the default.
    void set_quorum(Quorum quorum) { _quorum = std::move(quorum); }

    // The ballot of the last decision of this proposer, which an acceptor
    // that missed it can still accept the decided value under.
    const std::optional<Ballot>& decided() const noexcept { return _decided; }

    // Counters seen outside a round (acceptor states read some other way)
    // raise the next ballot above them, saving a refused prepare.
    void observe(const Ballot& ballot) noexcept {
        _counter = std::max(_counter, ballot.counter);
    }

    // The transport and this proposer must outlive the returned task.
    // The change is owned by the coroutine and may be reapplied on a
    // conflict, after transport.backoff(refusals so far) if it has one.
    // nullopt means retain the current value; that value still
    // goes through accept to establish a majority decision.
    // No majority: EHOSTUNREACH; exhausted conflict attempts: EAGAIN;
    // exhausted ballot counters: EOVERFLOW; overlapping calls: EBUSY.
    template <typename Transport, typename Change>
    Task<V>
    change(Transport& transport, Change transform, size_t attempts = 16) {
        if (_busy) {
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
        _busy = true;
        struct Guard {
            bool& busy;
            ~Guard() { busy = false; }
        } guard{_busy};
        std::optional<Ballot> reserved = std::exchange(_next, {});
        bool refused = false;
        for (size_t attempt = 0; attempt < attempts; ++attempt) {
            if constexpr (requires { transport.backoff(attempt); }) {
                if (refused) {
                    // The wait only keeps proposers apart: without it
                    // the round is still tried, unless it is cancelled.
                    try {
                        co_await transport.backoff(attempt);
                    } catch (const std::system_error& e) {
                        if (e.code().value() == ECANCELED) {
                            throw;
                        }
                    }
                }
            }
            refused = false;
            Ballot ballot;
            std::optional<V> current;
            if (reserved) {
                ballot = *reserved;
                reserved.reset();
                current = _value;
            } else {
                if (_counter >= std::numeric_limits<uint64_t>::max() - 1) {
                    RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
                }
                ballot = Ballot{++_counter, _id};
                Round prepared = co_await _round([&](size_t index) {
                    return transport.prepare(index, ballot);
                });
                if (!_has_quorum(prepared)) {
                    if (prepared.refused) {
                        refused = true;
                        continue;
                    }
                    RAWSTD_THROW_SYSTEM_ERROR(EHOSTUNREACH);
                }
                current = prepared.latest->value();
                if constexpr (requires {
                                  transport.recover(
                                      *current, prepared.latest->accepted()
                                  );
                              }) {
                    current = transport.recover(
                        *current, prepared.latest->accepted()
                    );
                }
            }
            std::optional<V> changed = transform(*current);
            V value = changed ? std::move(*changed) : std::move(*current);
            if (ballot.counter == std::numeric_limits<uint64_t>::max()) {
                RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
            }
            Ballot next{ballot.counter + 1, _id};
            _counter = std::max(_counter, next.counter);
            Round accepted = co_await _round([&](size_t index) {
                return transport.accept(index, ballot, value, next);
            });
            if (_has_quorum(accepted)) {
                _value = value;
                _decided = ballot;
                if (!accepted.refused) {
                    _next = next;
                }
                co_return value;
            }
            if (!accepted.refused) {
                RAWSTD_THROW_SYSTEM_ERROR(EHOSTUNREACH);
            }
            refused = true;
        }
        RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
    }

    // The two phases of change() one at a time, for a caller that decides one
    // change over several registers: it prepares them all, derives what to
    // accept from the values it got, and accepts it under the ballots it
    // prepared. Nothing in between can decide on a register: a proposer that
    // prepares it meanwhile makes the accept below refuse, and the caller
    // starts over from prepare().
    //
    // Phase 1: the ballot a quorum promised and the value with the highest
    // accepted ballot among the promises, recovered as change() does. A
    // refused ballot is retried above the one that refused it. No majority:
    // EHOSTUNREACH; exhausted conflict attempts: EAGAIN; exhausted ballot
    // counters: EOVERFLOW; overlapping calls: EBUSY.
    template <typename Transport>
    Task<Prepared<V>> prepare(Transport& transport, size_t attempts = 16) {
        if (_busy) {
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
        _busy = true;
        struct Guard {
            bool& busy;
            ~Guard() { busy = false; }
        } guard{_busy};
        // A ballot reserved after the last decision is below the one used here.
        _next.reset();
        for (size_t attempt = 0; attempt < attempts; ++attempt) {
            if constexpr (requires { transport.backoff(attempt); }) {
                if (attempt > 0) {
                    try {
                        co_await transport.backoff(attempt);
                    } catch (const std::system_error& e) {
                        if (e.code().value() == ECANCELED) {
                            throw;
                        }
                    }
                }
            }
            if (_counter >= std::numeric_limits<uint64_t>::max() - 1) {
                RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
            }
            Ballot ballot{++_counter, _id};
            Round prepared = co_await _round([&](size_t index) {
                return transport.prepare(index, ballot);
            });
            if (_has_quorum(prepared)) {
                V value = prepared.latest->value();
                if constexpr (requires {
                                  transport.recover(
                                      value, prepared.latest->accepted()
                                  );
                              }) {
                    value =
                        transport.recover(value, prepared.latest->accepted());
                }
                co_return Prepared<V>{ballot, std::move(value)};
            }
            if (!prepared.refused) {
                RAWSTD_THROW_SYSTEM_ERROR(EHOSTUNREACH);
            }
        }
        RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
    }

    // Phase 2: accepts `value` under the ballot of a prepare() of this
    // proposer, without preparing again. True once a majority accepted it.
    // False when a member refused and no majority accepted: a higher ballot was
    // promised in between, and nothing was decided. No majority reachable:
    // EHOSTUNREACH; exhausted ballot counters: EOVERFLOW; overlapping calls:
    // EBUSY.
    template <typename Transport>
    Task<bool>
    accept(Transport& transport, const Prepared<V>& prepared, const V& value) {
        if (_busy) {
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
        _busy = true;
        struct Guard {
            bool& busy;
            ~Guard() { busy = false; }
        } guard{_busy};
        const Ballot ballot = prepared.ballot;
        if (ballot.counter == std::numeric_limits<uint64_t>::max()) {
            RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
        }
        Ballot next{ballot.counter + 1, _id};
        _counter = std::max(_counter, next.counter);
        Round accepted = co_await _round([&](size_t index) {
            return transport.accept(index, ballot, value, next);
        });
        if (_has_quorum(accepted)) {
            _value = value;
            _decided = ballot;
            if (!accepted.refused) {
                _next = next;
            }
            co_return true;
        }
        if (!accepted.refused) {
            RAWSTD_THROW_SYSTEM_ERROR(EHOSTUNREACH);
        }
        co_return false;
    }
};

} // namespace caspaxos
} // namespace rawstd

#endif // RAWSTD_CASPAXOS_HPP
