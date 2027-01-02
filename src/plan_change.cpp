#include "plan_change.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/gpp.hpp>

#include <algorithm>
#include <limits>
#include <optional>
#include <random>
#include <system_error>
#include <utility>

#include <cerrno>
#include <cstring>

namespace rawstor {

namespace {

bool same(const uint8_t (&a)[16], const uint8_t (&b)[16]) {
    return memcmp(a, b, 16) == 0;
}

uint64_t random_id() {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    std::uniform_int_distribution<uint64_t> dist(
        1, std::numeric_limits<uint64_t>::max()
    );
    return dist(rng);
}

// Starts a new sync set: its fresh id becomes entry 0 and the former ones age
// by one place, the oldest falling off.
void begin_sync_set(RawstorObjectConfig& config) {
    memmove(
        &config.sync_history[1], &config.sync_history[0],
        (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
    );
    config.sync_history[0] = random_id();
}

bool majority(const std::vector<bool>& voters, const std::vector<bool>& acked) {
    size_t all = 0, have = 0;
    for (size_t i = 0; i < voters.size(); ++i) {
        if (voters[i]) {
            ++all;
            have += i < acked.size() && acked[i];
        }
    }
    return have * 2 > all;
}

RawstorObjectMemberRole kept_role(const RawstorObjectMeta& meta) {
    return meta.config.role == RAWSTOR_OBJECT_MEMBER_UNKNOWN
               ? RAWSTOR_OBJECT_MEMBER_IN_SYNC
               : meta.config.role;
}

// Thrown out of an abort that finds the commit under way.
struct Committed {};

} // namespace

struct PlanChange::Transport {
    PlanChange& change;
    const Decision& decision;
    const uint8_t (&revision)[16];
    const std::function<RawstorObjectMemberRole(const PlanMember&)> role;
    std::vector<bool> prepared =
        std::vector<bool>(change._members.size(), false);
    rawstd::Barrier answered = rawstd::Barrier();
    // The plan is checked to be this executor's before each accept: one that
    // took it over later prepares above the ballot accepted here.
    bool fenced = false;
    bool readable_first = false;
    size_t first_count = 0;
    size_t first_ok = 0;
    rawstd::caspaxos::Ballot round{};

    static rawstd::caspaxos::Reply<Value>
    reply(bool ok, const RawstorObjectMeta& meta) {
        return {
            ok, rawstd::caspaxos::Acceptor<Value>{
                    {meta.promised.counter, meta.promised.proposer},
                    {meta.accepted.counter, meta.accepted.proposer},
                    meta.config
                }
        };
    }

    rawstd::Task<void> backoff(size_t attempt) {
        co_await change._queue.timeout(
            rawstd::caspaxos::retry_delay_usec(attempt)
        );
    }

    rawstd::Task<rawstd::caspaxos::Reply<Value>>
    prepare(size_t index, rawstd::caspaxos::Ballot ballot) {
        prepared[index] = false;
        if (!decision.accepting[index]) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        RawstorObjectMeta meta{};
        const bool ok = co_await change._acceptors.prepare(
            index, RawstorObjectBallot{ballot.counter, ballot.proposer}, meta
        );
        change._members[index]->meta = meta;
        prepared[index] = ok;
        co_return reply(ok, meta);
    }

    Value recover(const Value& latest, rawstd::caspaxos::Ballot) {
        // A partial commit can leave retained copies on the ADD value from
        // which JOINT starts its sync set. Those copies still hold its data.
        // Other histories need a fill; witnesses only need register catch-up.
        for (PlanMember* member : change._members) {
            const Value& held = member->meta.config;
            const bool joint =
                latest.phase == RAWSTOR_OBJECT_PHASE_JOINT &&
                same(latest.revision, change._plan.joint_revision.bytes);
            const bool settled =
                latest.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
                same(latest.revision, change._plan.settled_revision.bytes);
            const bool committing =
                (joint || settled) &&
                same(latest.plan_id, change._plan.plan_id.bytes) &&
                held.phase == RAWSTOR_OBJECT_PHASE_ADD &&
                same(held.revision, change._plan.add_revision.bytes) &&
                same(held.plan_id, latest.plan_id) &&
                held.epoch < latest.epoch &&
                latest.epoch - held.epoch == (joint ? 1u : 2u) &&
                latest.sync_history[1] != 0 &&
                memcmp(
                    held.sync_history, &latest.sync_history[1],
                    (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
                ) == 0;
            if (member->role == RAWSTOR_MEMBER_DATA && !committing &&
                memcmp(
                    member->meta.config.sync_history, latest.sync_history,
                    sizeof(latest.sync_history)
                ) != 0) {
                member->meta.config.role = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
            }
        }
        return latest;
    }

    rawstd::Task<rawstd::caspaxos::Reply<Value>> accept_member(
        size_t index, rawstd::caspaxos::Ballot ballot, const Value& value,
        rawstd::caspaxos::Ballot next
    ) {
        if (!decision.accepting[index]) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        PlanMember& member = *change._members[index];
        if (fenced) {
            co_await change._acceptors.fence();
        }
        Value request = value;
        if (same(value.revision, revision)) {
            request.role = role(member);
            request.source.member = decision.in_source[index] ? 1 : 0;
            request.target.member = decision.in_target[index] ? 1 : 0;
        } else {
            // A value of another step, found already decided: the member
            // keeps what it holds of it.
            request.role = kept_role(member.meta);
            request.source.member = member.meta.config.source.member;
            request.target.member = member.meta.config.target.member;
        }
        if (rawstor_object_voter_set_empty(&request.source)) {
            request.source.member = 0;
        }
        if (rawstor_object_voter_set_empty(&request.target)) {
            request.target.member = 0;
        }
        RawstorObjectMeta meta{};
        const bool ok = co_await change._acceptors.accept(
            index, RawstorObjectBallot{ballot.counter, ballot.proposer},
            RawstorObjectBallot{next.counter, next.proposer}, request, meta
        );
        member.meta = meta;
        co_return reply(ok, meta);
    }

    // Added commit members all take the value before the other voters do.
    // An abort needs one readable source to take it before the other voters.
    rawstd::Task<rawstd::caspaxos::Reply<Value>> accept(
        size_t index, rawstd::caspaxos::Ballot ballot, const Value& value,
        rawstd::caspaxos::Ballot next
    ) {
        if (decision.first.empty()) {
            co_return co_await accept_member(index, ballot, value, next);
        }
        if (!(round == ballot)) {
            round = ballot;
            answered = rawstd::Barrier();
            first_ok = 0;
            first_count = 0;
            for (size_t i = 0; i < decision.first.size(); ++i) {
                first_count += decision.first[i] && decision.accepting[i];
            }
        }
        if (!decision.first[index]) {
            const size_t required = readable_first ? 1 : first_count;
            for (size_t replies = required;
                 first_ok < required && replies <= first_count; ++replies) {
                co_await answered.at_least(static_cast<unsigned int>(replies));
            }
            if (first_ok < required) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            co_return co_await accept_member(index, ballot, value, next);
        }
        struct Answered {
            rawstd::Barrier& barrier;
            ~Answered() { barrier.advance(); }
        } guard{answered};
        auto result = co_await accept_member(index, ballot, value, next);
        // Departure can mark a copy LOST without changing its ballot. An
        // accepted value on that copy cannot authorize dropping added data.
        if (readable_first && result.ok &&
            change._members[index]->meta.state ==
                RAWSTOR_OBJECT_SYNC_STATE_LOST) {
            RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
        }
        first_ok += result.ok;
        co_return result;
    }
};

PlanChange::PlanChange(
    rawio::Queue& queue, const mds::Plan& plan,
    std::vector<PlanMember*> members, PlanAcceptors& acceptors
) :
    _queue(queue),
    _plan(plan),
    _members(std::move(members)),
    _acceptors(acceptors),
    _proposer_id(random_id()) {
}

PlanChange::Decision PlanChange::_decision_add() const {
    Decision d;
    for (const PlanMember* m : _members) {
        d.accepting.push_back(true);
        d.source.push_back(m->source);
        d.in_source.push_back(m->source);
        d.in_target.push_back(m->target);
    }
    d.target.clear();
    return d;
}

PlanChange::Decision PlanChange::_decision_joint() const {
    Decision d = _decision_add();
    d.target.clear();
    for (const PlanMember* m : _members) {
        d.target.push_back(m->target);
        d.first.push_back(m->added());
    }
    return d;
}

PlanChange::Decision PlanChange::_decision_settle() const {
    Decision d;
    for (const PlanMember* m : _members) {
        d.accepting.push_back(m->target);
        d.source.push_back(m->target);
        d.in_source.push_back(m->target);
        d.in_target.push_back(false);
    }
    return d;
}

rawstd::Task<bool> PlanChange::add() {
    const uint8_t (&add)[16] = _plan.add_revision.bytes;
    unsigned data = 0, witnesses = 0;
    for (const PlanMember* m : _members) {
        if (m->target) {
            (m->role == RAWSTOR_MEMBER_DATA ? data : witnesses) += 1;
        }
    }
    Proposer proposer(_proposer_id, _members.size());
    Decision decision = _decision_add();
    proposer.set_quorum([&decision](const std::vector<bool>& acked) {
        return majority(decision.source, acked);
    });
    Transport transport{*this, decision, add, [](const PlanMember& m) {
                            // The member an add brings in takes no part until
                            // it is filled.
                            return m.added() ? RAWSTOR_OBJECT_MEMBER_EXCLUDED
                                             : kept_role(m.meta);
                        }};
    // Only the plan's owner writes its first value.
    transport.fenced = true;
    const uint8_t (&source)[16] = _plan.source_revision.bytes;
    bool committed = false;
    try {
        co_await proposer.change(
            transport, [&](const Value& cur) -> std::optional<Value> {
                const bool mine = same(cur.plan_id, _plan.plan_id.bytes);
                if (mine && cur.plan_gen > _plan.generation) {
                    RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                }
                if (mine &&
                    (same(cur.revision, _plan.joint_revision.bytes) ||
                     same(cur.revision, _plan.settled_revision.bytes))) {
                    // The commit is under way: deciding it takes both voter
                    // sets, which this decision, of the old voters, must not
                    // stand in for.
                    throw Committed{};
                }
                if (mine && same(cur.revision, _plan.abort_revision.bytes)) {
                    throw Aborted{};
                }
                if (mine && same(cur.revision, _plan.add_revision.bytes)) {
                    return std::nullopt;
                }
                if (!(cur.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
                      same(cur.revision, source))) {
                    // Another plan has changed the members, or is changing
                    // them.
                    RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                }
                Value v = cur;
                ++v.epoch;
                memcpy(
                    v.revision, _plan.add_revision.bytes, sizeof(v.revision)
                );
                v.phase = RAWSTOR_OBJECT_PHASE_ADD;
                memcpy(v.plan_id, _plan.plan_id.bytes, sizeof(v.plan_id));
                v.plan_gen = _plan.generation;
                v.resync_owner = 0;
                v.resync_renewal = 0;
                v.target = RawstorObjectVoterSet{};
                memcpy(
                    v.target.revision, _plan.joint_revision.bytes,
                    sizeof(v.target.revision)
                );
                v.target.data = static_cast<uint8_t>(data);
                v.target.witnesses = static_cast<uint8_t>(witnesses);
                return v;
            }
        );
    } catch (const Committed&) {
        committed = true;
    }
    co_return committed;
}

rawstd::Task<void> PlanChange::commit() {
    Proposer proposer(_proposer_id, _members.size());
    Decision decision = _decision_joint();
    proposer.set_quorum([&decision](const std::vector<bool>& acked) {
        // Every added member answers: what it holds is checked below.
        for (size_t i = 0; i < decision.first.size(); ++i) {
            if (decision.first[i] && !acked[i]) {
                return false;
            }
        }
        return majority(decision.source, acked) &&
               majority(decision.target, acked);
    });
    Transport transport{
        *this, decision, _plan.joint_revision.bytes, [](const PlanMember& m) {
            // A leaving member takes no data and is fenced by the epoch; one
            // that was added is filled by now.
            if (m.leaving()) {
                return RAWSTOR_OBJECT_MEMBER_EXCLUDED;
            }
            return m.added() ? RAWSTOR_OBJECT_MEMBER_IN_SYNC
                             : kept_role(m.meta);
        }
    };
    co_await proposer.change(
        transport, [&](const Value& cur) -> std::optional<Value> {
            const bool mine = same(cur.plan_id, _plan.plan_id.bytes);
            if (!mine || cur.plan_gen > _plan.generation) {
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
            if (same(cur.revision, _plan.joint_revision.bytes) ||
                same(cur.revision, _plan.settled_revision.bytes)) {
                return std::nullopt;
            }
            if (!same(cur.revision, _plan.add_revision.bytes)) {
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
            // A writer that missed a write on an added member since its
            // fill has started a sync set without it. The decision made here
            // and an exclusion are ordered by their ballots, so a member
            // that passes holds every acknowledged write.
            for (const PlanMember* m : _members) {
                if (m->added() &&
                    (m->meta.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC ||
                     m->meta.config.sync_history[0] != cur.sync_history[0])) {
                    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
                }
            }
            Value v = cur;
            ++v.epoch;
            memcpy(v.revision, _plan.joint_revision.bytes, sizeof(v.revision));
            v.phase = RAWSTOR_OBJECT_PHASE_JOINT;
            v.plan_gen = _plan.generation;
            v.resync_owner = 0;
            v.resync_renewal = 0;
            begin_sync_set(v);
            return v;
        }
    );
}

rawstd::Task<void> PlanChange::settle() {
    Proposer proposer(_proposer_id, _members.size());
    Decision decision = _decision_settle();
    proposer.set_quorum([&decision](const std::vector<bool>& acked) {
        return majority(decision.source, acked);
    });
    Transport transport{
        *this, decision, _plan.settled_revision.bytes,
        [](const PlanMember& m) { return kept_role(m.meta); }
    };
    co_await proposer.change(
        transport, [&](const Value& cur) -> std::optional<Value> {
            const bool mine = same(cur.plan_id, _plan.plan_id.bytes);
            if (!mine || cur.plan_gen > _plan.generation) {
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
            if (same(cur.revision, _plan.settled_revision.bytes)) {
                return std::nullopt;
            }
            if (!same(cur.revision, _plan.joint_revision.bytes)) {
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
            Value v = cur;
            ++v.epoch;
            memcpy(
                v.revision, _plan.settled_revision.bytes, sizeof(v.revision)
            );
            v.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
            v.source = cur.target;
            v.target = RawstorObjectVoterSet{};
            v.resync_owner = 0;
            v.resync_renewal = 0;
            return v;
        }
    );
}

rawstd::Task<bool> PlanChange::give_up() {
    Proposer proposer(_proposer_id, _members.size());
    Decision decision;
    for (const PlanMember* m : _members) {
        decision.accepting.push_back(m->source);
        decision.source.push_back(m->source);
        decision.in_source.push_back(m->source);
        decision.in_target.push_back(false);
    }
    proposer.set_quorum([&decision](const std::vector<bool>& acked) {
        return majority(decision.source, acked);
    });
    const uint8_t (&abort_revision)[16] = _plan.abort_revision.bytes;
    Transport transport{
        *this, decision, abort_revision,
        [](const PlanMember& m) { return kept_role(m.meta); }
    };
    // Only the plan's owner gives it up.
    transport.fenced = true;
    transport.readable_first = true;
    try {
        co_await proposer.change(
            transport, [&](const Value& cur) -> std::optional<Value> {
                const bool mine = same(cur.plan_id, _plan.plan_id.bytes);
                if (mine && cur.plan_gen > _plan.generation) {
                    RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                }
                if (mine &&
                    (same(cur.revision, _plan.joint_revision.bytes) ||
                     same(cur.revision, _plan.settled_revision.bytes))) {
                    // The commit is under way: it is completed, not undone.
                    // That takes a decision of both voter sets, which this
                    // one, of the old voters, must not stand in for.
                    throw Committed{};
                }
                const bool aborted =
                    mine && same(cur.revision, _plan.abort_revision.bytes);
                // The members as they were are given the abort revision
                // too, also when nothing was decided yet: the MDS publishes
                // it, and the register has to agree with what it publishes.
                const bool untouched =
                    cur.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
                    same(cur.revision, _plan.source_revision.bytes);
                if (!aborted && !untouched &&
                    (!mine || !same(cur.revision, _plan.add_revision.bytes))) {
                    RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                }
                // The added copy may be the only readable one. Keep it until
                // a current source data copy accepts the abort before the
                // other voters, including when completing a partial abort.
                decision.first.assign(_members.size(), false);
                bool ready = false;
                for (size_t i = 0; i < _members.size(); ++i) {
                    const PlanMember& member = *_members[i];
                    const Value& held = member.meta.config;
                    const bool in_sync =
                        held.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC ||
                        (held.epoch == 0 &&
                         held.role == RAWSTOR_OBJECT_MEMBER_UNKNOWN);
                    if (transport.prepared[i] && member.source &&
                        member.role == RAWSTOR_MEMBER_DATA && in_sync &&
                        member.meta.state != RAWSTOR_OBJECT_SYNC_STATE_LOST) {
                        decision.first[i] = true;
                        ready = true;
                    }
                }
                if (!ready) {
                    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
                }
                if (aborted) {
                    return std::nullopt;
                }
                Value v = cur;
                ++v.epoch;
                memcpy(v.plan_id, _plan.plan_id.bytes, sizeof(v.plan_id));
                v.plan_gen = _plan.generation;
                memcpy(
                    v.revision, _plan.abort_revision.bytes, sizeof(v.revision)
                );
                v.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
                v.target = RawstorObjectVoterSet{};
                v.resync_owner = 0;
                v.resync_renewal = 0;
                return v;
            }
        );
    } catch (const Committed&) {
        co_return true;
    }
    co_return false;
}

} // namespace rawstor
