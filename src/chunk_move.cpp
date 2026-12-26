#include "chunk_move.hpp"

#include "chunk.hpp"
#include "mds_backend.hpp"
#include "rate_pacer.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/logging.h>

#include <algorithm>
#include <chrono>
#include <functional>
#include <random>
#include <system_error>
#include <utility>

#include <cerrno>
#include <cstring>

namespace rawstor {

namespace {

// How often a fill looks at its member, and how often it renews the lease of
// its plan (docs/migration.md, "Ownership"): every second, since the MDS may
// be set to hold a plan for far less than its default 60 s.
const unsigned int fill_poll_usec = 100 * 1000;
const unsigned int fill_renew_polls = 10;

// What ends a fill that gets nowhere, so that it costs an attempt: this many
// resyncs given up, or the added member out of reach for this many polls.
const unsigned int fill_resync_failures = 3;
const unsigned int fill_unreachable_polls = 600;

// A version is copied in blocks of this size, and the lease of its plan is
// renewed this often meanwhile.
const size_t version_block = 1024 * 1024;
const std::chrono::seconds version_renew_interval(1);

bool zeros(const std::vector<char>& data, size_t size) {
    return std::all_of(data.begin(), data.begin() + size, [](char c) {
        return c == 0;
    });
}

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

// The locations of the copies of the version of the chunk at `offset`, of
// the targets of all of them.
std::vector<rawstd::URI> holders_of(
    const std::vector<rawstd::URI>& targets, const RawstdUUID& object_id,
    uint64_t offset, const RawstdUUID& version_id
) {
    RawstdUUIDString object_string;
    rawstd_uuid_to_string(&object_id, &object_string);
    RawstdUUIDString version_string;
    rawstd_uuid_to_string(&version_id, &version_string);
    std::ostringstream oss;
    oss << "/" << object_string << "/" << std::hex << offset << "/"
        << version_string;
    const std::string suffix = oss.str();

    std::vector<rawstd::URI> ret;
    for (const rawstd::URI& target : targets) {
        // Without the revision the layout may name.
        std::string uri = target.str();
        uri.erase(std::min(uri.find('?'), uri.size()));
        if (uri.ends_with(suffix)) {
            ret.emplace_back(uri.substr(0, uri.size() - suffix.size()));
        }
    }
    return ret;
}

} // namespace

struct ChunkMove::Transport {
    ChunkMove& move;
    const Decision& decision;
    const uint8_t (&revision)[16];
    const std::function<RawstorObjectMemberRole(const Member&)> role;
    rawstd::Barrier answered = rawstd::Barrier();
    // The plan is checked to be this executor's before each accept: one that
    // took it over later prepares above the ballot accepted here.
    bool fenced = false;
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
        co_await move._queue.timeout(
            rawstd::caspaxos::retry_delay_usec(attempt)
        );
    }

    rawstd::Task<rawstd::caspaxos::Reply<Value>>
    prepare(size_t index, rawstd::caspaxos::Ballot ballot) {
        Member& member = move._members[index];
        if (!decision.accepting[index] || !member.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        RawstorObjectMeta meta{};
        const bool ok = co_await member.slot->sync_prepare(
            move._plan.object_id, move._plan.offset,
            RawstorObjectBallot{ballot.counter, ballot.proposer}, meta
        );
        member.meta = meta;
        co_return reply(ok, meta);
    }

    rawstd::Task<rawstd::caspaxos::Reply<Value>> accept_member(
        size_t index, rawstd::caspaxos::Ballot ballot, const Value& value,
        rawstd::caspaxos::Ballot next
    ) {
        Member& member = move._members[index];
        if (!decision.accepting[index] || !member.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        if (fenced) {
            co_await move._mds->plan_renew(
                move._plan.plan_id, move._plan.generation
            );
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
        const bool ok = co_await member.slot->sync_accept(
            move._plan.object_id, move._plan.offset,
            static_cast<uint8_t>(index),
            RawstorObjectBallot{ballot.counter, ballot.proposer},
            RawstorObjectBallot{next.counter, next.proposer}, request, meta
        );
        member.meta = meta;
        co_return reply(ok, meta);
    }

    // The members of `first` take the value before the others do, and the
    // others take it only if all of them did: a member that is not to hold
    // a value the first ones lack is never ahead of them.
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
            co_await answered.at_least(static_cast<unsigned int>(first_count));
            if (first_ok < first_count) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            co_return co_await accept_member(index, ballot, value, next);
        }
        struct Answered {
            rawstd::Barrier& barrier;
            ~Answered() { barrier.advance(); }
        } guard{answered};
        auto result = co_await accept_member(index, ballot, value, next);
        first_ok += result.ok;
        co_return result;
    }
};

ChunkMove::ChunkMove(
    rawio::Queue& queue, const rawstd::URI& mds, const mds::Plan& plan,
    std::function<bool()> cancelled, const RawstdUUID& dead
) :
    _queue(queue),
    _mds_uri(mds),
    _plan(plan),
    _proposer_id(random_id()),
    _cancelled(std::move(cancelled)),
    _dead(dead) {
}

bool ChunkMove::_is_dead(const Member& member) const noexcept {
    return !rawstd_uuid_is_nil(&_dead) &&
           rawstd_uuid_cmp(&member.ost, &_dead) == 0;
}

void ChunkMove::_check_cancelled() const {
    if (_cancelled && _cancelled()) {
        RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
    }
}

rawstd::Task<void> ChunkMove::_open(bool giving_up) {
    _mds = co_await Slot::create(_queue, _mds_uri);
    const RawstdUUID add_revision = _plan.add_revision;
    const RawstdUUID joint_revision = _plan.joint_revision;
    mds::WireChunkMembership add;
    mds::WireChunkMembership joint;
    bool retired = false;
    try {
        add = co_await _mds->resolve_membership(
            _plan.object_id, _plan.offset, add_revision
        );
        joint = co_await _mds->resolve_membership(
            _plan.object_id, _plan.offset, joint_revision
        );
    } catch (const std::system_error& e) {
        if (e.code().value() != ESTALE) {
            throw;
        }
        retired = true;
    }
    if (retired) {
        // The plan has been closed or given up since the one this holds was
        // made: its records are retired, and nothing is left to do.
        _ended = true;
        co_return;
    }
    if (add.slots.size() != joint.slots.size() || add.slots.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    for (size_t i = 0; i < add.slots.size(); ++i) {
        if (rawstd_uuid_cmp(&add.slots[i].ost_id, &joint.slots[i].ost_id) !=
            0) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        const mds::WireSlot& ws = add.slots[i];
        Member member{mds::slot_location(ws), ws.ost_id,
                      ws.member_role,         ws.voter,
                      joint.slots[i].voter,   nullptr,
                      RawstorObjectMeta{}};
        try {
            if (_is_dead(member)) {
                // Never asked: a member that stays or is added has to answer.
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            member.slot = co_await Slot::create(_queue, member.location);
        } catch (const std::system_error& e) {
            // A plan is given up by its old voters alone, a published one is
            // settled by a majority of the new ones, and a member that leaves
            // need not answer at all.
            if (!giving_up && _plan.state != mds::PlanState::PUBLISHED &&
                (!member.source || member.target)) {
                throw;
            }
            rawstd_warning(
                "Member unreachable: %s: %s\n", member.location.str().c_str(),
                strerror(e.code().value())
            );
        }
        _members.push_back(std::move(member));
    }
}

rawstd::Task<void> ChunkMove::_close() {
    for (Member& member : _members) {
        if (member.slot) {
            try {
                co_await member.slot->close();
            } catch (const std::exception& e) {
                rawstd_warning("ChunkMove: %s\n", e.what());
            }
            member.slot.reset();
        }
    }
    if (_mds) {
        try {
            co_await _mds->close();
        } catch (const std::exception& e) {
            rawstd_warning("ChunkMove: %s\n", e.what());
        }
        _mds.reset();
    }
}

rawstd::Task<void> ChunkMove::_allocate(const RawstdUUID& account) {
    const RawstorObjectMeta* known = nullptr;
    RawstorObjectMeta meta{};
    for (Member& member : _members) {
        if (member.source && member.slot) {
            try {
                auto metas =
                    co_await member.slot->meta(_plan.object_id, _plan.offset);
                meta = metas.at(0);
                known = &meta;
                break;
            } catch (const std::system_error& e) {
                rawstd_warning(
                    "Meta of %s: %s\n", member.location.str().c_str(),
                    strerror(e.code().value())
                );
            }
        }
    }
    if (!known) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
    RawstorObjectSpec spec = meta.spec;
    spec.width = 0;
    for (const Member& member : _members) {
        spec.width += member.target && member.role == RAWSTOR_MEMBER_DATA;
    }
    for (Member& member : _members) {
        if (!member.added()) {
            continue;
        }
        if (!member.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        for (;;) {
            bool exists = false;
            try {
                co_await member.slot->create(
                    _plan.object_id, _plan.offset, spec, member.role, account
                );
            } catch (const std::system_error& e) {
                if (e.code().value() != EEXIST) {
                    throw;
                }
                exists = true;
            }
            if (!exists) {
                break;
            }
            // The copy of an earlier run of this plan is the one to go on
            // with; one that belongs to anything else is not ours to take.
            auto metas =
                co_await member.slot->meta(_plan.object_id, _plan.offset);
            const RawstorObjectConfig& held = metas.at(0).config;
            if (same(held.plan_id, _plan.plan_id.bytes) ||
                (rawstor_object_uuid_nil(held.revision) && held.epoch == 0)) {
                break;
            }
            // A copy that a plan the MDS has finished or aborted left is
            // released under that plan's id and allocated again. Any other
            // is left alone: this plan is over.
            if (!co_await _release_leftover(member, held.plan_id)) {
                RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
            }
        }
    }
}

rawstd::Task<bool>
ChunkMove::_release_leftover(Member& member, const uint8_t (&held_plan)[16]) {
    const auto releases = co_await _mds->plan_releases(_plan.object_id);
    for (const mds::WireRelease& release : releases) {
        if (release.offset != _plan.offset ||
            !same(release.slot.ost_id.bytes, member.ost.bytes) ||
            !same(release.plan_id.bytes, held_plan)) {
            continue;
        }
        try {
            co_await member.slot->release(
                _plan.object_id, _plan.offset, release.plan_id
            );
        } catch (const std::system_error& e) {
            if (e.code().value() != ENOENT) {
                rawstd_warning(
                    "Leftover of %s not released: %s\n",
                    member.location.str().c_str(), strerror(e.code().value())
                );
                co_return false;
            }
        }
        co_await _mds->plan_released(release.plan_id, member.ost);
        co_return true;
    }
    co_return false;
}

ChunkMove::Decision ChunkMove::_decision_add() const {
    Decision d;
    for (const Member& m : _members) {
        d.accepting.push_back(true);
        d.source.push_back(m.source);
        d.in_source.push_back(m.source);
        d.in_target.push_back(m.target);
    }
    d.target.clear();
    return d;
}

ChunkMove::Decision ChunkMove::_decision_joint() const {
    Decision d = _decision_add();
    d.target.clear();
    for (const Member& m : _members) {
        d.target.push_back(m.target);
        d.first.push_back(m.added());
    }
    return d;
}

ChunkMove::Decision ChunkMove::_decision_settle() const {
    Decision d;
    for (const Member& m : _members) {
        d.accepting.push_back(m.target);
        d.source.push_back(m.target);
        d.in_source.push_back(m.target);
        d.in_target.push_back(false);
    }
    return d;
}

rawstd::Task<bool> ChunkMove::_add() {
    const uint8_t (&add)[16] = _plan.add_revision.bytes;
    unsigned data = 0, witnesses = 0;
    for (const Member& m : _members) {
        if (m.target) {
            (m.role == RAWSTOR_MEMBER_DATA ? data : witnesses) += 1;
        }
    }
    Proposer proposer(_proposer_id, _members.size());
    Decision decision = _decision_add();
    proposer.set_quorum([&decision](const std::vector<bool>& acked) {
        return majority(decision.source, acked);
    });
    Transport transport{*this, decision, add, [](const Member& m) {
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

rawstd::Task<void> ChunkMove::_commit() {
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
        *this, decision, _plan.joint_revision.bytes, [](const Member& m) {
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
            for (const Member& m : _members) {
                if (m.added() &&
                    (m.meta.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC ||
                     m.meta.config.sync_history[0] != cur.sync_history[0])) {
                    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
                }
            }
            Value v = cur;
            ++v.epoch;
            memcpy(v.revision, _plan.joint_revision.bytes, sizeof(v.revision));
            v.phase = RAWSTOR_OBJECT_PHASE_JOINT;
            v.plan_gen = _plan.generation;
            v.resync_owner = 0;
            begin_sync_set(v);
            return v;
        }
    );
}

rawstd::Task<void> ChunkMove::_settle() {
    Proposer proposer(_proposer_id, _members.size());
    Decision decision = _decision_settle();
    proposer.set_quorum([&decision](const std::vector<bool>& acked) {
        return majority(decision.source, acked);
    });
    Transport transport{
        *this, decision, _plan.settled_revision.bytes,
        [](const Member& m) { return kept_role(m.meta); }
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
            return v;
        }
    );
}

rawstd::Task<void> ChunkMove::_copy_version(
    const Member& member, const rawstd::URI& from, const RawstdUUID& version_id,
    uint64_t size
) {
    std::unique_ptr<Slot> source = co_await Slot::create(_queue, from);
    std::unique_ptr<Slot> copy;
    std::unique_ptr<Slot> taken;
    std::exception_ptr error;
    const std::shared_ptr<RatePacer> pacer = shared_copy_pacer();
    // The plan's lease is kept both while a block waits for its turn and
    // while the blocks go.
    const std::function<rawstd::Task<void>()> keep =
        [this]() -> rawstd::Task<void> {
        _check_cancelled();
        if (std::chrono::steady_clock::now() - _renewed >=
            version_renew_interval) {
            co_await _renew();
        }
    };
    try {
        // A version is read under the epoch its record was taken at.
        const uint64_t source_epoch =
            (co_await source->open(
                 RawstdUUID{}, _plan.object_id, _plan.offset, RAWSTOR_READONLY,
                 version_id
             ))
                .config.epoch;
        copy = co_await Slot::create(_queue, member.location);
        co_await copy->open(
            RawstdUUID{}, _plan.object_id, _plan.offset, 0, RawstdUUID{}
        );
        std::vector<char> data(version_block);
        for (uint64_t at = 0; at < size; at += version_block) {
            const size_t n = std::min<uint64_t>(version_block, size - at);
            co_await pacer->acquire(_queue, n, nullptr, &keep);
            if (co_await source->pread(data.data(), n, at, source_epoch) != n) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            // The copy holds the version before this one: a block of zeros
            // has to be written as well.
            const size_t written =
                zeros(data, n)
                    ? co_await copy->write_zeroes(n, at, true, false, 0)
                    : co_await copy->pwrite(data.data(), n, at, false, 0);
            if (written != n) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            co_await keep();
        }
        co_await copy->flush(0);
        try {
            co_await copy->create_version(
                _plan.object_id, _plan.offset, version_id
            );
        } catch (const std::system_error& e) {
            // Taken by an earlier run: compared below as any other.
            if (e.code().value() != EEXIST) {
                throw;
            }
        }

        // A version never changes once taken, so what it holds is checked
        // once for all: an earlier owner of the plan that woke up may have
        // been writing the copy while this one did.
        taken = co_await Slot::create(_queue, member.location);
        const uint64_t taken_epoch =
            (co_await taken->open(
                 RawstdUUID{}, _plan.object_id, _plan.offset, RAWSTOR_READONLY,
                 version_id
             ))
                .config.epoch;
        std::vector<char> held(version_block);
        bool equal = true;
        for (uint64_t at = 0; equal && at < size; at += version_block) {
            const size_t n = std::min<uint64_t>(version_block, size - at);
            co_await pacer->acquire(_queue, n, nullptr, &keep);
            if (co_await source->pread(data.data(), n, at, source_epoch) != n ||
                co_await taken->pread(held.data(), n, at, taken_epoch) != n) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            equal = memcmp(data.data(), held.data(), n) == 0;
            co_await keep();
        }
        if (!equal) {
            // It stays where it is: a removal cannot be fenced, and one that
            // came late would take the copy a later owner recorded. It goes
            // with the added member when the plan is given up.
            rawstd_error(
                "The version copied to %s differs from its source\n",
                member.location.str().c_str()
            );
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        // The copy takes the mark of its source.
        const uint64_t marked =
            (co_await source->meta(_plan.object_id, _plan.offset, version_id))
                .at(0)
                .version_size;
        if (marked != 0) {
            co_await copy->mark_version(
                _plan.object_id, _plan.offset, version_id, marked
            );
        }
    } catch (...) {
        error = std::current_exception();
    }
    for (Slot* slot : {taken.get(), copy.get(), source.get()}) {
        if (slot == nullptr) {
            continue;
        }
        try {
            co_await slot->close();
        } catch (const std::exception& e) {
            rawstd_warning("ChunkMove: %s\n", e.what());
        }
    }
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> ChunkMove::_copy_versions() {
    // None is created or removed while the plan is in flight.
    const std::vector<RawstdUUID> versions =
        co_await _mds->list_versions(_plan.object_id, _plan.offset);
    if (versions.empty()) {
        co_return;
    }
    // A member with no record of the register has had nothing written to it
    // but versions. One with a record was added after they were copied, and
    // takes live writes.
    std::vector<const Member*> blank;
    uint64_t size = 0;
    for (Member& member : _members) {
        if (!member.added() || member.role != RAWSTOR_MEMBER_DATA) {
            continue;
        }
        if (!member.slot) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        const auto metas =
            co_await member.slot->meta(_plan.object_id, _plan.offset);
        if (metas.at(0).config.epoch == 0) {
            size = metas.at(0).spec.size;
            blank.push_back(&member);
        }
    }
    if (blank.empty()) {
        co_return;
    }
    std::string gone;
    for (const Member& member : _members) {
        if (_is_dead(member)) {
            gone = member.location.str();
        }
    }
    for (const RawstdUUID& version_id : versions) {
        _check_cancelled();
        co_await _renew();
        const std::vector<rawstd::URI> holders = holders_of(
            co_await _mds->resolve_targets(_plan.object_id, version_id),
            _plan.object_id, _plan.offset, version_id
        );
        // A version taken before the object grew to this chunk has none.
        if (holders.empty()) {
            continue;
        }
        for (const Member* member : blank) {
            // Any copy of the version will do.
            std::exception_ptr error = std::make_exception_ptr(
                std::system_error(
                    ENOTCONN, std::generic_category(),
                    "No copy of a version can be read"
                )
            );
            for (size_t i = 0; error && i < holders.size(); ++i) {
                if (holders[i].str() == gone) {
                    continue;
                }
                // Outside the try: a plan that is no longer this run's is not
                // a copy that cannot be read, and another one is not tried.
                co_await _renew();
                try {
                    co_await _copy_version(
                        *member, holders[i], version_id, size
                    );
                    error = nullptr;
                } catch (const std::system_error& e) {
                    if (e.code().value() == ECANCELED) {
                        throw;
                    }
                    error = std::current_exception();
                }
            }
            if (error) {
                std::rethrow_exception(error);
            }
        }
    }
}

rawstd::Task<void> ChunkMove::_fill() {
    bool any = false;
    std::vector<rawstd::URI> locations;
    std::optional<rawstd::URI> gone;
    for (const Member& member : _members) {
        locations.push_back(member.location);
        any = any || member.added();
        if (_is_dead(member)) {
            gone = member.location;
        }
    }
    if (!any) {
        co_return;
    }
    // Opened on the members the registers name now: the chunk resyncs the
    // member the add left out, as it does any other, and the other writers
    // of the object duplicate their writes onto it.
    std::unique_ptr<Chunk> chunk = co_await Chunk::create(
        _queue, locations, _plan.object_id, _plan.offset, 0, RawstdUUID{},
        _mds_uri, _plan.source_revision, 0, gone
    );
    std::exception_ptr error;
    try {
        const unsigned int failures_before = chunk->resync_failures();
        unsigned int unreachable = 0;
        for (unsigned int polls = 0;; ++polls) {
            bool filled = true;
            bool reachable = true;
            for (const Member& member : _members) {
                if (member.added() && !chunk->member_in_sync(member.location)) {
                    filled = false;
                    reachable =
                        reachable && chunk->member_reachable(member.location);
                }
            }
            // The members have been changed under the fill: the plan is asked
            // for again.
            if (chunk->superseded()) {
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
            if (filled) {
                break;
            }
            _check_cancelled();
            unreachable = reachable ? 0 : unreachable + 1;
            if (unreachable >= fill_unreachable_polls) {
                RAWSTD_THROW_SYSTEM_ERROR(ETIMEDOUT);
            }
            if (chunk->resync_failures() - failures_before >=
                fill_resync_failures) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            if (polls % fill_renew_polls == fill_renew_polls - 1) {
                co_await _renew();
            }
            co_await _queue.timeout(fill_poll_usec);
        }
    } catch (...) {
        error = std::current_exception();
    }
    co_await chunk->close(!error);
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> ChunkMove::_renew() {
    _renewed = std::chrono::steady_clock::now();
    const mds::OperationState state =
        co_await _mds->plan_renew(_plan.plan_id, _plan.generation);
    if (state != mds::OperationState::RUNNING) {
        RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
    }
}

rawstd::Task<void> ChunkMove::_release() {
    for (Member& member : _members) {
        if (member.leaving() && _is_dead(member)) {
            // Its copy is not asked for: the MDS is told it is gone, so that
            // no run waits for it.
            try {
                co_await _mds->plan_released(_plan.plan_id, member.ost);
            } catch (const std::system_error& e) {
                rawstd_warning(
                    "Release of %s not reported: %s\n",
                    member.location.str().c_str(), strerror(e.code().value())
                );
            }
            continue;
        }
        if (!member.leaving() || !member.slot) {
            continue;
        }
        bool done = false;
        try {
            co_await member.slot->release(
                _plan.object_id, _plan.offset, _plan.plan_id
            );
            done = true;
        } catch (const std::system_error& e) {
            if (e.code().value() == ENOENT) {
                done = true;
            } else {
                rawstd_warning(
                    "Release of %s left for a later run: %s\n",
                    member.location.str().c_str(), strerror(e.code().value())
                );
            }
        }
        if (done) {
            // The move is complete by now: a report that fails leaves the
            // release listed, for a later run to repeat.
            try {
                co_await _mds->plan_released(_plan.plan_id, member.ost);
            } catch (const std::system_error& e) {
                rawstd_warning(
                    "Release of %s not reported: %s\n",
                    member.location.str().c_str(), strerror(e.code().value())
                );
            }
        }
    }
}

rawstd::Task<bool> ChunkMove::_committed() {
    const mds::WireChunkMembership now = co_await _mds->resolve_membership(
        _plan.object_id, _plan.offset, RawstdUUID{}
    );
    co_return same(now.membership.revision.bytes, _plan.settled_revision.bytes);
}

rawstd::Task<void> ChunkMove::run(const RawstdUUID& account) {
    if (_plan.state == mds::PlanState::CLOSED ||
        _plan.state == mds::PlanState::ABORTED) {
        co_return;
    }
    std::exception_ptr error;
    try {
        co_await _open(false);
        if (_ended) {
            // Ended by another run: done only if it was committed.
            if (!co_await _committed()) {
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
            co_await _close();
            co_return;
        }
        if (_plan.state == mds::PlanState::CREATED) {
            _check_cancelled();
            co_await _allocate(account);
            _check_cancelled();
            co_await _copy_versions();
            _check_cancelled();
            // A commit found under way has its members filled already.
            if (!co_await _add()) {
                co_await _fill();
            }
            _check_cancelled();
            // The steps from here are short; a lease that is fresh at the
            // commit keeps another run off the chunk through them.
            co_await _renew();
            _check_cancelled();
            co_await _commit();
            _plan.state =
                co_await _mds->plan_publish(_plan.plan_id, _plan.generation);
        }
        co_await _settle();
        _plan.state =
            co_await _mds->plan_close(_plan.plan_id, _plan.generation);
        co_await _release();
    } catch (...) {
        error = std::current_exception();
    }
    co_await _close();
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<bool> ChunkMove::abort() {
    if (_plan.state != mds::PlanState::CREATED) {
        co_return false;
    }
    bool given_up = false;
    std::exception_ptr error;
    try {
        co_await _open(true);
        if (_ended) {
            const bool committed = co_await _committed();
            co_await _close();
            co_return !committed;
        }
        bool committed = false;
        Proposer proposer(_proposer_id, _members.size());
        Decision decision;
        for (const Member& m : _members) {
            decision.accepting.push_back(m.source);
            decision.source.push_back(m.source);
            decision.in_source.push_back(m.source);
            decision.in_target.push_back(false);
        }
        proposer.set_quorum([&decision](const std::vector<bool>& acked) {
            return majority(decision.source, acked);
        });
        const uint8_t (&abort_revision)[16] = _plan.abort_revision.bytes;
        Transport transport{
            *this, decision, abort_revision,
            [](const Member& m) { return kept_role(m.meta); }
        };
        // Only the plan's owner gives it up.
        transport.fenced = true;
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
                    if (mine &&
                        same(cur.revision, _plan.abort_revision.bytes)) {
                        return std::nullopt;
                    }
                    // The members as they were are given the abort revision
                    // too, also when nothing was decided yet: the MDS publishes
                    // it, and the register has to agree with what it publishes.
                    const bool untouched =
                        cur.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
                        same(cur.revision, _plan.source_revision.bytes);
                    if (!untouched &&
                        (!mine ||
                         !same(cur.revision, _plan.add_revision.bytes))) {
                        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                    }
                    Value v = cur;
                    ++v.epoch;
                    memcpy(v.plan_id, _plan.plan_id.bytes, sizeof(v.plan_id));
                    v.plan_gen = _plan.generation;
                    memcpy(
                        v.revision, _plan.abort_revision.bytes,
                        sizeof(v.revision)
                    );
                    v.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
                    v.target = RawstorObjectVoterSet{};
                    v.resync_owner = 0;
                    return v;
                }
            );
        } catch (const Committed&) {
            committed = true;
        }
        if (committed) {
            co_await _commit();
            _plan.state =
                co_await _mds->plan_publish(_plan.plan_id, _plan.generation);
            co_await _settle();
            _plan.state =
                co_await _mds->plan_close(_plan.plan_id, _plan.generation);
            co_await _release();
        } else {
            _plan.state =
                co_await _mds->plan_abort(_plan.plan_id, _plan.generation);
            for (Member& member : _members) {
                if (!member.added() || !member.slot) {
                    continue;
                }
                bool done = false;
                try {
                    co_await member.slot->release(
                        _plan.object_id, _plan.offset, _plan.plan_id
                    );
                    done = true;
                } catch (const std::system_error& e) {
                    done = e.code().value() == ENOENT;
                }
                if (done) {
                    co_await _mds->plan_released(_plan.plan_id, member.ost);
                }
            }
            given_up = true;
        }
    } catch (...) {
        error = std::current_exception();
    }
    co_await _close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return given_up;
}

} // namespace rawstor
