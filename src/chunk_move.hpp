#ifndef RAWSTOR_CHUNK_MOVE_HPP
#define RAWSTOR_CHUNK_MOVE_HPP

#include "mds_plan.hpp"
#include "slot.hpp"

#include <rawio/queue.hpp>

#include <rawstd/caspaxos.hpp>
#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include <cstdint>

namespace rawstor {

/*
 * One chunk's plan, carried out by this process: the steps of
 * docs/migration.md, "The change as register decisions". The plan is what
 * OBJ_PLAN_CREATE (or CLAIM) answered with; the records of its revisions are
 * read from the MDS and the decisions are made on the registers of the
 * members they name, through the members' own slots.
 *
 * Every step finds out from the register where the plan stands and does only
 * what is left, so a run that was killed is finished by a later one.
 */
class ChunkMove final {
public:
    // The locations of the plan's layout, in the order of its records: the
    // data members first. Source members are the voters before the change,
    // target members the voters after it.
    struct Member {
        rawstd::URI location;
        RawstdUUID ost;
        RawstorMemberRole role;
        bool source;
        bool target;
        std::unique_ptr<Slot> slot;
        // The record the member last answered with.
        RawstorObjectMeta meta;

        bool added() const noexcept { return target && !source; }
        bool leaving() const noexcept { return source && !target; }
    };

private:
    using Value = RawstorObjectConfig;
    using Proposer = rawstd::caspaxos::Proposer<Value>;

    // Who takes part in a decision and how it counts.
    struct Decision {
        std::vector<bool> accepting;
        // The voters the decision needs a majority of; empty: not needed.
        std::vector<bool> source;
        std::vector<bool> target;
        // The members that take the value only after every member of
        // `first` has accepted it.
        std::vector<bool> first;
        std::vector<RawstorObjectMemberRole> roles;
        // The sets the decision's value names, and which of them each member
        // belongs to as the value records it.
        std::vector<bool> in_source;
        std::vector<bool> in_target;
    };

    struct Transport;

    rawio::Queue& _queue;
    rawstd::URI _mds_uri;
    // When the plan's lease was last extended.
    std::chrono::steady_clock::time_point _renewed;
    mds::Plan _plan;
    uint64_t _proposer_id;
    std::unique_ptr<Slot> _mds;
    // The records of the plan are retired: it is over.
    bool _ended = false;
    std::vector<Member> _members;

    std::function<bool()> _cancelled;
    // The topology id of a location that will not answer, nil for none: its
    // member is never connected to, never a source, and not released.
    RawstdUUID _dead;

    bool _is_dead(const Member& member) const noexcept;

    // ECANCELED once a cancellation was asked for.
    void _check_cancelled() const;

    rawstd::Task<void> _open(bool giving_up);
    // Whether the chunk's published members are the ones the plan was to give
    // it.
    rawstd::Task<bool> _committed();
    rawstd::Task<void> _close();
    rawstd::Task<void> _allocate(const RawstdUUID& account);
    // Releases the copy a plan the MDS has ended left on `member`; false when
    // the copy is not listed as one.
    rawstd::Task<bool>
    _release_leftover(Member& member, const uint8_t (&held_plan)[16]);
    // Gives every data member the plan adds the versions of the chunk, the
    // oldest first: each is written over the member's blank copy and taken as
    // a version of it. Before the add: the member takes no live writes yet.
    rawstd::Task<void> _copy_versions();
    // Copies the version `version_id` from the copy at `from` to `member`.
    rawstd::Task<void> _copy_version(
        const Member& member, const rawstd::URI& from,
        const RawstdUUID& version_id, uint64_t size
    );
    rawstd::Task<void> _fill();

    Decision _decision_add() const;
    Decision _decision_joint() const;
    Decision _decision_settle() const;

    // Whether the plan's commit was found under way: nothing is decided then,
    // and _commit() is what carries it on.
    rawstd::Task<bool> _add();
    rawstd::Task<void> _commit();
    rawstd::Task<void> _settle();
    rawstd::Task<void> _release();

    // Extends the lease; ECANCELED if the operation is no longer running.
    rawstd::Task<void> _renew();

public:
    // `mds` is the mds:// location the plan is made on.
    // `cancelled`, if given, is asked before every step that precedes the
    // commit and while the fill waits: once it says yes, run() stops with
    // ECANCELED and nothing is left to undo but what abort() undoes.
    // `dead`, if not nil, names a location of the topology that is gone for
    // good: the plan leaves its member out without asking it, never takes data
    // from it and does not release its copy, which the MDS is told is gone.
    // The commit still needs a majority of the members the chunk had, so a
    // chunk whose survivors are not one fails with ENOTCONN.
    ChunkMove(
        rawio::Queue& queue, const rawstd::URI& mds, const mds::Plan& plan,
        std::function<bool()> cancelled = nullptr,
        const RawstdUUID& dead = RawstdUUID{}
    );
    ChunkMove(const ChunkMove&) = delete;
    ChunkMove& operator=(const ChunkMove&) = delete;

    // Carries the plan to its end: add, fill, commit, publish, settle, close,
    // release. A plan that has ended answers nothing more than its releases.
    // The copies it makes are `account`'s, the owner the MDS names for the
    // object: the members' records may not have caught up with a transfer.
    rawstd::Task<void> run(const RawstdUUID& account);

    // Gives the plan up before its commit: the added members are dropped and
    // their copies released. A commit found decided in a majority is
    // completed instead, and the plan finishes as run() would; the result
    // says which happened (true: the plan was given up).
    rawstd::Task<bool> abort();
};

} // namespace rawstor

#endif
