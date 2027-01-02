#ifndef RAWSTOR_PLAN_CHANGE_HPP
#define RAWSTOR_PLAN_CHANGE_HPP

#include "mds_plan.hpp"

#include <rawio/queue.hpp>

#include <rawstd/caspaxos.hpp>
#include <rawstd/coro.hpp>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <functional>
#include <system_error>
#include <vector>

#include <cerrno>
#include <cstddef>
#include <cstdint>

namespace rawstor {

// A member of a plan's layout, in the order of its records. Source members are
// the voters before the change, target members the voters after it.
struct PlanMember {
    RawstorMemberRole role;
    bool source;
    bool target;
    // The record the member last answered with.
    RawstorObjectMeta meta;

    bool added() const noexcept { return target && !source; }
    bool leaving() const noexcept { return source && !target; }
};

/*
 * How the register requests of a plan reach its members, by their index in the
 * plan's layout. A member that cannot be asked fails with a system_error.
 */
class PlanAcceptors {
public:
    virtual ~PlanAcceptors() = default;

    virtual rawstd::Task<bool> prepare(
        size_t index, const RawstorObjectBallot& ballot, RawstorObjectMeta& meta
    ) = 0;

    virtual rawstd::Task<bool> accept(
        size_t index, const RawstorObjectBallot& ballot,
        const RawstorObjectBallot& next, const RawstorObjectConfig& config,
        RawstorObjectMeta& meta
    ) = 0;

    // Fails unless the plan is still the proposer's.
    virtual rawstd::Task<void> fence() = 0;
};

/*
 * The register decisions of one plan (docs/migration.md, "The change as
 * register decisions"): made by the executor of the plan, and by the MDS that
 * ends a plan its executor has left (docs/migration.md, "Plans the MDS
 * ends"). Each decision finds out from the register where the plan stands, so
 * it may be made again. ESTALE when another plan, or a later owner of this
 * one, has decided since.
 */
class PlanChange final {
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
        // The sets the decision's value names, and which of them each member
        // belongs to as the value records it.
        std::vector<bool> in_source;
        std::vector<bool> in_target;
    };

    struct Transport;

    rawio::Queue& _queue;
    const mds::Plan& _plan;
    const std::vector<PlanMember*> _members;
    PlanAcceptors& _acceptors;
    const uint64_t _proposer_id;

    Decision _decision_add() const;
    Decision _decision_joint() const;
    Decision _decision_settle() const;

public:
    // The register contains this plan's abort: complete it before retrying.
    struct Aborted final : std::system_error {
        Aborted() : std::system_error(ESTALE, std::system_category()) {}
    };

    // `plan`, `members` and `acceptors` must outlive this.
    PlanChange(
        rawio::Queue& queue, const mds::Plan& plan,
        std::vector<PlanMember*> members, PlanAcceptors& acceptors
    );
    PlanChange(const PlanChange&) = delete;
    PlanChange& operator=(const PlanChange&) = delete;

    // Brings the added members in as non-voters. True when the plan's commit
    // was found under way: nothing is decided then, and commit() is what
    // carries it on. Throws Aborted when this plan's abort is found instead.
    rawstd::Task<bool> add();

    // Makes the target members the voters. EAGAIN while an added member has
    // missed a write since its fill.
    rawstd::Task<void> commit();

    // Leaves the target members alone in the chunk.
    rawstd::Task<void> settle();

    // Drops the added members. True when the plan's commit was found under
    // way instead: nothing is decided then.
    rawstd::Task<bool> give_up();
};

} // namespace rawstor

#endif // RAWSTOR_PLAN_CHANGE_HPP
