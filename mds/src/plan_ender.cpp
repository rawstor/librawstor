#include <mds/plan_ender.hpp>

#include "mds_plan.hpp"
#include "plan_change.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>

#include <algorithm>
#include <optional>
#include <system_error>
#include <utility>
#include <vector>

#include <cerrno>
#include <cstring>

namespace {

// How often the loop looks around: at its plans' answers, and at the stop.
constexpr unsigned int answer_poll_usec = 10 * 1000;
constexpr unsigned int idle_poll_usec = 100 * 1000;

std::string key_of(const RawstdUUID& id) {
    return std::string(
        reinterpret_cast<const char*>(id.bytes), sizeof(id.bytes)
    );
}

// A request posted for an OST, withdrawn however the wait for its answer ends.
class PostedBallot {
private:
    rawstor::mdsserver::BallotBox& _box;
    const uint64_t _request;

public:
    PostedBallot(
        rawstor::mdsserver::BallotBox& box, const RawstdUUID& ost,
        const rawstor::OstBallot& ballot
    ) :
        _box(box),
        _request(box.post(ost, ballot)) {}
    PostedBallot(const PostedBallot&) = delete;
    PostedBallot& operator=(const PostedBallot&) = delete;
    ~PostedBallot() { _box.withdraw(_request); }

    std::optional<rawstor::OstVote> collect() { return _box.collect(_request); }
};

} // namespace

namespace rawstor {
namespace mdsserver {

/*
 * The members of one plan: the witness the MDS hosts is asked at once, any
 * other member through the OST that holds it, which has three heartbeat
 * intervals to come for the request and answer it.
 */
class PlanEnder::Acceptors final : public PlanAcceptors {
private:
    PlanEnder& _ender;
    const Plan& _plan;
    const std::vector<RawstdUUID> _osts;

    rawstd::Task<bool>
    _ask(size_t index, OstBallot ballot, RawstorObjectMeta& meta) {
        const RawstdUUID ost = _osts[index];
        if (rawstd_uuid_is_nil(&ost)) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        ObjectStore& store = _ender._store;
        if (store.local_witness(ost)) {
            bool ok = false;
            meta = ballot.cmd == RAWSTOR_CMD_SYNC_PREPARE
                       ? store.sync_prepare(
                             _plan.object, _plan.offset, ballot.ballot, ok
                         )
                       : store.sync_accept(
                             _plan.object, _plan.offset, ballot.ballot,
                             ballot.next, ballot.config, ok
                         );
            co_return ok;
        }
        ballot.plan_id = _plan.plan_id;
        ballot.id = _plan.object;
        ballot.offset = _plan.offset;

        const std::chrono::milliseconds patience(
            uint64_t{store.opts().heartbeat_interval} * 3
        );
        const std::chrono::milliseconds renew_every(
            store.opts().plan_lease / 3
        );
        const auto deadline = std::chrono::steady_clock::now() + patience;
        auto renewed = std::chrono::steady_clock::now();
        store.plan_renew(_plan.plan_id, _plan.generation);
        PostedBallot posted(store.ballots(), ost, ballot);
        std::optional<OstVote> vote;
        while (!(vote = posted.collect())) {
            const auto now = std::chrono::steady_clock::now();
            if (_ender._stop || now >= deadline) {
                RAWSTD_THROW_SYSTEM_ERROR(_ender._stop ? ECANCELED : ENOTCONN);
            }
            if (now - renewed >= renew_every) {
                renewed = now;
                store.plan_renew(_plan.plan_id, _plan.generation);
            }
            co_await _ender._queue->timeout(answer_poll_usec);
        }
        if (vote->error != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(vote->error);
        }
        meta = vote->meta;
        co_return vote->ok;
    }

public:
    Acceptors(
        PlanEnder& ender, const Plan& plan, std::vector<RawstdUUID> osts
    ) :
        _ender(ender),
        _plan(plan),
        _osts(std::move(osts)) {}

    rawstd::Task<bool> prepare(
        size_t index, const RawstorObjectBallot& ballot, RawstorObjectMeta& meta
    ) override {
        OstBallot request;
        request.cmd = RAWSTOR_CMD_SYNC_PREPARE;
        request.ballot = ballot;
        co_return co_await _ask(index, request, meta);
    }

    rawstd::Task<bool> accept(
        size_t index, const RawstorObjectBallot& ballot,
        const RawstorObjectBallot& next, const RawstorObjectConfig& config,
        RawstorObjectMeta& meta
    ) override {
        OstBallot request;
        request.cmd = RAWSTOR_CMD_SYNC_ACCEPT;
        request.ballot = ballot;
        request.next = next;
        request.config = config;
        co_return co_await _ask(index, request, meta);
    }

    rawstd::Task<void> fence() override {
        _ender._store.plan_renew(_plan.plan_id, _plan.generation);
        co_return;
    }
};

PlanEnder::PlanEnder(ObjectStore& store) :
    _store(store),
    _queue(rawio::Queue::create(64)) {
    if (rawstd_uuid7_init(&_id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

PlanEnder::~PlanEnder() = default;

rawstd::Task<void> PlanEnder::_decide(const Plan& plan) {
    const MembershipRecord add =
        _store.membership(plan.object, plan.offset, plan.add);
    const MembershipRecord joint =
        _store.membership(plan.object, plan.offset, plan.joint);
    const size_t size = add.slots.size();
    if (size == 0 || joint.slots.size() != size ||
        add.membership.slots.size() != size ||
        joint.membership.slots.size() != size) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    std::vector<PlanMember> members(size);
    std::vector<PlanMember*> pointers;
    std::vector<RawstdUUID> osts;
    for (size_t i = 0; i < size; ++i) {
        members[i] = PlanMember{
            add.membership.slots[i].member_role, add.membership.slots[i].voter,
            joint.membership.slots[i].voter, RawstorObjectMeta{}
        };
        pointers.push_back(&members[i]);
        osts.push_back(add.slots[i].ost_id);
    }

    mds::Plan wanted;
    wanted.plan_id = plan.plan_id;
    wanted.object_id = plan.object;
    wanted.offset = plan.offset;
    wanted.generation = plan.generation;
    wanted.source_revision = plan.source;
    wanted.add_revision = plan.add;
    wanted.joint_revision = plan.joint;
    wanted.settled_revision = plan.settled;
    wanted.abort_revision = plan.abort;

    Acceptors acceptors(*this, plan, std::move(osts));
    PlanChange change(*_queue, wanted, std::move(pointers), acceptors);
    auto key = [] {
        RawstdUUID ret;
        if (rawstd_uuid7_init(&ret) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        return ret;
    };
    if (plan.state == PlanState::created) {
        if (!co_await change.give_up()) {
            _store.plan_abort(key(), plan.plan_id, plan.generation);
            co_return;
        }
        co_await change.commit();
        _store.plan_publish(key(), plan.plan_id, plan.generation);
    }
    co_await change.settle();
    _store.plan_close(key(), plan.plan_id, plan.generation);
}

rawstd::DetachedTask PlanEnder::_end(RawstdUUID plan_id) {
    const std::string key = key_of(plan_id);
    RawstdUUIDString name;
    rawstd_uuid_to_string(&plan_id, &name);
    std::optional<Plan> plan;
    try {
        plan = _store.take_plan(plan_id, _id);
        if (plan) {
            rawstd_info("Ending the plan %s its run has left\n", name);
            co_await _decide(*plan);
            _store.finish_taken(plan->object, _id);
            _not_before.erase(key);
        }
    } catch (const std::exception& e) {
        if (!_stop) {
            rawstd_warning("Plan %s could not be ended: %s\n", name, e.what());
        }
        _not_before[key] = std::chrono::steady_clock::now() +
                           std::chrono::milliseconds(_store.opts().plan_lease);
        if (plan) {
            try {
                _store.leave_plan(*plan, _id);
            } catch (const std::exception& left) {
                rawstd_warning("Plan %s: %s\n", name, left.what());
            }
        }
    }
    _active.erase(key);
}

void PlanEnder::_scan() {
    const auto now = std::chrono::steady_clock::now();
    for (const Plan& plan : _store.abandoned_plans(_id)) {
        const std::string key = key_of(plan.plan_id);
        auto wait = _not_before.find(key);
        if ((wait != _not_before.end() && now < wait->second) ||
            !_active.insert(key).second) {
            continue;
        }
        _end(plan.plan_id);
    }
}

rawstd::Task<void> PlanEnder::_run() {
    auto next_scan = std::chrono::steady_clock::now();
    // The plans under way are waited for: each sees the stop.
    while (!_stop || !_active.empty()) {
        if (!_stop && std::chrono::steady_clock::now() >= next_scan) {
            try {
                _scan();
            } catch (const std::exception& e) {
                rawstd_warning("Looking for abandoned plans: %s\n", e.what());
            }
            next_scan =
                std::chrono::steady_clock::now() +
                std::chrono::milliseconds(_store.opts().heartbeat_interval);
        }
        co_await _queue->timeout(
            _active.empty() ? idle_poll_usec : answer_poll_usec
        );
        rawstd::DetachedTask::rethrow_if_pending();
    }
}

void PlanEnder::loop() {
    rawstd::Task<void> run = _run();
    while (!run.done()) {
        try {
            _queue->wait();
        } catch (const std::system_error& e) {
            if (e.code().value() != EINTR) {
                throw;
            }
        }
    }
    run.get();
}

} // namespace mdsserver
} // namespace rawstor
