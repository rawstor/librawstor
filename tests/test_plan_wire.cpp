// The operations on an object and the plans of its chunks on the wire of
// rawstor-mds (include/rawstor/protocol.h), against a real server.

#include "chunk.hpp"
#include "chunk_move.hpp"
#include "mds_backend.hpp"
#include "object.hpp"
#include "object_env.hpp"
#include "opts.h"
#include "plan_change.hpp"
#include "ports.hpp"
#include "rawio_sync.hpp"
#include "slot.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <ost/registrar.hpp>
#include <ost/server.hpp>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/pipe.hpp>
#include <rawstd/uuid.h>

#include <gtest/gtest.h>
#include <sqlite3.h>

#include <arpa/inet.h>
#ifdef RAWSTD_ON_LINUX
#include <sys/inotify.h>
#endif
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <cerrno>
#include <cstdint>
#include <cstring>

namespace {

const uint64_t chunk_size = 1 << 22;

struct Response {
    int32_t res;
    std::vector<unsigned char> data;

    template <typename T>
    T as() const {
        T ret{};
        EXPECT_EQ(data.size(), sizeof(ret));
        memcpy(&ret, data.data(), std::min(data.size(), sizeof(ret)));
        return ret;
    }
};

template <typename T>
T run(rawio::Queue& queue, rawstd::Task<T> task);

// The register transport uses the same acceptor rules as a stored copy.
class PlanRegister : public rawstor::PlanAcceptors {
public:
    std::vector<RawstorObjectMeta> records;
    bool interrupt_commit = false;
    bool miss_commit = false;
    bool interrupt_settle = false;
    bool first_unavailable = false;
    bool first_accept_unavailable = false;
    bool first_lost_on_accept = false;
    rawio::Queue* second_accept_delay = nullptr;

    explicit PlanRegister(size_t size) : records(size) {}

    rawstd::Task<bool> prepare(
        size_t index, const RawstorObjectBallot& ballot, RawstorObjectMeta& meta
    ) override {
        if (first_unavailable && index == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        auto& record = records.at(index);
        rawstd::caspaxos::Acceptor<RawstorObjectConfig> acceptor(
            {record.promised.counter, record.promised.proposer},
            {record.accepted.counter, record.accepted.proposer}, record.config
        );
        const bool ok = acceptor.prepare({ballot.counter, ballot.proposer});
        record.promised = {
            acceptor.promised().counter, acceptor.promised().proposer
        };
        meta = record;
        co_return ok;
    }

    rawstd::Task<bool> accept(
        size_t index, const RawstorObjectBallot& ballot,
        const RawstorObjectBallot& next, const RawstorObjectConfig& config,
        RawstorObjectMeta& meta
    ) override {
        if (second_accept_delay && index == 1) {
            co_await second_accept_delay->timeout(1000);
        }
        if ((config.phase == RAWSTOR_OBJECT_PHASE_JOINT &&
             ((interrupt_commit && index != 3) ||
              (miss_commit && index == 1))) ||
            (interrupt_settle && config.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
             index != 3) ||
            ((first_unavailable || first_accept_unavailable) && index == 0)) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        auto& record = records.at(index);
        if (first_lost_on_accept && index == 0) {
            record.state = RAWSTOR_OBJECT_SYNC_STATE_LOST;
        }
        rawstd::caspaxos::Acceptor<RawstorObjectConfig> acceptor(
            {record.promised.counter, record.promised.proposer},
            {record.accepted.counter, record.accepted.proposer}, record.config
        );
        const bool ok = acceptor.accept(
            {ballot.counter, ballot.proposer}, config,
            {next.counter, next.proposer}
        );
        record.promised = {
            acceptor.promised().counter, acceptor.promised().proposer
        };
        record.accepted = {
            acceptor.accepted().counter, acceptor.accepted().proposer
        };
        record.config = acceptor.value();
        meta = record;
        co_return ok;
    }

    rawstd::Task<void> fence() override { co_return; }
};

class PlanChangeTest : public ::testing::TestWithParam<bool> {};

TEST_P(PlanChangeTest, a_copy_from_an_older_sync_set_stays_excluded) {
    auto queue = rawio::Queue::create(16);
    rawstor::mds::Plan plan{};
    plan.source_revision.bytes[0] = 1;
    plan.add_revision.bytes[0] = 2;
    plan.joint_revision.bytes[0] = 3;
    plan.plan_id.bytes[0] = 4;
    plan.abort_revision.bytes[0] = 5;
    plan.generation = 1;
    const bool abort = GetParam();

    // Source data, a stale data mirror, the witness, and a blank joiner.
    std::vector<rawstor::PlanMember> members(4);
    std::vector<rawstor::PlanMember*> pointers;
    PlanRegister transport(members.size());
    for (size_t i = 0; i < members.size(); ++i) {
        members[i].source = i < 3;
        members[i].target = i != 0;
        members[i].role = i == 2 ? RAWSTOR_MEMBER_WITNESS : RAWSTOR_MEMBER_DATA;
        pointers.push_back(&members[i]);
        auto& record = transport.records[i];
        record.config.epoch = 4;
        record.config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        record.config.sync_history[0] = 20;
        record.config.sync_history[1] = 10;
        memcpy(record.config.revision, plan.source_revision.bytes, 16);
        memcpy(record.config.source.revision, plan.source_revision.bytes, 16);
        record.config.source.data = 2;
        record.config.source.witnesses = 1;
        record.config.source.member = i < 3;
        record.accepted = {4, 1};
        record.promised = {4, 1};
    }
    auto& stale = transport.records[1].config;
    stale.epoch = 1;
    stale.sync_history[0] = 10;
    stale.sync_history[1] = 0;
    transport.records[1].accepted = {1, 1};
    transport.records[1].promised = {1, 1};
    transport.records[1].state = RAWSTOR_OBJECT_SYNC_STATE_LOST;
    transport.records[3] = {};
    if (abort) {
        for (size_t i = 0; i < 3; ++i) {
            auto& config = transport.records[i].config;
            config.phase = RAWSTOR_OBJECT_PHASE_ADD;
            memcpy(config.revision, plan.add_revision.bytes, 16);
            memcpy(config.plan_id, plan.plan_id.bytes, 16);
            config.plan_gen = plan.generation;
        }
    }

    rawstor::PlanChange change(*queue, plan, pointers, transport);
    EXPECT_FALSE(run(*queue, abort ? change.give_up() : change.add()));
    EXPECT_EQ(transport.records[0].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(transport.records[1].config.role, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    EXPECT_EQ(transport.records[2].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    if (!abort) {
        EXPECT_EQ(
            transport.records[3].config.role, RAWSTOR_OBJECT_MEMBER_EXCLUDED
        );
    }
    for (size_t i = 0; i < (abort ? 3u : 4u); ++i) {
        const auto& record = transport.records[i];
        EXPECT_EQ(record.config.sync_history[0], 20u);
        EXPECT_EQ(
            record.config.phase,
            abort ? RAWSTOR_OBJECT_PHASE_SETTLED : RAWSTOR_OBJECT_PHASE_ADD
        );
    }
}

INSTANTIATE_TEST_SUITE_P(Decisions, PlanChangeTest, ::testing::Bool());

TEST(PlanAddTest, only_its_own_aborted_generation_requests_cleanup) {
    enum class Record { own_abort, newer_owner, another_plan };
    for (Record record :
         {Record::own_abort, Record::newer_owner, Record::another_plan}) {
        SCOPED_TRACE(static_cast<int>(record));
        auto queue = rawio::Queue::create(16);
        rawstor::mds::Plan plan{};
        plan.source_revision.bytes[0] = 1;
        plan.add_revision.bytes[0] = 2;
        plan.abort_revision.bytes[0] = 3;
        plan.plan_id.bytes[0] = 4;
        plan.generation = 1;
        rawstor::PlanMember member{};
        member.role = RAWSTOR_MEMBER_DATA;
        member.source = member.target = true;
        PlanRegister transport(1);
        auto& held = transport.records.front();
        held.accepted = held.promised = {2, 1};
        held.config.epoch = 2;
        held.config.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
        held.config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        memcpy(held.config.revision, plan.abort_revision.bytes, 16);
        memcpy(held.config.plan_id, plan.plan_id.bytes, 16);
        held.config.plan_gen =
            plan.generation + (record == Record::newer_owner);
        if (record == Record::another_plan) {
            held.config.plan_id[0] = 5;
        }
        rawstor::PlanChange change(*queue, plan, {&member}, transport);
        try {
            run(*queue, change.add());
            FAIL() << "an aborted register value was accepted as an add";
        } catch (const rawstor::PlanChange::Aborted& error) {
            EXPECT_EQ(record, Record::own_abort);
            EXPECT_EQ(error.code().value(), ESTALE);
        } catch (const std::system_error& error) {
            EXPECT_NE(record, Record::own_abort);
            EXPECT_EQ(error.code().value(), ESTALE);
        }
        EXPECT_EQ(held.accepted.counter, 2u);
    }
}

class PlanAbortRecoveryTest
    : public ::testing::TestWithParam<RawstorObjectMemberRole> {};

TEST_P(PlanAbortRecoveryTest, an_abort_keeps_the_only_trusted_added_copy) {
    auto queue = rawio::Queue::create(16);
    rawstor::mds::Plan plan{};
    plan.source_revision.bytes[0] = 1;
    plan.add_revision.bytes[0] = 2;
    plan.plan_id.bytes[0] = 3;
    plan.abort_revision.bytes[0] = 4;
    plan.joint_revision.bytes[0] = 5;
    plan.generation = 1;

    // Two source data members, their witness, and the filled destination.
    std::vector<rawstor::PlanMember> members(4);
    std::vector<rawstor::PlanMember*> pointers;
    PlanRegister transport(members.size());
    for (size_t i = 0; i < members.size(); ++i) {
        members[i].source = i < 3;
        members[i].target = i != 0;
        members[i].role = i == 2 ? RAWSTOR_MEMBER_WITNESS : RAWSTOR_MEMBER_DATA;
        pointers.push_back(&members[i]);
        auto& record = transport.records[i];
        record.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
        auto& config = record.config;
        config.epoch = 8;
        config.phase = RAWSTOR_OBJECT_PHASE_ADD;
        config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        config.sync_history[0] = 20;
        config.sync_history[1] = 10;
        memcpy(config.revision, plan.add_revision.bytes, 16);
        memcpy(config.plan_id, plan.plan_id.bytes, 16);
        config.plan_gen = plan.generation;
        memcpy(config.source.revision, plan.source_revision.bytes, 16);
        config.source.data = 2;
        config.source.witnesses = 1;
        config.source.member = members[i].source;
        config.target.revision[0] = 5;
        config.target.data = 2;
        config.target.witnesses = 1;
        config.target.member = members[i].target;
        record.accepted = {8, 1};
        record.promised = {8, 1};
    }
    transport.records[0].config.role = GetParam();
    transport.records[0].state = GetParam() == RAWSTOR_OBJECT_MEMBER_IN_SYNC
                                     ? RAWSTOR_OBJECT_SYNC_STATE_LOST
                                     : RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    transport.records[1].config.role = RAWSTOR_OBJECT_MEMBER_EXCLUDED;

    rawstor::PlanChange abort(*queue, plan, pointers, transport);
    try {
        run(*queue, abort.give_up());
        FAIL() << "an abort discarded the only trusted data member";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EAGAIN);
    }
    for (const auto& record : transport.records) {
        EXPECT_EQ(record.config.phase, RAWSTOR_OBJECT_PHASE_ADD);
        EXPECT_EQ(
            memcmp(record.config.revision, plan.add_revision.bytes, 16), 0
        );
    }

    // A cached trusted role is not enough if that copy cannot prepare.
    transport.records[0].config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    transport.records[0].state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    members[0].meta = transport.records[0];
    transport.first_unavailable = true;
    rawstor::PlanChange unreachable(*queue, plan, pointers, transport);
    try {
        run(*queue, unreachable.give_up());
        FAIL() << "an unreachable source authorized the abort";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EAGAIN);
    }
    transport.first_unavailable = false;

    // Nor may the other voters settle the abort when its data accept fails.
    transport.first_accept_unavailable = true;
    rawstor::PlanChange missed(*queue, plan, pointers, transport);
    try {
        run(*queue, missed.give_up());
        FAIL() << "the abort did not reach its trusted source";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EHOSTUNREACH);
    }
    for (const auto& record : transport.records) {
        EXPECT_EQ(record.config.phase, RAWSTOR_OBJECT_PHASE_ADD);
    }
    transport.first_accept_unavailable = false;

    // Another readable source can authorize the abort if the first one fails.
    const auto before_fallback = transport.records;
    transport.records[1].config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    transport.second_accept_delay = queue.get();
    transport.first_accept_unavailable = true;
    rawstor::PlanChange fallback(*queue, plan, pointers, transport);
    EXPECT_FALSE(run(*queue, fallback.give_up()));
    EXPECT_EQ(transport.records[0].config.phase, RAWSTOR_OBJECT_PHASE_ADD);
    EXPECT_EQ(transport.records[1].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_EQ(transport.records[2].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    transport.first_accept_unavailable = false;
    transport.records = before_fallback;
    transport.records[1].config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    transport.first_lost_on_accept = true;
    rawstor::PlanChange other_source(*queue, plan, pointers, transport);
    EXPECT_FALSE(run(*queue, other_source.give_up()));
    EXPECT_EQ(transport.records[0].state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    EXPECT_EQ(transport.records[1].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_EQ(transport.records[2].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    transport.first_lost_on_accept = false;
    transport.second_accept_delay = nullptr;
    transport.records = before_fallback;

    // A departure can mark the source LOST without changing its ballot after
    // prepare. Its accepted abort alone must not open the other voters' gate.
    transport.first_lost_on_accept = true;
    rawstor::PlanChange lost(*queue, plan, pointers, transport);
    try {
        run(*queue, lost.give_up());
        FAIL() << "a source that became LOST authorized the abort";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EHOSTUNREACH);
    }
    EXPECT_EQ(transport.records[0].state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    EXPECT_EQ(transport.records[0].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    for (size_t i = 1; i < transport.records.size(); ++i) {
        EXPECT_EQ(transport.records[i].config.phase, RAWSTOR_OBJECT_PHASE_ADD);
    }
    transport.first_lost_on_accept = false;
    transport.records[0].state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;

    // Once a source copy is recovered, the destination may be dropped.
    rawstor::PlanChange retry(*queue, plan, pointers, transport);
    EXPECT_FALSE(run(*queue, retry.give_up()));
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_EQ(
            transport.records[i].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED
        );
        EXPECT_EQ(
            memcmp(
                transport.records[i].config.revision, plan.abort_revision.bytes,
                16
            ),
            0
        );
    }

    // Finding the abort revision is not permission to release the destination
    // if recovery has since left the source without readable data.
    transport.records[0].config.role = RAWSTOR_OBJECT_MEMBER_HEALING;
    rawstor::PlanChange partial(*queue, plan, pointers, transport);
    try {
        run(*queue, partial.give_up());
        FAIL() << "an existing abort bypassed the source check";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EAGAIN);
    }
    transport.records[0].config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    rawstor::PlanChange complete(*queue, plan, pointers, transport);
    EXPECT_FALSE(run(*queue, complete.give_up()));

    // An untouched initial source has UNKNOWN roles until its first decision.
    for (size_t i = 0; i < 3; ++i) {
        auto& record = transport.records[i];
        record = {};
        record.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
        auto& config = record.config;
        config.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
        memcpy(config.revision, plan.source_revision.bytes, 16);
        memcpy(config.source.revision, plan.source_revision.bytes, 16);
        config.source.data = 2;
        config.source.witnesses = 1;
        config.source.member = 1;
    }
    rawstor::PlanChange initial(*queue, plan, pointers, transport);
    EXPECT_FALSE(run(*queue, initial.give_up()));
}

INSTANTIATE_TEST_SUITE_P(
    UntrustedSource, PlanAbortRecoveryTest,
    ::testing::Values(
        RAWSTOR_OBJECT_MEMBER_HEALING, RAWSTOR_OBJECT_MEMBER_SYNCING,
        RAWSTOR_OBJECT_MEMBER_EXCLUDED, RAWSTOR_OBJECT_MEMBER_UNKNOWN,
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    )
);

TEST(PlanAbortTest, a_lost_single_source_cannot_authorize_an_abort) {
    auto queue = rawio::Queue::create(16);
    rawstor::mds::Plan plan{};
    plan.source_revision.bytes[0] = 1;
    plan.add_revision.bytes[0] = 2;
    plan.plan_id.bytes[0] = 3;
    plan.abort_revision.bytes[0] = 4;
    plan.generation = 1;
    std::vector<rawstor::PlanMember> members(2);
    std::vector<rawstor::PlanMember*> pointers;
    PlanRegister transport(members.size());
    for (size_t i = 0; i < members.size(); ++i) {
        members[i].source = i == 0;
        members[i].target = i == 1;
        members[i].role = RAWSTOR_MEMBER_DATA;
        pointers.push_back(&members[i]);
        auto& record = transport.records[i];
        record.state = RAWSTOR_OBJECT_SYNC_STATE_DIRTY;
        auto& config = record.config;
        config.epoch = 8;
        config.phase = RAWSTOR_OBJECT_PHASE_ADD;
        config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        config.sync_history[0] = 20;
        memcpy(config.revision, plan.add_revision.bytes, 16);
        memcpy(config.plan_id, plan.plan_id.bytes, 16);
        config.plan_gen = plan.generation;
        memcpy(config.source.revision, plan.source_revision.bytes, 16);
        config.source.data = 1;
        config.source.member = members[i].source;
        config.target.revision[0] = 5;
        config.target.data = 1;
        config.target.member = members[i].target;
        record.accepted = {8, 1};
        record.promised = {8, 1};
    }
    transport.first_lost_on_accept = true;
    rawstor::PlanChange abort(*queue, plan, pointers, transport);
    try {
        run(*queue, abort.give_up());
        FAIL() << "the LOST source alone counted as an abort quorum";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EHOSTUNREACH);
    }
    EXPECT_EQ(transport.records[0].state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    EXPECT_EQ(transport.records[1].config.phase, RAWSTOR_OBJECT_PHASE_ADD);
}

class PlanCommitTest : public ::testing::TestWithParam<bool> {};

TEST_P(PlanCommitTest, recovery_keeps_the_retained_copies_in_sync) {
    auto queue = rawio::Queue::create(16);
    rawstor::mds::Plan plan{};
    plan.add_revision.bytes[0] = 2;
    plan.joint_revision.bytes[0] = 3;
    plan.settled_revision.bytes[0] = 4;
    plan.plan_id.bytes[0] = 5;
    plan.generation = 1;
    std::vector<rawstor::PlanMember> members(4);
    std::vector<rawstor::PlanMember*> pointers;
    PlanRegister transport(members.size());
    for (size_t i = 0; i < members.size(); ++i) {
        members[i].source = i < 3;
        members[i].target = i != 2;
        members[i].role = i == 2 ? RAWSTOR_MEMBER_WITNESS : RAWSTOR_MEMBER_DATA;
        pointers.push_back(&members[i]);
        auto& record = transport.records[i];
        auto& config = record.config;
        config.epoch = 4;
        config.phase = RAWSTOR_OBJECT_PHASE_ADD;
        config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        config.sync_history[0] = 20;
        config.sync_history[1] = 10;
        memcpy(config.revision, plan.add_revision.bytes, 16);
        memcpy(config.plan_id, plan.plan_id.bytes, 16);
        config.plan_gen = plan.generation;
        config.source.data = 2;
        config.source.witnesses = 1;
        config.source.member = members[i].source;
        config.target.data = 3;
        config.target.member = members[i].target;
        memcpy(config.target.revision, plan.joint_revision.bytes, 16);
        record.accepted = {4, 1};
        record.promised = {4, 1};
    }
    const bool partial_settle = GetParam();
    transport.interrupt_commit = !partial_settle;
    transport.miss_commit = partial_settle;
    {
        rawstor::PlanChange change(*queue, plan, pointers, transport);
        if (partial_settle) {
            run(*queue, change.commit());
            transport.interrupt_settle = true;
            EXPECT_THROW(run(*queue, change.settle()), std::system_error);
        } else {
            EXPECT_THROW(run(*queue, change.commit()), std::system_error);
        }
    }
    ASSERT_EQ(
        transport.records[3].config.phase, partial_settle
                                               ? RAWSTOR_OBJECT_PHASE_SETTLED
                                               : RAWSTOR_OBJECT_PHASE_JOINT
    );
    ASSERT_NE(transport.records[3].config.sync_history[0], 20u);
    ASSERT_EQ(transport.records[1].config.phase, RAWSTOR_OBJECT_PHASE_ADD);
    transport.interrupt_commit = false;
    transport.miss_commit = false;
    transport.interrupt_settle = false;
    transport.first_unavailable = partial_settle;
    rawstor::PlanChange retry(*queue, plan, pointers, transport);
    if (partial_settle) {
        run(*queue, retry.settle());
    } else {
        EXPECT_TRUE(run(*queue, retry.add()));
        run(*queue, retry.commit());
        run(*queue, retry.settle());
    }
    for (size_t i : {0u, 1u, 3u}) {
        if (partial_settle && i == 0) {
            continue;
        }
        EXPECT_EQ(
            transport.records[i].config.phase, RAWSTOR_OBJECT_PHASE_SETTLED
        );
        EXPECT_EQ(
            transport.records[i].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC
        );
        EXPECT_EQ(
            transport.records[i].config.sync_history[0],
            transport.records[3].config.sync_history[0]
        );
    }
}

INSTANTIATE_TEST_SUITE_P(Interrupted, PlanCommitTest, ::testing::Bool());

// One control connection to the MDS, one request at a time.
class Connection {
private:
    int _fd;

    void _send(const void* buf, size_t size) {
        if (send(_fd, buf, size, 0) != static_cast<ssize_t>(size)) {
            RAWSTD_THROW_ERRNO();
        }
    }

    void _recv(void* buf, size_t size) {
        if (recv(_fd, buf, size, MSG_WAITALL) != static_cast<ssize_t>(size)) {
            RAWSTD_THROW_SYSTEM_ERROR(EPIPE);
        }
    }

public:
    explicit Connection(unsigned int port) :
        _fd(socket(AF_INET, SOCK_STREAM, 0)) {
        if (_fd == -1) {
            RAWSTD_THROW_ERRNO();
        }
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(rawstor::tests::port(port));
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(
                _fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)
            ) == -1) {
            RAWSTD_THROW_ERRNO();
        }
        RawstorFrameHandshakePayload handshake{};
        EXPECT_GE(request(RAWSTOR_CMD_HANDSHAKE, handshake).res, 0);
    }

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    ~Connection() { close(_fd); }

    template <typename Payload>
    Response request(RawstorCommandType cmd, const Payload& payload) {
        RawstorFrameHead head{.magic = RAWSTOR_MAGIC, .cmd = cmd, .cid = 0};
        _send(&head, sizeof(head));
        _send(&payload, sizeof(payload));
        RawstorFrameResponse response;
        _recv(&response, sizeof(response));
        Response ret{.res = response.body.res, .data = {}};
        if (ret.res > 0) {
            ret.data.resize(ret.res);
            _recv(ret.data.data(), ret.data.size());
        }
        return ret;
    }
};

RawstdUUID make_id() {
    RawstdUUID id;
    if (rawstd_uuid7_init(&id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    return id;
}

void copy(const RawstdUUID& id, uint8_t (&out)[16]) {
    memcpy(out, id.bytes, sizeof(out));
}

RawstorFrameObjOpPayload
op(const uint8_t (&id)[16], const RawstdUUID& argument = {}, uint64_t val = 0) {
    RawstorFrameObjOpPayload ret{};
    memcpy(ret.id, id, sizeof(ret.id));
    copy(make_id(), ret.idempotency_key);
    copy(argument, ret.version_id);
    ret.val = val;
    return ret;
}

template <typename T>
T run(rawio::Queue& queue, rawstd::Task<T> task) {
    while (!task.done()) {
        queue.wait();
    }
    return task.get();
}

void write(
    rawio::Queue& queue, const std::string& target, const std::string& data,
    int flags = 0
) {
    rawstor::Target t(rawstd::URI::uriv(target.c_str()));
    auto object = run(queue, t.open(queue, flags));
    EXPECT_EQ(
        run(queue, object->pwrite(data.data(), data.size(), 0, true)),
        data.size()
    );
    run(queue, object->close());
}

// `flags` besides RAWSTOR_READONLY: one copy of a mirrored chunk is read on its
// own only under RAWSTOR_FORCE.
std::string
read(rawio::Queue& queue, const std::string& target, int flags = 0) {
    rawstor::Target t(rawstd::URI::uriv(target.c_str()));
    auto object = run(queue, t.open(queue, RAWSTOR_READONLY | flags));
    std::string ret(6, '\0');
    EXPECT_EQ(run(queue, object->pread(ret.data(), ret.size(), 0)), ret.size());
    run(queue, object->close());
    return ret;
}

// `target` names the version to make.
ssize_t create_version(rawio::Queue& queue, const std::string& target) {
    char buf[4096];
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_create_version(
            &queue, target.c_str(), nullptr, buf, sizeof(buf), cb, data
        );
    });
}

// A one-chunk object with one copy, on the OST `from`, and a second OST `to`
// its copy can move to.
class PlanWireTest : public ::testing::Test {
protected:
    rawstor::tests::ObjectEnv _env;
    Connection _mds;
    uint8_t _id[16];
    RawstdUUID _from{};
    RawstdUUID _to;

    // An OST no server answers for, in a failure domain of its own.
    static rawstor::mdsserver::TopologyOST
    absent_ost(const char* id, const char* host, unsigned int port) {
        rawstor::mdsserver::TopologyOST ost{};
        if (rawstd_uuid_from_string(&ost.id, id) < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        ost.location = "ost://127.0.0.1:" + std::to_string(port);
        ost.weight = 100;
        ost.path[0] = "dc1";
        ost.path[1] = "row1";
        ost.path[2] = "rack1";
        ost.path[3] = host;
        return ost;
    }

    static rawstor::mdsserver::TopologyOST second_ost() {
        return absent_ost("018f4e2a-0000-7000-8000-000000000002", "host2", 1);
    }

    PlanWireTest() :
        _env(
            8990, 8991,
            {second_ost(),
             absent_ost("018f4e2a-0000-7000-8000-000000000003", "host3", 2)}
        ),
        _mds(8990),
        _to(second_ost().id) {
        copy(make_id(), _id);

        RawstorFrameObjCreatePayload create{};
        memcpy(create.id, _id, sizeof(create.id));
        copy(make_id(), create.account_id);
        copy(make_id(), create.idempotency_key);
        create.logical_size = chunk_size;
        create.chunk_shift = 22;
        create.policy.width = 1;
        create.policy.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
        EXPECT_GE(_mds.request(RAWSTOR_CMD_OBJ_CREATE, create).res, 0);

        // The OST the placement chose is the one to move from.
        _from = layout_ost();
        if (rawstd_uuid_cmp(&_from, &_to) == 0) {
            rawstd_uuid_from_string(
                &_to, "018f4e2a-0000-7000-8000-000000000001"
            );
        }
    }

    // The OST of the only copy of the object `_id`.
    RawstdUUID layout_ost() {
        RawstorFrameBasicPayload resolve{};
        memcpy(resolve.object_id, _id, sizeof(resolve.object_id));
        const Response layout =
            _mds.request(RAWSTOR_CMD_RESOLVE_OBJECT, resolve);
        const size_t slot = sizeof(RawstorFrameObjDescriptorPayload) +
                            sizeof(RawstorFrameObjChunkEntry);
        EXPECT_GE(layout.data.size(), slot + sizeof(RawstorFrameObjChunkSlot));
        RawstdUUID ret{};
        if (layout.data.size() >= slot + sizeof(RawstorFrameObjChunkSlot)) {
            RawstorFrameObjChunkSlot record;
            memcpy(&record, layout.data.data() + slot, sizeof(record));
            memcpy(ret.bytes, record.ost_id, sizeof(ret.bytes));
        }
        return ret;
    }

    RawstorFrameObjOperationPayload migration() {
        RawstorFrameObjOperationPayload ret{};
        memcpy(ret.id, _id, sizeof(ret.id));
        copy(make_id(), ret.idempotency_key);
        copy(make_id(), ret.operation_id);
        copy(_from, ret.from_ost);
        copy(_to, ret.to_ost);
        ret.type = RAWSTOR_OBJ_OPERATION_MIGRATE;
        return ret;
    }

    Response start(const RawstorFrameObjOperationPayload& operation) {
        return _mds.request(RAWSTOR_CMD_OBJ_OPERATION_START, operation);
    }

    Response
    create_plan(const uint8_t (&operation_id)[16], const RawstdUUID& owner) {
        RawstorFrameObjPlanCreatePayload request{};
        memcpy(request.id, _id, sizeof(request.id));
        copy(make_id(), request.idempotency_key);
        memcpy(
            request.operation_id, operation_id, sizeof(request.operation_id)
        );
        copy(owner, request.owner);
        return _mds.request(RAWSTOR_CMD_OBJ_PLAN_CREATE, request);
    }

    Response plan_step(
        RawstorCommandType cmd, const uint8_t (&plan_id)[16],
        uint64_t generation
    ) {
        return _mds.request(cmd, op(plan_id, {}, generation));
    }

    std::vector<RawstorFrameObjReleasePayload> releases() {
        const Response response =
            _mds.request(RAWSTOR_CMD_OBJ_PLAN_RELEASES, op(_id));
        EXPECT_GE(response.res, 0);
        std::vector<RawstorFrameObjReleasePayload> ret;
        for (size_t at = 0; at + sizeof(RawstorFrameObjReleasePayload) <=
                            response.data.size();) {
            RawstorFrameObjReleasePayload release{};
            memcpy(&release, response.data.data() + at, sizeof(release));
            EXPECT_GT(release.location_len, 0);
            at += sizeof(release) + release.location_len;
            ret.push_back(release);
        }
        // The records and their locations are the whole reply.
        size_t taken = 0;
        for (const RawstorFrameObjReleasePayload& release : ret) {
            taken += sizeof(release) + release.location_len;
        }
        EXPECT_EQ(taken, response.data.size());
        return ret;
    }
};

// A version the MDS refuses keeps its id used and leaves no copy behind; a
// registered one keeps its copies when a repeat of it is refused.
TEST_F(PlanWireTest, a_refused_version_takes_its_own_copies_only) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.chunk_size = chunk_size;
    spec.width = 1;
    spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;

    // An object with its copy on the OST that is there.
    std::string target;
    RawstdUUID id{};
    ssize_t res = -ECONNREFUSED;
    for (int i = 0; i < 64 && res < 0; ++i) {
        id = make_id();
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&id, &uuid);
        target = _env.location() + "/" + uuid;
        res = rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
            return rawstor_target_create(
                queue.get(), target.c_str(), &spec, cb, data
            );
        });
    }
    ASSERT_EQ(res, 0);
    copy(id, _id);
    _from = layout_ost();
    _to = second_ost().id;

    auto version_of = [&] {
        RawstdUUIDString version;
        const RawstdUUID version_id = make_id();
        rawstd_uuid_to_string(&version_id, &version);
        return target + "/" + version;
    };
    const std::string registered = version_of();
    const std::string refused = version_of();
    const std::string later = version_of();

    write(*queue, target, "before");
    ASSERT_GT(create_version(*queue, registered), 0);

    // Two more mirrors: the member that holds the version stays.
    RawstorFrameObjOperationPayload ask = migration();
    memset(ask.from_ost, 0, sizeof(ask.from_ost));
    memset(ask.to_ost, 0, sizeof(ask.to_ost));
    ask.type = RAWSTOR_OBJ_OPERATION_MIRRORS;
    ask.width = 3;
    ASSERT_GT(start(ask).res, 0);
    const auto plan = create_plan(ask.operation_id, make_id())
                          .as<RawstorFrameObjPlanPayload>();

    EXPECT_EQ(create_version(*queue, registered), -EEXIST);
    EXPECT_EQ(read(*queue, registered), "before");
    EXPECT_EQ(create_version(*queue, refused), -ECANCELED);

    write(*queue, target, "after!");
    ASSERT_GE(
        plan_step(RAWSTOR_CMD_OBJ_PLAN_ABORT, plan.plan_id, plan.generation)
            .res,
        0
    );
    EXPECT_EQ(create_version(*queue, refused), -ECANCELED);
    ASSERT_GT(create_version(*queue, later), 0);
    EXPECT_EQ(read(*queue, later), "after!");
}

TEST_F(PlanWireTest, a_migration_runs_to_the_end) {
    const RawstorFrameObjOperationPayload ask = migration();
    const Response started = start(ask);
    ASSERT_GT(started.res, 0);
    const auto operation = started.as<RawstorFrameObjOperationPayload>();
    EXPECT_EQ(memcmp(operation.id, _id, 16), 0);
    EXPECT_EQ(memcmp(operation.operation_id, ask.operation_id, 16), 0);
    EXPECT_EQ(memcmp(operation.from_ost, ask.from_ost, 16), 0);
    EXPECT_EQ(memcmp(operation.to_ost, ask.to_ost, 16), 0);
    EXPECT_EQ(operation.type, RAWSTOR_OBJ_OPERATION_MIGRATE);
    EXPECT_EQ(operation.state, RAWSTOR_OBJ_OPERATION_RUNNING);

    const RawstdUUID owner = make_id();
    const Response created = create_plan(ask.operation_id, owner);
    ASSERT_GT(created.res, 0);
    const auto plan = created.as<RawstorFrameObjPlanPayload>();
    EXPECT_EQ(memcmp(plan.id, _id, 16), 0);
    EXPECT_EQ(memcmp(plan.operation_id, ask.operation_id, 16), 0);
    EXPECT_EQ(memcmp(plan.owner, owner.bytes, 16), 0);
    EXPECT_EQ(plan.offset, 0u);
    EXPECT_EQ(plan.state, RAWSTOR_OBJ_PLAN_CREATED);

    const Response renewed =
        plan_step(RAWSTOR_CMD_OBJ_PLAN_RENEW, plan.plan_id, plan.generation);
    EXPECT_EQ(
        renewed.as<RawstorFrameObjRenewedPayload>().operation_state,
        RAWSTOR_OBJ_OPERATION_RUNNING
    );

    // Nothing is released while the plan is in flight.
    EXPECT_EQ(
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_RELEASED, op(plan.plan_id, _from))
            .res,
        -EINVAL
    );

    const Response published =
        plan_step(RAWSTOR_CMD_OBJ_PLAN_PUBLISH, plan.plan_id, plan.generation);
    EXPECT_EQ(
        published.as<RawstorFrameObjPlanPayload>().state,
        RAWSTOR_OBJ_PLAN_PUBLISHED
    );
    const Response closed =
        plan_step(RAWSTOR_CMD_OBJ_PLAN_CLOSE, plan.plan_id, plan.generation);
    EXPECT_EQ(
        closed.as<RawstorFrameObjPlanPayload>().state, RAWSTOR_OBJ_PLAN_CLOSED
    );

    // The record the plan published is read by its revision.
    RawstorFrameResolveMembershipPayload membership{};
    memcpy(membership.id, _id, sizeof(membership.id));
    memcpy(
        membership.revision, plan.settled_revision, sizeof(membership.revision)
    );
    EXPECT_GT(_mds.request(RAWSTOR_CMD_RESOLVE_MEMBERSHIP, membership).res, 0);

    std::vector<RawstorFrameObjReleasePayload> leftover = releases();
    ASSERT_EQ(leftover.size(), 1u);
    EXPECT_EQ(memcmp(leftover[0].plan_id, plan.plan_id, 16), 0);
    EXPECT_EQ(memcmp(leftover[0].ost_id, _from.bytes, 16), 0);
    EXPECT_EQ(leftover[0].offset, 0u);
    EXPECT_EQ(
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_RELEASED, op(plan.plan_id, _from))
            .res,
        0
    );
    EXPECT_TRUE(releases().empty());

    RawstdUUID operation_id;
    memcpy(operation_id.bytes, ask.operation_id, 16);
    const Response finished =
        _mds.request(RAWSTOR_CMD_OBJ_OPERATION_FINISH, op(_id, operation_id));
    EXPECT_EQ(
        finished.as<RawstorFrameObjOperationPayload>().state,
        RAWSTOR_OBJ_OPERATION_DONE
    );
}

TEST_F(PlanWireTest, an_aborted_plan_gives_up_the_new_copy) {
    const RawstorFrameObjOperationPayload ask = migration();
    ASSERT_GT(start(ask).res, 0);
    const RawstdUUID owner = make_id();
    const auto plan =
        create_plan(ask.operation_id, owner).as<RawstorFrameObjPlanPayload>();

    // The lease is the first owner's: another one is told to wait.
    EXPECT_EQ(create_plan(ask.operation_id, make_id()).res, -EBUSY);
    EXPECT_EQ(
        create_plan(ask.operation_id, owner)
            .as<RawstorFrameObjPlanPayload>()
            .generation,
        plan.generation
    );

    RawstdUUID operation_id;
    memcpy(operation_id.bytes, ask.operation_id, 16);
    const Response aborting =
        _mds.request(RAWSTOR_CMD_OBJ_OPERATION_ABORT, op(_id, operation_id));
    EXPECT_EQ(
        aborting.as<RawstorFrameObjOperationPayload>().state,
        RAWSTOR_OBJ_OPERATION_ABORTING
    );
    const Response aborted =
        plan_step(RAWSTOR_CMD_OBJ_PLAN_ABORT, plan.plan_id, plan.generation);
    EXPECT_EQ(
        aborted.as<RawstorFrameObjPlanPayload>().state, RAWSTOR_OBJ_PLAN_ABORTED
    );
    // Found by the object alone, even once it is removed.
    EXPECT_GT(_mds.request(RAWSTOR_CMD_OBJ_REMOVE, op(_id)).res, 0);
    const std::vector<RawstorFrameObjReleasePayload> leftover = releases();
    ASSERT_EQ(leftover.size(), 1u);
    EXPECT_EQ(memcmp(leftover[0].plan_id, plan.plan_id, 16), 0);
    EXPECT_EQ(memcmp(leftover[0].ost_id, _to.bytes, 16), 0);
}

// Only a migration or a drain names locations: another operation is refused
// before one is looked for, so that the answer does not tell which exist.
TEST_F(PlanWireTest, a_resize_that_names_a_location_is_refused) {
    for (const char* location : {"ost://127.0.0.1:1", "ost://127.0.0.1:9"}) {
        struct {
            RawstorFrameObjOperationPayload payload;
            char from[17];
        } __attribute__((packed)) ask{};
        ask.payload = migration();
        memset(ask.payload.from_ost, 0, sizeof(ask.payload.from_ost));
        memset(ask.payload.to_ost, 0, sizeof(ask.payload.to_ost));
        ask.payload.type = RAWSTOR_OBJ_OPERATION_RESIZE;
        ask.payload.size = 2 * chunk_size;
        ask.payload.from_len = sizeof(ask.from);
        memcpy(ask.from, location, sizeof(ask.from));
        EXPECT_EQ(
            _mds.request(RAWSTOR_CMD_OBJ_OPERATION_START, ask).res, -EINVAL
        ) << location;
    }
}

// A refusal is a response: the connection goes on.
TEST_F(PlanWireTest, refusals_leave_the_connection_usable) {
    RawstorFrameObjOperationPayload ask = migration();
    ask.type = 0;
    EXPECT_EQ(start(ask).res, -EINVAL);

    uint8_t unknown[16];
    copy(make_id(), unknown);
    EXPECT_EQ(
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_RENEW, op(unknown)).res, -ENOENT
    );

    EXPECT_EQ(
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_RELEASED, op(unknown)).res, -ENOENT
    );

    const RawstorFrameObjOperationPayload real = migration();
    ASSERT_GT(start(real).res, 0);
    const auto plan = create_plan(real.operation_id, make_id())
                          .as<RawstorFrameObjPlanPayload>();
    EXPECT_EQ(
        plan_step(
            RAWSTOR_CMD_OBJ_PLAN_PUBLISH, plan.plan_id, plan.generation + 1
        )
            .res,
        -ESTALE
    );
    EXPECT_GT(
        plan_step(RAWSTOR_CMD_OBJ_PLAN_PUBLISH, plan.plan_id, plan.generation)
            .res,
        0
    );
}

// A one-copy chunk whose copy a plan moves: the test makes the copy on the
// new location and writes the register values the way an executor would.
class MoveTest : public ::testing::Test {
protected:
    rawstor::tests::TmpDir _dir;
    rawstor::mdsserver::TopologyOST _local;
    rawstor::tests::ObjectEnv _env;
    std::unique_ptr<rawio::Queue> _queue = rawio::Queue::create(16);
    RawstorObjectSpec _spec{};
    RawstdUUID _id{};
    // The copy the object was created with, and the one it moves to.
    rawstd::URI _old = rawstd::URI((rawstor::tests::loc("ost", 8997)));
    rawstd::URI _new;
    rawstor::mds::Plan _plan{};
    // What the plan was made under.
    RawstdUUID _operation_id{};
    RawstdUUID _owner{};
    // The location the object leaves.
    RawstdUUID _from{};
    // The record of the old copy before the change.
    RawstorObjectMeta _before{};

    static rawstor::mdsserver::TopologyOST
    local(const rawstor::tests::TmpDir& dir) {
        rawstor::mdsserver::TopologyOST ost{};
        if (rawstd_uuid_from_string(
                &ost.id, "018f4e2a-0000-7000-8000-000000000002"
            ) < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        ost.location = dir.uri();
        ost.weight = 100;
        ost.path[0] = "dc1";
        ost.path[1] = "row1";
        ost.path[2] = "rack1";
        ost.path[3] = "host2";
        return ost;
    }

    static rawstor::mdsserver::TopologyOST
    at(rawstor::mdsserver::TopologyOST ost, const std::string& location) {
        if (!location.empty()) {
            ost.location = location;
        }
        return ost;
    }

    // `destination` is the address of the location the plan moves to; empty
    // means a directory of the test's own.
    explicit MoveTest(
        const std::string& destination = {}, unsigned int heartbeat = 0
    ) :
        _local(at(local(_dir), destination)),
        _env(8996, 8997, {_local}, 1, heartbeat),
        _new(_local.location) {
        _spec.size = chunk_size;
        _spec.chunk_size = chunk_size;
        _spec.width = 1;
        _spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
    }

    std::string object() const {
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&_id, &uuid);
        return _env.location() + "/" + uuid;
    }

    std::string copy_target(const rawstd::URI& location) const {
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&_id, &uuid);
        return location.str() + "/" + uuid;
    }

    RawstorObjectMeta meta(const rawstd::URI& location) {
        rawstor::Target t(rawstd::URI::uriv(copy_target(location).c_str()));
        return run(*_queue, t.meta(*_queue)).at(0);
    }

    // An object on the OST, holding "before", and a plan to move it.
    void SetUp() override {
        prepare();
        if (HasFatalFailure()) {
            return;
        }
        allocate_new();
    }

    // Whether prepare() starts the operation and the plan of the chunk.
    bool _start_operation = true;

    void prepare() {
        // Placement is by the object's id: ids are drawn until one puts the
        // object on the OST. A destination that answers nobody fails a
        // creation placed on it.
        const int max_tries = 100;
        for (int tries = 1;; ++tries) {
            _id = make_id();
            rawstor::Target t(rawstd::URI::uriv(object().c_str()));
            try {
                run(*_queue, t.create(*_queue, _spec));
            } catch (const std::system_error&) {
                // An MDS that refuses every object is a failure to report.
                if (tries >= max_tries) {
                    throw;
                }
                continue;
            }
            auto mds = run(
                *_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location()))
            );
            const std::vector<rawstd::URI> copies =
                run(*_queue, mds->resolve_targets(_id));
            run(*_queue, mds->close());
            if (copies.front().str().starts_with(_old.str())) {
                break;
            }
            run(*_queue, t.remove(*_queue));
            ASSERT_LT(tries, max_tries) << "no object was placed on the OST";
        }
        write(*_queue, object(), "before");
        _before = meta(_old);

        Connection mds(8996);
        RawstorFrameBasicPayload resolve{};
        copy(_id, resolve.object_id);
        const Response layout =
            mds.request(RAWSTOR_CMD_RESOLVE_OBJECT, resolve);
        RawstorFrameObjChunkSlot slot{};
        const size_t at = sizeof(RawstorFrameObjDescriptorPayload) +
                          sizeof(RawstorFrameObjChunkEntry);
        ASSERT_GE(layout.data.size(), at + sizeof(slot));
        memcpy(&slot, layout.data.data() + at, sizeof(slot));

        memcpy(_from.bytes, slot.ost_id, sizeof(_from.bytes));
        if (!_start_operation) {
            return;
        }
        auto moving =
            run(*_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
        _operation_id = make_id();
        _owner = make_id();
        run(*_queue, moving->operation_start_migrate(
                         _id, _operation_id, _old.str(), _new.str()
                     ));
        _plan =
            run(*_queue, moving->plan_create(_id, 0, _operation_id, _owner));
        run(*_queue, moving->close());
        // Leases of 1 ms (see _env): they lapse before the test goes on, so
        // that a run takes the operation over at once, without a wait that
        // would ask its cancellation.
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    // The new copy made by hand, as an executor would.
    void allocate_new() {
        RawstdUUID owner;
        memcpy(owner.bytes, _before.account_id, sizeof(owner.bytes));
        auto added = run(*_queue, rawstor::Slot::create(*_queue, _new));
        run(*_queue, added->create(_id, 0, _spec, RAWSTOR_MEMBER_DATA, owner));
        run(*_queue, added->close());
        // The resync's part: the new copy holds what the old one does.
        write(*_queue, copy_target(_new), "before");
    }

    // The add or the joint value as the copy at `location` records it.
    void decide(
        const rawstd::URI& location, RawstorObjectMembershipPhase phase,
        RawstorObjectMemberRole role
    ) {
        const bool joint = phase == RAWSTOR_OBJECT_PHASE_JOINT;
        const bool old = location.str() != _new.str();
        RawstorObjectConfig config = _before.config;
        config.epoch += joint ? 2 : 1;
        if (joint) {
            memmove(
                config.sync_history + 1, config.sync_history,
                sizeof(config.sync_history) - sizeof(config.sync_history[0])
            );
            config.sync_history[0] = _before.config.sync_history[0] + 1;
        }
        memcpy(
            config.revision,
            joint ? _plan.joint_revision.bytes : _plan.add_revision.bytes,
            sizeof(config.revision)
        );
        config.phase = phase;
        memcpy(config.plan_id, _plan.plan_id.bytes, sizeof(config.plan_id));
        config.plan_gen = _plan.generation;
        config.source = _before.config.source;
        config.source.member = old;
        config.target = {};
        memcpy(
            config.target.revision, _plan.joint_revision.bytes,
            sizeof(config.target.revision)
        );
        config.target.data = 1;
        config.target.member = !old;
        config.role = role;
        // The executor's ballots: the joint value's above the add one's, on
        // every member, and above what a writer has used there.
        const RawstorObjectMeta held = meta(location);
        const RawstorObjectBallot ballot{
            std::max<uint64_t>(
                {joint ? 101u : 100u, held.promised.counter + 1,
                 held.accepted.counter + 1}
            ),
            1
        };
        rawstor::Target t(rawstd::URI::uriv(copy_target(location).c_str()));
        RawstorObjectMeta reply{};
        ASSERT_TRUE(
            run(*_queue, t.sync_accept(*_queue, 0, ballot, {}, config, reply))
        );
    }

    void decide_abort(RawstorObjectMemberRole role) {
        const RawstorObjectMeta held = meta(_old);
        RawstorObjectConfig config = held.config;
        ++config.epoch;
        memcpy(
            config.revision, _plan.abort_revision.bytes, sizeof(config.revision)
        );
        config.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
        config.target = {};
        config.role = role;
        config.resync_owner = 0;
        config.resync_renewal = 0;
        const RawstorObjectBallot ballot{
            std::max(held.promised.counter, held.accepted.counter) + 1, 7
        };
        rawstor::Target old(rawstd::URI::uriv(copy_target(_old).c_str()));
        RawstorObjectMeta reply{};
        ASSERT_TRUE(
            run(*_queue, old.sync_accept(*_queue, 0, ballot, {}, config, reply))
        );
    }

    void settle() {
        const RawstorObjectMeta held = meta(_new);
        RawstorObjectConfig config = held.config;
        config.epoch += 1;
        memcpy(
            config.revision, _plan.settled_revision.bytes,
            sizeof(config.revision)
        );
        config.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
        config.source = config.target;
        config.target = {};
        const RawstorObjectBallot ballot{
            std::max(held.promised.counter, held.accepted.counter) + 1, 1
        };
        rawstor::Target t(rawstd::URI::uriv(copy_target(_new).c_str()));
        RawstorObjectMeta reply{};
        ASSERT_TRUE(
            run(*_queue, t.sync_accept(*_queue, 0, ballot, {}, config, reply))
        );
    }

    // After publish and close the MDS keeps the settled record only.
    void finish() {
        settle();
        Connection mds(8996);
        for (RawstorCommandType cmd :
             {RAWSTOR_CMD_OBJ_PLAN_PUBLISH, RAWSTOR_CMD_OBJ_PLAN_CLOSE}) {
            ASSERT_GE(
                mds.request(cmd, op(_plan.plan_id.bytes, {}, _plan.generation))
                    .res,
                0
            );
        }
    }

    // Writes through the object, then checks that the new copy alone took
    // the write and that both record the joint membership.
    void write_and_check() {
        write(*_queue, object(), "after!");
        EXPECT_EQ(read(*_queue, object()), "after!");
        EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
        EXPECT_EQ(read(*_queue, copy_target(_old)), "before");
        for (const rawstd::URI& location : {_old, _new}) {
            const RawstorObjectMeta m = meta(location);
            EXPECT_EQ(
                memcmp(
                    m.config.revision, _plan.joint_revision.bytes,
                    sizeof(m.config.revision)
                ),
                0
            ) << location.str();
            EXPECT_EQ(m.config.phase, RAWSTOR_OBJECT_PHASE_JOINT)
                << location.str();
        }
    }

    RawstdUUID account() const {
        RawstdUUID ret;
        memcpy(ret.bytes, _before.account_id, sizeof(ret.bytes));
        return ret;
    }

    bool gone(const rawstd::URI& location) {
        return meta(location).state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE;
    }
};

// The same move, carried out by the executor instead of by hand.
class ExecutorTest : public MoveTest {
protected:
    using MoveTest::MoveTest;

    void SetUp() override { prepare(); }

    void move() {
        rawstor::ChunkMove executor(
            *_queue, rawstd::URI(_env.location()), _plan
        );
        run(*_queue, executor.run(account()));
    }
};

TEST_F(ExecutorTest, a_one_copy_chunk_is_moved_to_the_new_location) {
    move();
    const RawstorObjectMeta held = meta(_new);
    EXPECT_EQ(held.config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_EQ(
        memcmp(
            held.config.revision, _plan.settled_revision.bytes,
            sizeof(held.config.revision)
        ),
        0
    );
    EXPECT_EQ(held.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
    EXPECT_EQ(read(*_queue, object()), "before");
    write(*_queue, object(), "after!");
    EXPECT_EQ(read(*_queue, object()), "after!");
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// The command: the operation and the plan of the chunk are the ones the
// fixture made, which the run takes over; a second run finds nothing to move.
TEST_F(ExecutorTest, an_object_is_migrated_by_the_command_and_again_is_not) {
    const rawstor::MigrateResult first =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 1, {}, {}));
    EXPECT_EQ(first.moved, 1u);
    EXPECT_TRUE(first.failed.empty());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
    EXPECT_EQ(read(*_queue, object()), "before");

    const rawstor::MigrateResult second =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 1, {}, {}));
    EXPECT_EQ(second.moved, 0u);
    EXPECT_EQ(second.skipped, 1u);
    EXPECT_TRUE(second.failed.empty());
}

// What the progress callback of the public call was told last.
std::pair<uint64_t, uint64_t> last_progress;

// The same through the public call, which the CLI makes.
TEST_F(ExecutorTest, the_public_call_migrates_an_object) {
    const std::string from = _old.str();
    const std::string to = _new.str();
    const std::string target = object();
    EXPECT_EQ(
        rawstor::tests::sync_run(
            _queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_migrate(
                    _queue.get(), target.c_str(), from.c_str(), to.c_str(), 0,
                    nullptr,
                    [](uint64_t done, uint64_t total, void*) {
                        last_progress = {done, total};
                    },
                    cb, data
                );
            }
        ),
        1
    );
    EXPECT_EQ(last_progress, (std::pair<uint64_t, uint64_t>{1, 1}));
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
    // An empty location is refused before anything is asked of the MDS.
    EXPECT_EQ(
        rawstor_target_migrate(
            _queue.get(), target.c_str(), "", nullptr, 0, nullptr, nullptr,
            [](ssize_t, void*) { return 0; }, nullptr
        ),
        -EINVAL
    );
    // The MDS knows the locations of its topology only.
    EXPECT_EQ(
        rawstor::tests::sync_run(
            _queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_migrate(
                    _queue.get(), target.c_str(), "ost://127.0.0.1:1", nullptr,
                    0, nullptr, nullptr, cb, data
                );
            }
        ),
        -ENOENT
    );
}

// An object with no operation started: the drain starts its own.
class DrainTest : public ExecutorTest {
protected:
    using ExecutorTest::ExecutorTest;

    void SetUp() override {
        _start_operation = false;
        prepare();
    }

    // What drain() of the C API answers for `from`, and the progress it told.
    ssize_t drain(const std::string& from) {
        last_progress = {};
        return rawstor::tests::sync_run(_queue.get(), [&](auto cb, void* data) {
            return rawstor_location_drain(
                _queue.get(), _env.location().c_str(), from.c_str(), 0, nullptr,
                [](uint64_t done, uint64_t total, void*) {
                    last_progress = {done, total};
                },
                cb, data
            );
        });
    }

    size_t held_by(const rawstd::URI& location) {
        size_t held = 0;
        RawstorPaginationToken token{};
        do {
            RawstorStringList* list = nullptr;
            EXPECT_EQ(
                rawstor::tests::sync_run(
                    _queue.get(),
                    [&](auto cb, void* data) {
                        return rawstor_location_list_held(
                            _queue.get(), _env.location().c_str(),
                            location.str().c_str(), 0, &list, &token, cb, data
                        );
                    }
                ),
                0
            );
            for (const char** it = rawstor_string_list_iter(list);
                 it != nullptr; it = rawstor_string_list_next(it)) {
                ++held;
            }
            rawstor_string_list_delete(list);
        } while (!rawstor_pagination_token_empty(&token));
        return held;
    }
};

TEST_F(DrainTest, a_location_is_drained_of_its_object) {
    ASSERT_EQ(held_by(_old), 1u);
    EXPECT_EQ(drain(_old.str()), 1);
    EXPECT_EQ(last_progress, (std::pair<uint64_t, uint64_t>{1, 1}));
    EXPECT_EQ(held_by(_old), 0u);
    EXPECT_EQ(held_by(_new), 1u);
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
    EXPECT_EQ(read(*_queue, object()), "before");

    // Nothing left: another call moves nothing.
    EXPECT_EQ(drain(_old.str()), 0);
}

TEST_F(DrainTest, a_location_is_drained_by_its_uri) {
    EXPECT_EQ(drain(_old.str()), 1);
    EXPECT_EQ(held_by(_old), 0u);
    EXPECT_EQ(read(*_queue, object()), "before");
}

// A flag set before the run starts no object: it ends with -ECANCELED and the
// location still holds what it did, for a later call to move.
TEST_F(DrainTest, a_cancelled_drain_starts_no_object) {
    static volatile int cancel;
    cancel = 1;
    EXPECT_EQ(
        rawstor::tests::sync_run(
            _queue.get(),
            [&](auto cb, void* data) {
                return rawstor_location_drain(
                    _queue.get(), _env.location().c_str(), _old.str().c_str(),
                    0, &cancel, nullptr, cb, data
                );
            }
        ),
        -ECANCELED
    );
    EXPECT_EQ(held_by(_old), 1u);
    EXPECT_EQ(drain(_old.str()), 1);
    EXPECT_EQ(held_by(_old), 0u);
}

TEST_F(DrainTest, a_trailing_slash_names_the_same_location) {
    EXPECT_EQ(drain(_old.str() + "/"), 1);
    EXPECT_EQ(held_by(_old), 0u);
}

// The versions of a chunk move with it, each with what it held: a block of
// zeros included, which is written over the version copied before.
TEST_F(DrainTest, the_versions_on_a_location_move_with_the_object) {
    std::vector<std::pair<std::string, std::string>> versions;
    for (const std::string& held :
         {std::string("before"), std::string(6, '\0'), std::string("third!")}) {
        write(*_queue, object(), held);
        const RawstdUUID id = make_id();
        RawstdUUIDString version;
        rawstd_uuid_to_string(&id, &version);
        ASSERT_GT(create_version(*_queue, object() + "/" + version), 0);
        versions.emplace_back(version, held);
    }
    write(*_queue, object(), "after!");

    const auto marked = [&](const rawstd::URI& location,
                            const std::string& version) {
        const std::string target = copy_target(location) + "/" + version;
        rawstor::Target t(rawstd::URI::uriv(target.c_str()));
        return run(*_queue, t.meta(*_queue)).at(0).version_size;
    };
    for (const auto& [version, held] : versions) {
        EXPECT_GT(marked(_old, version), 0u);
    }
    // A copy whose commit failed: the one moved from it is committed anyway.
    {
        std::vector<std::filesystem::path> records;
        for (const auto& entry :
             std::filesystem::recursive_directory_iterator(_env.ost_store())) {
            if (entry.path().filename() == "meta" &&
                entry.path().parent_path().filename() == versions[0].first) {
                records.push_back(entry.path());
            }
        }
        ASSERT_EQ(records.size(), 1u);
        // The record is of a fixed length, padded with NULs.
        std::string record(std::filesystem::file_size(records[0]), '\0');
        std::ifstream(records[0]).read(record.data(), record.size());
        const size_t field = record.find(":version_size=");
        ASSERT_NE(field, std::string::npos);
        std::fill(record.begin() + field, record.end(), '\0');
        std::ofstream(records[0]).write(record.data(), record.size());
        ASSERT_EQ(marked(_old, versions[0].first), 0u);
    }

    EXPECT_EQ(drain(_old.str()), 1);
    EXPECT_EQ(held_by(_old), 0u);
    EXPECT_TRUE(gone(_old));
    EXPECT_EQ(read(*_queue, object()), "after!");
    for (const auto& [version, held] : versions) {
        EXPECT_EQ(
            read(*_queue, object() + "/" + version, RAWSTOR_READONLY), held
        );
        EXPECT_EQ(
            read(*_queue, copy_target(_new) + "/" + version, RAWSTOR_READONLY),
            held
        );
        EXPECT_GT(marked(_new, version), 0u);
    }
}

// An object another operation holds is skipped, and the ones after it move.
TEST_F(DrainTest, an_object_another_operation_holds_does_not_stop_the_drain) {
    // A second object on the same location, listed after the first.
    const RawstdUUID busy = _id;
    prepare();
    ASSERT_EQ(held_by(_old), 2u);
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    run(*_queue, mds->operation_start_mirrors(busy, make_id(), 2));
    run(*_queue, mds->close());

    EXPECT_EQ(drain(_old.str()), -ECANCELED);
    EXPECT_EQ(last_progress, (std::pair<uint64_t, uint64_t>{2, 2}));
    EXPECT_EQ(held_by(_old), 1u);
    EXPECT_EQ(read(*_queue, object()), "before");
}

// An MDS location that names an account drains that account's objects only.
TEST_F(DrainTest, a_location_with_an_account_leaves_the_objects_of_others) {
    RawstdUUIDString account;
    const RawstdUUID other = make_id();
    rawstd_uuid_to_string(&other, &account);
    std::string mds = _env.location();
    mds.insert(mds.find("://") + 3, std::string(account) + "@");

    EXPECT_EQ(
        rawstor::tests::sync_run(
            _queue.get(),
            [&](auto cb, void* data) {
                return rawstor_location_drain(
                    _queue.get(), mds.c_str(), _old.str().c_str(), 0, nullptr,
                    nullptr, cb, data
                );
            }
        ),
        0
    );
    EXPECT_EQ(held_by(_old), 1u);
}

// Two entries of the topology at one address: the OST's, and another id there.
class SharedAddressDrainTest : public DrainTest {
protected:
    SharedAddressDrainTest() : DrainTest((rawstor::tests::loc("ost", 8997))) {}

    void SetUp() override {
        _start_operation = false;
        prepare();
    }
};

// The URI does not say which entry to empty.
TEST_F(SharedAddressDrainTest, a_uri_of_two_entries_is_refused) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    EXPECT_THROW(
        run(*_queue, target.migrate(*_queue, _old.str(), {}, 1, 1, {}, {})),
        std::system_error
    );
    EXPECT_EQ(drain(_old.str()), -EINVAL);
    EXPECT_EQ(held_by(_old), 1u);
}

TEST_F(DrainTest, a_location_the_topology_does_not_have_is_refused) {
    EXPECT_EQ(drain("ost://127.0.0.1:1"), -ENOENT);
    EXPECT_EQ(held_by(_old), 1u);
    EXPECT_EQ(
        rawstor_location_drain(
            _queue.get(), _env.location().c_str(), "", 0, nullptr, nullptr,
            [](ssize_t, void*) { return 0; }, nullptr
        ),
        -EINVAL
    );
}

// An object of one chunk, `width` copies, on four locations (the OST of the
// environment and three directories), holding "mirror".
struct MirroredObject {
    rawstor::tests::TmpDir dirs[3];
    rawstor::tests::ObjectEnv env;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    RawstorObjectSpec spec{};
    RawstdUUID id = make_id();
    RawstdUUIDString text{};
    std::string object;
    std::unique_ptr<rawstor::Slot> mds;

    static std::vector<rawstor::mdsserver::TopologyOST>
    extra(const rawstor::tests::TmpDir (&dirs)[3]) {
        const char* ids[3] = {
            "018f4e2a-0000-7000-8000-000000000011",
            "018f4e2a-0000-7000-8000-000000000012",
            "018f4e2a-0000-7000-8000-000000000013"
        };
        const char* hosts[3] = {"host2", "host3", "host4"};
        std::vector<rawstor::mdsserver::TopologyOST> ret;
        for (size_t i = 0; i < 3; ++i) {
            rawstor::mdsserver::TopologyOST ost{};
            if (rawstd_uuid_from_string(&ost.id, ids[i]) < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            ost.location = dirs[i].uri();
            ost.weight = 100;
            ost.path[0] = "dc1";
            ost.path[1] = "row1";
            ost.path[2] = "rack1";
            ost.path[3] = hosts[i];
            ret.push_back(ost);
        }
        return ret;
    }

    MirroredObject(
        unsigned int width, unsigned int mds_port, unsigned int plan_lease = 0,
        uint64_t size = chunk_size,
        // One chunk that spans the object, with a chunk_size of 0.
        bool whole = false, uint64_t piece = 0
    ) :
        env(mds_port, mds_port + 1, extra(dirs), plan_lease) {
        spec.size = size;
        spec.chunk_size = whole ? 0 : (piece ? piece : size);
        spec.width = width;
        spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
        rawstd_uuid_to_string(&id, &text);
        object = env.location() + "/" + text;
        rawstor::Target t(rawstd::URI::uriv(object.c_str()));
        run(*queue, t.create(*queue, spec));
        write(*queue, object, "mirror");
        mds =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(env.location())));
    }

    ~MirroredObject() { run(*queue, mds->close()); }

    rawstor::mds::WireChunkMembership layout() {
        return run(*queue, mds->resolve_membership(id, 0, {}));
    }

    static size_t data_slots(const rawstor::mds::WireChunkMembership& m) {
        return static_cast<size_t>(
            std::count_if(m.slots.begin(), m.slots.end(), [](const auto& slot) {
                return slot.member_role == RAWSTOR_MEMBER_DATA;
            })
        );
    }

    // Every copy holds what was written, and the object takes writes.
    void check_whole(const rawstor::mds::WireChunkMembership& m) {
        EXPECT_EQ(m.membership.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
        for (const auto& slot : m.slots) {
            if (slot.member_role != RAWSTOR_MEMBER_DATA) {
                continue;
            }
            const std::string location =
                rawstor::mds::slot_location(slot).str();
            EXPECT_EQ(
                read(
                    *queue, location + "/" + text,
                    RAWSTOR_FORCE | RAWSTOR_READONLY
                ),
                "mirror"
            ) << location;
        }
        EXPECT_EQ(read(*queue, object), "mirror");
        write(*queue, object, "again!");
        EXPECT_EQ(read(*queue, object), "again!");
    }
};

// A filled destination can be the reference while the source copies recover.
// Cancelling the move must not release that last readable copy.
TEST(MirrorMoveTest, an_abort_waits_for_a_trusted_source_copy) {
    MirroredObject o(2, 18244);
    const auto source = o.layout();
    const auto from = rawstor::mds::slot_location(source.slots[0]);
    const RawstdUUID operation = make_id();
    run(*o.queue,
        o.mds->operation_start_migrate(o.id, operation, from.str(), ""));
    const auto plan =
        run(*o.queue, o.mds->plan_create(o.id, 0, operation, make_id()));
    const auto added =
        run(*o.queue, o.mds->resolve_membership(o.id, 0, plan.add_revision));
    const auto joint =
        run(*o.queue, o.mds->resolve_membership(o.id, 0, plan.joint_revision));
    size_t destination = 0;
    while (destination < added.slots.size() && added.slots[destination].voter) {
        ++destination;
    }
    ASSERT_LT(destination, added.slots.size());
    RawstorObjectMeta before{};
    bool recovering = false;
    auto interrupt = [&] {
        if (recovering) {
            return true;
        }
        auto queue = rawio::Queue::create(16);
        const auto location =
            rawstor::mds::slot_location(added.slots[destination]);
        rawstor::Target target(
            rawstd::URI::uriv((location.str() + "/" + o.text + "/0").c_str())
        );
        try {
            before = run(*queue, target.meta(*queue)).at(0);
        } catch (const std::system_error&) {
            return false;
        }
        if (before.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            return false;
        }
        recovering = true;
        return true;
    };
    rawstor::ChunkMove executor(
        *o.queue, rawstd::URI(o.env.location()), plan, interrupt
    );
    try {
        run(*o.queue, executor.run(RawstdUUID{}));
        FAIL() << "the move was not interrupted";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), ECANCELED) << error.what();
    }
    ASSERT_TRUE(recovering);
    auto recovering_config = before.config;
    ++recovering_config.epoch;
    memmove(
        recovering_config.sync_history + 1, recovering_config.sync_history,
        sizeof(recovering_config.sync_history) -
            sizeof(recovering_config.sync_history[0])
    );
    recovering_config.sync_history[0] = 0x5151515151515151ull;
    recovering_config.resync_owner = 0x77;
    for (size_t i = 0; i < added.slots.size(); ++i) {
        const auto& slot = added.slots[i];
        const auto uri = rawstor::mds::slot_location(slot);
        rawstor::Target member(
            rawstd::URI::uriv((uri.str() + "/" + o.text + "/0").c_str())
        );
        const auto held = run(*o.queue, member.meta(*o.queue)).at(0);
        recovering_config.source.member = slot.voter;
        recovering_config.target.member = joint.slots[i].voter;
        recovering_config.role =
            slot.member_role == RAWSTOR_MEMBER_WITNESS || i == destination
                ? RAWSTOR_OBJECT_MEMBER_IN_SYNC
                : (uri.str() == from.str() ? RAWSTOR_OBJECT_MEMBER_HEALING
                                           : RAWSTOR_OBJECT_MEMBER_EXCLUDED);
        const RawstorObjectBallot ballot{
            std::max(held.promised.counter, held.accepted.counter) + 1, 7
        };
        RawstorObjectMeta reply{};
        ASSERT_TRUE(
            run(*o.queue, member.sync_accept(
                              *o.queue, 0, ballot, {}, recovering_config, reply
                          ))
        );
    }
    EXPECT_EQ(read(*o.queue, o.object, RAWSTOR_READONLY), "mirror");

    rawstor::ChunkMove abort(*o.queue, rawstd::URI(o.env.location()), plan);
    EXPECT_THROW(run(*o.queue, abort.abort()), std::system_error);
    EXPECT_EQ(read(*o.queue, o.object, RAWSTOR_READONLY), "mirror");

    // Complete the source recovery before retrying the abort.
    rawstor::Target trusted(
        rawstd::URI::uriv((from.str() + "/" + o.text + "/0").c_str())
    );
    auto held = run(*o.queue, trusted.meta(*o.queue)).at(0);
    auto config = held.config;
    ++config.epoch;
    config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    config.resync_owner = 0;
    config.resync_renewal = 0;
    const RawstorObjectBallot ballot{
        std::max(held.promised.counter, held.accepted.counter) + 1, 7
    };
    RawstorObjectMeta reply{};
    ASSERT_TRUE(run(
        *o.queue, trusted.sync_accept(*o.queue, 0, ballot, {}, config, reply)
    ));
    rawstor::ChunkMove retry(*o.queue, rawstd::URI(o.env.location()), plan);
    EXPECT_TRUE(run(*o.queue, retry.abort()));
    EXPECT_EQ(read(*o.queue, o.object, RAWSTOR_READONLY), "mirror");
}

// A member the MDS has lost the address of is replaced by the object itself,
// once it is opened for writing.
TEST(MirrorMoveTest, an_open_object_heals_a_missing_member) {
    MirroredObject o(3, 8910);
    const auto before = o.layout();
    ASSERT_EQ(before.slots.size(), 3u);
    size_t lost = 0;
    while (lost < 3 &&
           rawstor::mds::slot_location(before.slots[lost]).scheme() != "file") {
        ++lost;
    }
    ASSERT_LT(lost, 3u);
    const rawstd::URI location =
        rawstor::mds::slot_location(before.slots[lost]);
    std::filesystem::remove_all(
        std::filesystem::path(location.path().str()) / o.text
    );
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(
            sqlite3_open_v2(
                o.env.mds_database().c_str(), &db, SQLITE_OPEN_READWRITE,
                nullptr
            ),
            SQLITE_OK
        );
        sqlite3_busy_timeout(db, 5000);
        const std::string sql =
            "UPDATE slots SET ost_id = zeroblob(16) WHERE slot_index = " +
            std::to_string(lost);
        EXPECT_EQ(
            sqlite3_exec(db, sql.c_str(), nullptr, nullptr, nullptr), SQLITE_OK
        );
        sqlite3_close(db);
    }
    auto missing = [&] {
        const auto layout = o.layout();
        return std::any_of(
            layout.slots.begin(), layout.slots.end(),
            [](const auto& slot) { return slot.location.empty(); }
        );
    };
    ASSERT_TRUE(missing());

    rawstor::Target t(rawstd::URI::uriv(o.object.c_str()));
    auto object = run(*o.queue, t.open(*o.queue, 0));
    auto pause = [](rawio::Queue& queue) -> rawstd::Task<void> {
        co_await queue.timeout(20000);
    };
    // Written all along: the object follows the change under its writes.
    auto put = [&](const std::string& data) {
        EXPECT_EQ(
            run(*o.queue, object->pwrite(data.data(), data.size(), 0, true)),
            data.size()
        );
    };
    for (int i = 0; i < 500 && missing(); ++i) {
        put("mirror");
        run(*o.queue, pause(*o.queue));
    }
    EXPECT_FALSE(missing());
    put("after!");
    run(*o.queue, object->close());
    const auto after = o.layout();
    ASSERT_EQ(after.slots.size(), 3u);
    for (const auto& slot : after.slots) {
        const std::string member = rawstor::mds::slot_location(slot).str();
        EXPECT_EQ(
            read(
                *o.queue, member + "/" + o.text,
                RAWSTOR_FORCE | RAWSTOR_READONLY
            ),
            "after!"
        ) << member;
    }
}

// A mirrored chunk on four locations: its member `leaving_index` is replaced,
// whether a copy or the witness of an even width.
void mirrored_move(
    unsigned int width, size_t members, size_t leaving_index,
    unsigned int mds_port
) {
    MirroredObject o(width, mds_port);
    const auto before = o.layout();
    ASSERT_EQ(before.slots.size(), members);
    const std::string leaving =
        rawstor::mds::slot_location(before.slots[leaving_index]).str();

    const rawstor::MigrateResult moved =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .migrate(*o.queue, leaving, {}, 1, 1, {}, {}));
    EXPECT_EQ(moved.moved, 1u);
    EXPECT_TRUE(moved.failed.empty());

    const auto after = o.layout();
    ASSERT_EQ(after.slots.size(), members);
    for (const auto& slot : after.slots) {
        EXPECT_NE(rawstor::mds::slot_location(slot).str(), leaving);
    }
    o.check_whole(after);
}

// The number of data copies changed: the witness follows the parity.
void mirrors_change(
    unsigned int from_width, unsigned int to_width, size_t members_after,
    unsigned int mds_port
) {
    MirroredObject o(from_width, mds_port);
    const rawstor::MigrateResult changed =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, to_width, 1, 1, {}, {}));
    EXPECT_EQ(changed.moved, 1u);
    EXPECT_TRUE(changed.failed.empty());

    const auto after = o.layout();
    EXPECT_EQ(after.slots.size(), members_after);
    EXPECT_EQ(MirroredObject::data_slots(after), to_width);
    o.check_whole(after);

    // The width is the object's own now: the same call finds nothing to do.
    const rawstor::MigrateResult again =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, to_width, 1, 1, {}, {}));
    EXPECT_EQ(again.moved, 0u);
    EXPECT_EQ(again.skipped, 1u);
}

TEST(MirrorMoveTest, a_member_of_a_mirrored_chunk_is_replaced) {
    mirrored_move(3, 3, 0, 8884);
}

// An even width has a witness: it moves like a copy, with nothing to fill.
TEST(MirrorMoveTest, the_witness_of_a_mirrored_chunk_is_replaced) {
    mirrored_move(2, 3, 2, 8886);
}

// 2 -> 3 copies: a copy is added and the witness, not needed any more, goes.
TEST(MirrorMoveTest, a_third_copy_replaces_the_witness) {
    mirrors_change(2, 3, 3, 8888);
}

void live_buffered_writer_follows_mirrors_change(
    size_t chunks, const std::vector<unsigned int>& widths = {3}
) {
    MirroredObject o(2, 18242, 0, chunks * chunk_size, false, chunk_size);
    const RawstdUUID version_id = make_id();
    RawstdUUIDString version;
    rawstd_uuid_to_string(&version_id, &version);
    ASSERT_GT(create_version(*o.queue, o.object + "/" + version), 0);

    auto queue = rawio::Queue::create(128);
    rawstor::Target target(rawstd::URI::uriv(o.object.c_str()));
    auto writer = run(*queue, target.open(*queue, 0));
    constexpr size_t depth = 8;
    constexpr size_t block_size = 4096;
    const std::string data(depth * block_size, 'w');
    size_t batches = 0;
    int write_error = 0;
    // mirrors() borrows the callbacks until its stored task completes.
    const std::function<bool()> cancelled;
    const std::function<void(uint64_t, uint64_t)> progress;
    auto next_turn = [](rawio::Queue& io) -> rawstd::Task<void> {
        co_await io.timeout(1);
    };
    for (unsigned int width : widths) {
        auto changed = target.mirrors(
            *queue, width, 1, rawstor_opts_reconfigure_attempts(), cancelled,
            progress
        );
        while (!changed.done()) {
            if (write_error) {
                queue->wait();
                continue;
            }
            auto one = [&](size_t i) -> rawstd::Task<void> {
                const uint64_t offset =
                    (i % chunks) * chunk_size + (i / chunks) * block_size;
                EXPECT_EQ(
                    co_await writer->pwrite(
                        data.data() + i * block_size, block_size, offset, false
                    ),
                    block_size
                );
            };
            try {
                run(*queue, rawstd::gather(depth, one));
                ++batches;
                // Let the resync claim a region before the next eager batch.
                run(*queue, next_turn(*queue));
            } catch (const std::system_error& error) {
                write_error = error.code().value();
            }
        }
        const auto result = changed.get();
        EXPECT_EQ(result.moved, chunks);
        EXPECT_TRUE(result.failed.empty());
    }
    EXPECT_GT(batches, 0u);
    EXPECT_EQ(write_error, 0);
    EXPECT_NO_THROW(run(*queue, writer->close()));
    EXPECT_EQ(
        read(*o.queue, o.object + "/" + version, RAWSTOR_READONLY), "mirror"
    );
    const auto copies = run(*o.queue, target.slots(*o.queue));
    ASSERT_EQ(copies.size(), 3 * chunks);
    for (const auto& copy : copies) {
        if (run(*o.queue, copy.meta(*o.queue)).front().member_role ==
            RAWSTOR_MEMBER_WITNESS) {
            continue;
        }
        auto reader =
            run(*o.queue,
                copy.open(*o.queue, RAWSTOR_READONLY | RAWSTOR_FORCE));
        std::string held((depth / chunks) * block_size, '\0');
        EXPECT_EQ(
            run(*o.queue, reader->pread(held.data(), held.size(), 0)),
            held.size()
        );
        EXPECT_EQ(held, data.substr(0, held.size()));
        run(*o.queue, reader->close());
    }
}

TEST(
    MirrorMoveTest,
    a_live_buffered_writer_follows_a_mirrors_change_with_a_version
) {
    live_buffered_writer_follows_mirrors_change(1);
}

TEST(MirrorMoveTest, a_live_multichunk_writer_follows_a_mirrors_change) {
    live_buffered_writer_follows_mirrors_change(4);
}

TEST(MirrorMoveTest, a_live_multichunk_writer_follows_expansion_and_shrink) {
    live_buffered_writer_follows_mirrors_change(4, {3, 2});
}

TEST(MirrorMoveTest, a_reopened_writer_takes_over_its_retained_copies) {
    MirroredObject o(2, 18244);
    const auto before = o.layout();
    std::vector<rawstd::URI> locations;
    for (const auto& slot : before.slots) {
        locations.push_back(rawstor::mds::slot_location(slot));
    }
    auto writer =
        run(*o.queue,
            rawstor::Chunk::create(
                *o.queue, locations, o.id, 0, 0, {},
                rawstd::URI(o.env.location()), before.membership.revision
            ));
    EXPECT_EQ(run(*o.queue, writer->pwrite("writer", 6, 0, false)), 6u);
    rawstor::Target target(rawstd::URI::uriv(o.object.c_str()));
    const auto moved = run(*o.queue, target.mirrors(*o.queue, 3, 1, 3, {}, {}));
    ASSERT_TRUE(moved.failed.empty());
    ASSERT_EQ(moved.moved, 1u);

    auto replacement = run(*o.queue, writer->reopen());
    replacement->owe_flush();
    // The replacement owns the pending writes even when the retired chunk
    // cannot send LEAVE under its superseded configuration.
    run(*o.queue, writer->close(false, true));
    for (const auto& copy : run(*o.queue, target.slots(*o.queue))) {
        const auto meta = run(*o.queue, copy.meta(*o.queue)).front();
        EXPECT_NE(meta.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    }
    run(*o.queue, replacement->close());
    for (const auto& copy : run(*o.queue, target.slots(*o.queue))) {
        const auto meta = run(*o.queue, copy.meta(*o.queue)).front();
        EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
        EXPECT_EQ(meta.writers, 0u);
    }
    EXPECT_EQ(read(*o.queue, o.object, RAWSTOR_READONLY), "writer");
}

// A chunk_size of 0 goes through a move and a change of the number of copies,
// with a size that is not a power of two.
TEST(MirrorMoveTest, a_one_chunk_object_of_any_size_is_moved_and_remirrored) {
    MirroredObject o(2, 18240, 0, (5u << 20) + 4096, true);
    const std::string leaving =
        rawstor::mds::slot_location(o.layout().slots.at(0)).str();

    const rawstor::MigrateResult moved =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .migrate(*o.queue, leaving, {}, 1, 1, {}, {}));
    EXPECT_EQ(moved.moved, 1u);
    EXPECT_TRUE(moved.failed.empty());
    o.check_whole(o.layout());

    write(*o.queue, o.object, "mirror");
    const rawstor::MigrateResult changed =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 3, 1, 1, {}, {}));
    EXPECT_EQ(changed.moved, 1u);
    EXPECT_TRUE(changed.failed.empty());
    o.check_whole(o.layout());
}

// A version outlives the copies it was taken over: it is read from the fewer
// that hold it now.
TEST(MirrorMoveTest, a_version_is_read_after_the_copies_shrink) {
    MirroredObject o(2, 8882);
    const RawstdUUID id = make_id();
    RawstdUUIDString version;
    rawstd_uuid_to_string(&id, &version);
    ASSERT_GT(create_version(*o.queue, o.object + "/" + version), 0);
    const rawstor::MigrateResult changed =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 1, 1, 1, {}, {}));
    EXPECT_EQ(changed.moved, 1u);
    EXPECT_EQ(
        read(*o.queue, o.object + "/" + version, RAWSTOR_READONLY), "mirror"
    );
}

// The copy and the comparison of each version are paced by the copy rate, as
// the fill of the new member is, and what one of them owes the rate the next
// one pays: versions of one block do not go through free. The plan's lease is
// short: it is renewed while a block waits for its turn.
TEST(MirrorMoveTest, versions_are_copied_at_the_copy_rate) {
    MirroredObject o(1, 8868, 3000, 1u << 20);
    for (int i = 0; i < 3; ++i) {
        const RawstdUUID id = make_id();
        RawstdUUIDString version;
        rawstd_uuid_to_string(&id, &version);
        ASSERT_GT(create_version(*o.queue, o.object + "/" + version), 0);
    }

    RawstorOpts opts{};
    opts.copy_rate = 2u << 20;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;
    const auto begin = std::chrono::steady_clock::now();
    const rawstor::MigrateResult changed =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 2, 1, 1, {}, {}));
    const auto elapsed = std::chrono::steady_clock::now() - begin;

    EXPECT_EQ(changed.moved, 1u);
    EXPECT_TRUE(changed.failed.empty());
    // Seven blocks: three versions copied and compared, and the member
    // filled. The first goes at once, the rest take half a second each.
    EXPECT_GE(elapsed, std::chrono::milliseconds(2500));
}

// The copy a version was taken on and the one it was copied to hold the same,
// and either serves it alone.
TEST(MirrorMoveTest, a_copied_version_is_served_without_the_others) {
    MirroredObject o(1, 8880);
    const RawstdUUID id = make_id();
    RawstdUUIDString version;
    rawstd_uuid_to_string(&id, &version);
    ASSERT_GT(create_version(*o.queue, o.object + "/" + version), 0);
    const rawstor::MigrateResult changed =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 2, 1, 1, {}, {}));
    EXPECT_EQ(changed.moved, 1u);
    for (const auto& slot : o.layout().slots) {
        if (slot.member_role != RAWSTOR_MEMBER_DATA) {
            continue;
        }
        const std::string copy =
            rawstor::mds::slot_location(slot).str() + "/" + o.text;
        EXPECT_EQ(
            read(*o.queue, copy + "/" + version, RAWSTOR_READONLY), "mirror"
        ) << copy;
    }
}

// A copy that missed a write is left out of the sync set: a version is not
// taken on it, whether named by the object or by its copies.
TEST(MirrorMoveTest, a_version_is_not_taken_on_a_copy_left_behind) {
    MirroredObject o(3, 8878);
    const auto layout = o.layout();
    ASSERT_EQ(layout.slots.size(), 3u);
    std::vector<std::string> copies;
    size_t behind = layout.slots.size();
    for (const auto& slot : layout.slots) {
        const rawstd::URI location = rawstor::mds::slot_location(slot);
        // One of the copies the client opens itself.
        if (location.scheme() == "file") {
            behind = copies.size();
        }
        copies.push_back(location.str() + "/" + o.text);
    }
    ASSERT_LT(behind, copies.size());
    const std::string gone =
        rawstor::mds::slot_location(layout.slots[behind]).path().str();
    std::filesystem::rename(gone, gone + ".gone");
    write(*o.queue, o.object, "newer!");
    std::filesystem::rename(gone + ".gone", gone);

    // Named by the object, then by its copies.
    for (bool by_copies : {false, true}) {
        const RawstdUUID id = make_id();
        RawstdUUIDString version;
        rawstd_uuid_to_string(&id, &version);
        std::string target = o.object + "/" + version;
        if (by_copies) {
            target = copies[0] + "/0/" + version + "," + copies[1] + "/0/" +
                     version + "," + copies[2] + "/0/" + version;
        }
        ASSERT_GT(create_version(*o.queue, target), 0);
        for (size_t i = 0; i < copies.size(); ++i) {
            const std::string copy = copies[i] + "/0/" + version;
            if (i == behind) {
                EXPECT_THROW(
                    read(*o.queue, copy, RAWSTOR_READONLY), std::system_error
                ) << copy;
            } else {
                EXPECT_EQ(read(*o.queue, copy, RAWSTOR_READONLY), "newer!")
                    << copy;
            }
        }
    }
}

// 3 -> 2 copies: a copy goes and a witness comes.
TEST(MirrorMoveTest, a_copy_gives_way_to_a_witness) {
    mirrors_change(3, 2, 3, 8890);
}

// A stop asked for once the plan exists, before its first step: the plan is
// given up, the chunk is as it was, and the next plain run moves it.
TEST(MirrorMoveTest, a_cancelled_run_gives_its_plan_up_and_the_next_one_moves) {
    MirroredObject o(3, 8894);
    const std::string leaving =
        rawstor::mds::slot_location(o.layout().slots[0]).str();
    unsigned int asked = 0;
    std::function<bool()> cancelled = [&asked] { return ++asked > 1; };
    uint64_t seen_done = 0;
    std::function<void(uint64_t, uint64_t)> progress =
        [&seen_done](uint64_t done, uint64_t) { seen_done = done; };
    const rawstor::MigrateResult stopped =
        run(*o.queue,
            rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                .migrate(*o.queue, leaving, {}, 1, 1, cancelled, progress));
    EXPECT_EQ(stopped.moved, 0u);
    EXPECT_EQ(stopped.left, 1u);
    EXPECT_TRUE(stopped.failed.empty());
    EXPECT_EQ(seen_done, 1u);
    EXPECT_EQ(o.layout().membership.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_EQ(read(*o.queue, o.object), "mirror");

    const rawstor::MigrateResult again =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .migrate(*o.queue, leaving, {}, 1, 1, {}, {}));
    EXPECT_EQ(again.moved, 1u);
    EXPECT_TRUE(again.failed.empty());
    o.check_whole(o.layout());
}

// A flag set before the call: no chunk is started.
TEST(MirrorMoveTest, a_run_cancelled_before_it_starts_changes_nothing) {
    MirroredObject o(3, 8898);
    std::function<bool()> cancelled = [] { return true; };
    const rawstor::MigrateResult stopped =
        run(*o.queue,
            rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                .migrate(
                    *o.queue,
                    rawstor::mds::slot_location(o.layout().slots[0]).str(), {},
                    1, 1, cancelled, {}
                ));
    EXPECT_EQ(stopped.moved, 0u);
    EXPECT_EQ(stopped.left, 1u);
    o.check_whole(o.layout());
}

// The same through the public call, which the CLI makes.
TEST(MirrorMoveTest, the_public_call_changes_the_number_of_copies) {
    MirroredObject o(2, 8892);
    EXPECT_EQ(
        rawstor::tests::sync_run(
            o.queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_mirrors(
                    o.queue.get(), o.object.c_str(), 3, nullptr, nullptr, cb,
                    data
                );
            }
        ),
        1
    );
    const auto after = o.layout();
    EXPECT_EQ(MirroredObject::data_slots(after), 3u);
    o.check_whole(after);
    EXPECT_EQ(
        rawstor_target_mirrors(
            o.queue.get(), o.object.c_str(), 0, nullptr, nullptr,
            [](ssize_t, void*) { return 0; }, nullptr
        ),
        -EINVAL
    );
}

// The slot of the chunk on a directory location of the fixture, which a test
// can then make unreachable; none for the one on the OST of the environment.
const rawstor::mds::WireSlot* slot_on_directory(
    const MirroredObject& o, const rawstor::mds::WireChunkMembership& layout
) {
    for (const auto& slot : layout.slots) {
        const std::string location = rawstor::mds::slot_location(slot).str();
        for (const auto& dir : o.dirs) {
            if (location == dir.uri()) {
                return &slot;
            }
        }
    }
    return nullptr;
}

// What rawstor_location_drain() answers for the location of `from`.
ssize_t
drain_slot(MirroredObject& o, const rawstor::mds::WireSlot& from, bool dead) {
    const std::string location = rawstor::mds::slot_location(from).str();
    return rawstor::tests::sync_run(o.queue.get(), [&](auto cb, void* data) {
        return rawstor_location_drain(
            o.queue.get(), o.env.location().c_str(), location.c_str(),
            dead ? 1 : 0, nullptr, nullptr, cb, data
        );
    });
}

// A location declared dead is not asked: its copy is neither read as a source
// nor released, and the MDS is told it is gone, so no release stays listed.
TEST(MirrorMoveTest, a_dead_location_is_left_out_and_its_copy_not_released) {
    MirroredObject o(3, 8934);
    const auto before = o.layout();
    const auto* gone = slot_on_directory(o, before);
    ASSERT_NE(gone, nullptr);
    const RawstdUUID dead = gone->ost_id;
    const std::string held =
        rawstor::mds::slot_location(*gone).str() + "/" + std::string(o.text);

    EXPECT_EQ(drain_slot(o, *gone, true), 1);

    const auto after = o.layout();
    for (const auto& slot : after.slots) {
        EXPECT_NE(rawstd_uuid_cmp(&slot.ost_id, &dead), 0);
    }
    o.check_whole(after);
    // Not released: the copy is where it was.
    EXPECT_EQ(read(*o.queue, held, RAWSTOR_FORCE | RAWSTOR_READONLY), "mirror");
    // Reported gone: nothing is left to release.
    EXPECT_TRUE(run(*o.queue, o.mds->plan_releases(o.id)).empty());
}

#ifdef RAWSTD_ON_LINUX
// Nothing on a location declared dead is even opened: its directory sees no
// access while it is drained, the fill's own opens included.
// One object is taken off a dead location by itself, with no drain.
TEST(MirrorMoveTest, an_object_is_migrated_off_a_location_that_is_gone) {
    MirroredObject o(3, 8940);
    const auto before = o.layout();
    const auto* gone = slot_on_directory(o, before);
    ASSERT_NE(gone, nullptr);
    const std::string from = rawstor::mds::slot_location(*gone).str();
    const std::filesystem::path dir(
        rawstor::mds::slot_location(*gone).path().str()
    );
    const std::filesystem::path moved_away = dir.string() + ".gone";
    std::filesystem::rename(dir, moved_away);

    EXPECT_EQ(
        rawstor::tests::sync_run(
            o.queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_migrate(
                    o.queue.get(), o.object.c_str(), from.c_str(), nullptr, 1,
                    nullptr, nullptr, cb, data
                );
            }
        ),
        1
    );
    for (const auto& slot : o.layout().slots) {
        EXPECT_NE(rawstd_uuid_cmp(&slot.ost_id, &gone->ost_id), 0);
    }
    std::filesystem::rename(moved_away, dir);
}

TEST(MirrorMoveTest, a_dead_location_is_not_touched) {
    MirroredObject o(3, 8938);
    const auto before = o.layout();
    const auto* gone = slot_on_directory(o, before);
    ASSERT_NE(gone, nullptr);
    std::filesystem::path dir;
    for (const auto& d : o.dirs) {
        if (d.uri() == rawstor::mds::slot_location(*gone).str()) {
            dir = d.path();
        }
    }
    ASSERT_FALSE(dir.empty());

    const int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    ASSERT_GE(fd, 0);
    ASSERT_GE(inotify_add_watch(fd, dir.c_str(), IN_OPEN), 0);
    for (const auto& entry :
         std::filesystem::recursive_directory_iterator(dir)) {
        if (entry.is_directory()) {
            ASSERT_GE(inotify_add_watch(fd, entry.path().c_str(), IN_OPEN), 0);
        }
    }
    // What walking the tree has just opened.
    alignas(inotify_event) char events[4096];
    while (::read(fd, events, sizeof(events)) > 0) {
    }

    EXPECT_EQ(drain_slot(o, *gone, true), 1);

    EXPECT_EQ(::read(fd, events, sizeof(events)), -1);
    EXPECT_EQ(errno, EAGAIN);
    close(fd);
}
#endif

// The same, with the location really gone.
TEST(MirrorMoveTest, a_location_that_is_gone_is_drained_as_dead) {
    MirroredObject o(3, 8936);
    const auto before = o.layout();
    const auto* gone = slot_on_directory(o, before);
    ASSERT_NE(gone, nullptr);
    const RawstdUUID dead = gone->ost_id;
    std::filesystem::path dir;
    for (const auto& d : o.dirs) {
        if (d.uri() == rawstor::mds::slot_location(*gone).str()) {
            dir = d.path();
        }
    }
    ASSERT_FALSE(dir.empty());
    const std::filesystem::path moved_away = dir.string() + ".gone";
    std::filesystem::rename(dir, moved_away);

    EXPECT_EQ(drain_slot(o, *gone, true), 1);
    std::filesystem::rename(moved_away, dir);

    const auto after = o.layout();
    for (const auto& slot : after.slots) {
        EXPECT_NE(rawstd_uuid_cmp(&slot.ost_id, &dead), 0);
    }
    o.check_whole(after);
}

// With one copy there is nothing to take the data from: the chunk is left as it
// is and reported, whatever the flag.
TEST(MirrorMoveTest, a_chunk_whose_only_copy_is_dead_is_left_as_it_is) {
    MirroredObject o(1, 8944);
    const auto before = o.layout();
    ASSERT_EQ(before.slots.size(), 1u);
    const RawstdUUID dead = before.slots.front().ost_id;

    EXPECT_EQ(drain_slot(o, before.slots.front(), true), -ECANCELED);

    const auto after = o.layout();
    ASSERT_EQ(after.slots.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&after.slots.front().ost_id, &dead), 0);
    EXPECT_EQ(read(*o.queue, o.object), "mirror");
}

// Giving a plan up, from the three places it can stand in.
class AbortTest : public MoveTest {
protected:
    bool abort_plan() {
        rawstor::ChunkMove executor(
            *_queue, rawstd::URI(_env.location()), _plan
        );
        return run(*_queue, executor.abort());
    }

    bool
    revision_is(const rawstd::URI& location, const uint8_t (&revision)[16]) {
        return memcmp(meta(location).config.revision, revision, 16) == 0;
    }
};

TEST_F(
    AbortTest, a_plan_that_decided_nothing_is_given_up_and_its_copy_released
) {
    EXPECT_TRUE(abort_plan());
    EXPECT_TRUE(gone(_new));
    EXPECT_EQ(read(*_queue, object()), "before");
    write(*_queue, object(), "after!");
    EXPECT_EQ(read(*_queue, object()), "after!");
}

TEST_F(AbortTest, a_plan_after_its_add_is_given_up_over_the_old_voters) {
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    EXPECT_TRUE(abort_plan());
    EXPECT_TRUE(revision_is(_old, _plan.abort_revision.bytes));
    EXPECT_EQ(meta(_old).config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_TRUE(gone(_new));
    EXPECT_EQ(read(*_queue, object()), "before");
    write(*_queue, object(), "after!");
    EXPECT_EQ(read(*_queue, object()), "after!");
}

// A commit that a majority holds is completed, never undone.
TEST_F(AbortTest, a_decided_commit_is_completed_instead) {
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_FALSE(abort_plan());
    EXPECT_TRUE(revision_is(_new, _plan.settled_revision.bytes));
    EXPECT_EQ(meta(_new).config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_TRUE(gone(_old));
    EXPECT_EQ(read(*_queue, object()), "before");
}

// A joint value that not every voter set accepted is not published on the word
// of the old voters alone.
TEST_F(AbortTest, a_half_decided_commit_waits_for_the_new_voters) {
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    rawstor::Target added(rawstd::URI::uriv(copy_target(_new).c_str()));
    run(*_queue, added.remove(*_queue));

    EXPECT_THROW(abort_plan(), std::system_error);
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    const auto layout = run(*_queue, mds->resolve_membership(_id, 0, {}));
    run(*_queue, mds->close());
    EXPECT_EQ(
        memcmp(
            layout.membership.revision.bytes, _plan.source_revision.bytes, 16
        ),
        0
    );
}

// An executor whose plan another run took over decides nothing any more.
TEST_F(AbortTest, an_executor_that_lost_its_plan_does_not_abort_it) {
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    // Another run takes the plan over once its lease has lapsed.
    rawstor::mds::Plan taken{};
    for (int tries = 1;; ++tries) {
        try {
            taken =
                run(*_queue,
                    mds->plan_create(_id, 0, _operation_id, make_id()));
            break;
        } catch (const std::system_error& e) {
            ASSERT_EQ(e.code().value(), EBUSY);
            ASSERT_LT(tries, 1000);
        }
    }
    run(*_queue, mds->close());
    ASSERT_GT(taken.generation, _plan.generation);

    EXPECT_THROW(abort_plan(), std::system_error);
    EXPECT_TRUE(revision_is(_old, _plan.source_revision.bytes));
}

// A writer that left the added member out between its fill and the commit: the
// member is not made a voter with what it missed.
TEST_F(ExecutorTest, a_member_left_out_after_the_fill_is_not_committed) {
    bool left_out = false;
    auto leave_out = [this, &left_out] {
        auto queue = rawio::Queue::create(16);
        rawstor::Target added(rawstd::URI::uriv(copy_target(_new).c_str()));
        RawstorObjectMeta filled{};
        try {
            filled = run(*queue, added.meta(*queue)).at(0);
        } catch (const std::system_error&) {
            return false;
        }
        if (left_out || filled.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            return false;
        }
        // What the writer records on the members that have its writes.
        rawstor::Target old(rawstd::URI::uriv(copy_target(_old).c_str()));
        const RawstorObjectMeta held = run(*queue, old.meta(*queue)).at(0);
        RawstorObjectConfig config = held.config;
        config.epoch += 1;
        memmove(
            config.sync_history + 1, config.sync_history,
            sizeof(config.sync_history) - sizeof(config.sync_history[0])
        );
        config.sync_history[0] += 1;
        const RawstorObjectBallot ballot{
            std::max(held.promised.counter, held.accepted.counter) + 1, 7
        };
        RawstorObjectMeta reply{};
        left_out =
            run(*queue, old.sync_accept(*queue, 0, ballot, {}, config, reply));
        return false;
    };
    rawstor::ChunkMove executor(
        *_queue, rawstd::URI(_env.location()), _plan, leave_out
    );
    EXPECT_THROW(run(*_queue, executor.run(account())), std::system_error);
    EXPECT_TRUE(left_out);
    EXPECT_FALSE(
        memcmp(meta(_new).config.revision, _plan.joint_revision.bytes, 16) == 0
    );

    // Filled again, it is committed.
    move();
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
    EXPECT_EQ(read(*_queue, object()), "before");
}

// The copy a plan closed without releasing is released by the next run.
TEST_F(ExecutorTest, a_copy_left_behind_is_released_by_the_next_run) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    run(*_queue, mds->plan_publish(_plan.plan_id, _plan.generation));
    settle();
    run(*_queue, mds->plan_close(_plan.plan_id, _plan.generation));
    ASSERT_EQ(run(*_queue, mds->plan_releases(_id)).size(), 1u);
    ASSERT_FALSE(gone(_old));

    const rawstor::MigrateResult result =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 3, {}, {}));
    EXPECT_TRUE(result.failed.empty());
    EXPECT_TRUE(run(*_queue, mds->plan_releases(_id)).empty());
    EXPECT_TRUE(gone(_old));
    run(*_queue, mds->close());
}

TEST_F(ExecutorTest, a_retry_completes_an_abort_not_published_by_the_mds) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide_abort(RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ASSERT_EQ(
        _env.store().find_plan(_plan.plan_id)->state,
        rawstor::mdsserver::PlanState::created
    );

    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    const auto result =
        run(*_queue,
            target.migrate(*_queue, _old.str(), _new.str(), 1, 3, {}, {}));
    EXPECT_TRUE(result.failed.empty());
    EXPECT_EQ(result.moved, 1u);
    EXPECT_EQ(read(*_queue, object()), "before");
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
    EXPECT_TRUE(gone(_old));
    EXPECT_EQ(
        _env.store().find_plan(_plan.plan_id)->state,
        rawstor::mdsserver::PlanState::aborted
    );
}

TEST_F(ExecutorTest, a_retry_keeps_the_added_copy_without_a_trusted_source) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide_abort(RAWSTOR_OBJECT_MEMBER_EXCLUDED);

    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    const auto result =
        run(*_queue,
            target.migrate(*_queue, _old.str(), _new.str(), 1, 3, {}, {}));
    EXPECT_EQ(result.failed, std::vector<uint64_t>{0});
    EXPECT_EQ(result.moved, 0u);
    EXPECT_FALSE(gone(_new));
    EXPECT_EQ(
        _env.store().find_plan(_plan.plan_id)->state,
        rawstor::mdsserver::PlanState::created
    );
    EXPECT_EQ(
        memcmp(meta(_new).config.revision, _plan.add_revision.bytes, 16), 0
    );
}

// A release can temporarily keep the only destination unavailable.
TEST_F(ExecutorTest, a_pending_copy_release_is_retried_before_placing_again) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    RawstdUUIDString uuid;
    rawstd_uuid_to_string(&_id, &uuid);
    const auto chunk_data = _dir.path() / uuid / "0" / "data";
    const auto saved = _dir.path() / "saved-data";
    std::filesystem::rename(chunk_data, saved);
    std::filesystem::create_directory(chunk_data);
    rawstor::ChunkMove executor(*_queue, rawstd::URI(_env.location()), _plan);
    ASSERT_TRUE(run(*_queue, executor.abort()));
    run(*_queue, mds->operation_finish(_id, _operation_id));
    ASSERT_EQ(run(*_queue, mds->plan_releases(_id)).size(), 1u);
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    const auto single =
        run(*_queue,
            target.migrate(*_queue, _old.str(), _new.str(), 1, 1, {}, {}));
    EXPECT_EQ(single.failed, std::vector<uint64_t>{0});
    EXPECT_EQ(single.moved, 0u);
    unsigned cancel_checks = 0;
    auto stop = [&]() { return ++cancel_checks >= 3; };
    const auto stopped =
        run(*_queue,
            target.migrate(*_queue, _old.str(), _new.str(), 1, 3, stop, {}));
    EXPECT_TRUE(stopped.failed.empty());
    EXPECT_EQ(stopped.left, 1u);
    EXPECT_EQ(stopped.moved, 0u);
    EXPECT_EQ(run(*_queue, mds->plan_releases(_id)).size(), 1u);
    unsigned checks = 0;
    auto cancelled = [&]() {
        if (++checks == 2) {
            std::filesystem::remove(chunk_data);
            std::filesystem::rename(saved, chunk_data);
        }
        return false;
    };
    const auto result = run(
        *_queue,
        target.migrate(*_queue, _old.str(), _new.str(), 1, 3, cancelled, {})
    );
    EXPECT_TRUE(result.failed.empty());
    EXPECT_EQ(result.moved, 1u);
    EXPECT_TRUE(run(*_queue, mds->plan_releases(_id)).empty());
    EXPECT_EQ(read(*_queue, object()), "before");
    run(*_queue, mds->close());
}

// A version is read only: neither operation changes the live object through it.
TEST_F(ExecutorTest, a_target_bound_to_a_version_is_not_changed) {
    RawstdUUIDString version;
    const RawstdUUID id = make_id();
    rawstd_uuid_to_string(&id, &version);
    rawstor::Target t(rawstd::URI::uriv((object() + "/" + version).c_str()));
    EXPECT_THROW(
        run(*_queue, t.migrate(*_queue, _old.str(), {}, 1, 3, {}, {})),
        std::system_error
    );
}

// A run whose lease lapsed may be taken over: it does not report a width that
// the new owner's giving up left the object without.
TEST_F(ExecutorTest, a_change_another_run_gave_up_is_not_reported_as_done) {
    const unsigned int lease_msec = 1000;
    MirroredObject o(1, 8970, lease_msec);
    bool given_up = false;
    std::function<void(uint64_t, uint64_t)> progress = [&o, &given_up](
                                                           uint64_t, uint64_t
                                                       ) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2 * lease_msec));
        auto queue = rawio::Queue::create(16);
        auto mds =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(o.env.location())));
        const auto operation =
            run(*queue, mds->operation_start_mirrors(o.id, make_id(), 2));
        run(*queue, mds->operation_abort(o.id, operation.operation_id));
        run(*queue, mds->close());
        given_up = true;
    };
    try {
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 2, 1, 3, {}, progress));
        FAIL() << "the change was reported as done";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
    EXPECT_TRUE(given_up);
    auto mds =
        run(*o.queue,
            rawstor::Slot::create(*o.queue, rawstd::URI(o.env.location())));
    EXPECT_EQ(run(*o.queue, mds->resolve_shape(o.id)).width, 1);
    run(*o.queue, mds->close());
}

// A run does not join one that holds the operation: cancelled while it waits,
// it leaves the operation as it was.
TEST_F(ExecutorTest, a_second_run_leaves_the_operation_of_the_first_alone) {
    MirroredObject o(1, 8972);
    const RawstdUUID first = make_id();
    run(*o.queue, o.mds->operation_start_mirrors(o.id, first, 2));

    std::function<bool()> cancelled = [] { return true; };
    try {
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 2, 1, 3, cancelled, {}));
        FAIL() << "the second run joined the first";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }

    const auto operation =
        run(*o.queue, o.mds->operation_start_mirrors(o.id, first, 2));
    EXPECT_EQ(operation.state, rawstor::mds::OperationState::RUNNING);
}

// The refusal of a held operation and of another one is the MDS's answer: it
// is not retried, which would keep a cancellation and the run's own limit
// waiting behind the backoff.
TEST_F(ExecutorTest, a_refused_operation_is_answered_without_a_retry) {
    MirroredObject o(1, 8976);
    run(*o.queue, o.mds->operation_start_mirrors(o.id, make_id(), 2));

    RawstorOpts opts{};
    opts.insecure = 1;
    opts.io_attempts = 2;
    opts.io_retry_backoff_base = 10000;
    rawstor_opts_initialize(&opts);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    std::function<bool()> cancelled = [] { return true; };
    const auto before = std::chrono::steady_clock::now();
    for (const auto& [width, error] :
         {std::pair<unsigned int, int>{2, ECANCELED}, {3, EBUSY}}) {
        try {
            run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                              .mirrors(*o.queue, width, 1, 3, cancelled, {}));
            FAIL() << "width " << width << " was accepted";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), error);
        }
    }
    // A retry would wait 5 seconds at the least.
    EXPECT_LT(
        std::chrono::steady_clock::now() - before, std::chrono::seconds(4)
    );
}

// An operation a dead run holds is waited for, then taken over.
TEST_F(ExecutorTest, an_operation_whose_lease_lapses_is_taken_over) {
    MirroredObject o(1, 8974, 1000);
    run(*o.queue, o.mds->operation_start_mirrors(o.id, make_id(), 2));

    const rawstor::MigrateResult result =
        run(*o.queue, rawstor::Target(rawstd::URI::uriv(o.object.c_str()))
                          .mirrors(*o.queue, 2, 1, 1, {}, {}));
    EXPECT_EQ(result.moved, 1u);
    EXPECT_EQ(run(*o.queue, o.mds->resolve_shape(o.id)).width, 2);
}

// The destination of the plan answers nobody.
class UnreachableTest : public MoveTest {
protected:
    UnreachableTest() : MoveTest("ost://127.0.0.1:1") {}
    void SetUp() override { prepare(); }
};

TEST_F(UnreachableTest, a_plan_is_given_up_without_its_added_member) {
    rawstor::ChunkMove executor(*_queue, rawstd::URI(_env.location()), _plan);
    EXPECT_TRUE(run(*_queue, executor.abort()));
    EXPECT_EQ(
        memcmp(meta(_old).config.revision, _plan.abort_revision.bytes, 16), 0
    );
    EXPECT_EQ(read(*_queue, object()), "before");
}

// Asked to stop while its tries fail, a run makes no further one.
TEST_F(UnreachableTest, a_cancelled_run_does_not_try_again) {
    unsigned int asked = 0;
    std::function<bool()> cancelled = [&asked] { return ++asked > 1; };
    const rawstor::MigrateResult result =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 3, cancelled, {}));
    EXPECT_TRUE(result.failed.empty());
    EXPECT_EQ(result.left, 1u);
}

// A run asked to stop before it takes up a chunk leaves the plan an earlier run
// made there, and so the operation: it reports the chunk as left, and the next
// run moves it.
TEST_F(ExecutorTest, a_run_cancelled_before_a_left_plan_reports_the_chunk) {
    auto migrate = [this](const std::function<bool()>& cancelled) {
        return run(
            *_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 3, cancelled, {})
        );
    };
    rawstor::MigrateResult result;
    ASSERT_NO_THROW(result = migrate([] { return true; }));
    EXPECT_TRUE(result.failed.empty());
    EXPECT_EQ(result.left, 1u);

    result = migrate({});
    EXPECT_EQ(result.moved, 1u);
    EXPECT_EQ(read(*_queue, copy_target(_new)), "before");
}

// A commit that reached the added member alone is carried on to both voter
// sets by the next run.
TEST_F(ExecutorTest, a_half_sent_commit_is_completed) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ASSERT_NO_THROW(move());
    EXPECT_EQ(
        memcmp(meta(_new).config.revision, _plan.settled_revision.bytes, 16), 0
    );
    EXPECT_EQ(read(*_queue, object()), "before");
    write(*_queue, object(), "after!");
    EXPECT_EQ(read(*_queue, object()), "after!");
}

// With one attempt, completing an earlier owner's abort leaves the move
// for the next invocation.
TEST_F(ExecutorTest, a_single_attempt_gives_up_an_earlier_owners_abort) {
    allocate_new();
    const RawstorObjectMeta held = meta(_old);
    RawstorObjectConfig config = held.config;
    config.epoch += 1;
    memcpy(
        config.revision, _plan.abort_revision.bytes, sizeof(config.revision)
    );
    memcpy(config.plan_id, _plan.plan_id.bytes, sizeof(config.plan_id));
    config.plan_gen = _plan.generation;
    const RawstorObjectBallot ballot{
        std::max(held.promised.counter, held.accepted.counter) + 1, 1
    };
    rawstor::Target t(rawstd::URI::uriv(copy_target(_old).c_str()));
    RawstorObjectMeta reply{};
    ASSERT_TRUE(
        run(*_queue, t.sync_accept(*_queue, 0, ballot, {}, config, reply))
    );

    const rawstor::MigrateResult first =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 1, {}, {}));
    EXPECT_EQ(first.failed, std::vector<uint64_t>{0});
    EXPECT_EQ(first.moved, 0u);
    const rawstor::MigrateResult second =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 3, {}, {}));
    EXPECT_EQ(second.moved, 1u);
    EXPECT_EQ(read(*_queue, object()), "before");
}

// The copy an operation makes is the owner's the MDS names, which a copy a
// transfer has not reached does not say.
TEST_F(ExecutorTest, a_new_copy_belongs_to_the_owner_the_mds_names) {
    auto old = run(*_queue, rawstor::Slot::create(*_queue, _old));
    run(*_queue, old->set_owner(_id, 0, make_id()));
    run(*_queue, old->close());

    const rawstor::MigrateResult result =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 1, {}, {}));
    ASSERT_EQ(result.moved, 1u);
    EXPECT_EQ(
        memcmp(
            meta(_new).account_id, _before.account_id,
            sizeof(_before.account_id)
        ),
        0
    );
}

// A second run of the same plan finds it done.
TEST_F(ExecutorTest, a_finished_plan_is_done_again_without_harm) {
    move();
    EXPECT_NO_THROW(move());
    EXPECT_EQ(read(*_queue, object()), "before");
}

// The calls an executor makes of the MDS, through the slot of its location.
TEST_F(MoveTest, the_slot_drives_a_plan_to_its_end) {
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    // The chunk has its plan already: the call answers with it.
    const rawstor::mds::Plan again =
        run(*_queue, mds->plan_create(_id, 0, _operation_id, _owner));
    EXPECT_EQ(rawstd_uuid_cmp(&again.plan_id, &_plan.plan_id), 0);
    EXPECT_EQ(again.generation, _plan.generation);

    EXPECT_EQ(
        run(*_queue, mds->plan_renew(_plan.plan_id, _plan.generation)),
        rawstor::mds::OperationState::RUNNING
    );
    EXPECT_TRUE(run(*_queue, mds->plan_releases(_id)).empty());

    // An abort before the commit gives the plan up, and the operation ends.
    const rawstor::mds::PlanState aborted =
        run(*_queue, mds->plan_abort(_plan.plan_id, _plan.generation));
    EXPECT_EQ(aborted, rawstor::mds::PlanState::ABORTED);
    const rawstor::mds::OperationState done =
        run(*_queue, mds->operation_finish(_id, _operation_id));
    EXPECT_EQ(done, rawstor::mds::OperationState::DONE);
    run(*_queue, mds->close());
}

TEST_F(MoveTest, a_readonly_open_refreshes_an_epoch_on_the_same_membership) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto reader = run(*_queue, target.open(*_queue, RAWSTOR_READONLY));
    char data[6];
    ASSERT_EQ(run(*_queue, reader->pread(data, sizeof(data), 0)), sizeof(data));
    const auto before = meta(_old);
    auto config = before.config;
    ++config.epoch;
    rawstor::Target copy(rawstd::URI::uriv(copy_target(_old).c_str()));
    RawstorObjectMeta reply{};
    const RawstorObjectBallot ballot{
        std::max(before.promised.counter, before.accepted.counter) + 1, 1
    };
    ASSERT_TRUE(
        run(*_queue, copy.sync_accept(*_queue, 0, ballot, {}, config, reply))
    );
    EXPECT_EQ(run(*_queue, reader->pread(data, sizeof(data), 0)), sizeof(data));
    EXPECT_EQ(std::string(data, sizeof(data)), "before");
    run(*_queue, reader->close());
}

TEST_F(MoveTest, an_open_follows_a_committed_move) {
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(read(*_queue, object()), "before");
    write_and_check();
}

// RAWSTOR_FORCE changes nothing for a writable open.
TEST_F(MoveTest, a_forced_writable_open_follows_too) {
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    write(*_queue, object(), "after!", RAWSTOR_FORCE);
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
    EXPECT_EQ(read(*_queue, copy_target(_old)), "before");
}

// The commit reached the added copy only: the open learns of it from that
// one, and it is completed on the leaving copy before a write is taken.
TEST_F(MoveTest, an_open_completes_a_half_sent_commit) {
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    write_and_check();
}

TEST_F(MoveTest, reconstruct_preserves_a_half_sent_commit_after_database_loss) {
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    _env.stop_mds();
    rawstor::tests::TmpDir database;
    rawstor::mdsserver::ObjectStore rebuilt(
        "sqlite://" + (database.path() / "rebuilt.db").string()
    );
    std::vector<rawstor::mdsserver::ScanRecord> copies{
        {make_id(), _id, 0, meta(_old)}, {_local.id, _id, 0, meta(_new)}
    };
    rebuilt.reconstruct(copies);
    const auto layout = rebuilt.open(_id, {});
    ASSERT_EQ(layout.chunks.at(0).size(), 2u);
    const auto& m = layout.memberships.at(0);
    EXPECT_EQ(m.phase, RAWSTOR_OBJECT_PHASE_JOINT);
    EXPECT_EQ(memcmp(m.revision.bytes, _plan.joint_revision.bytes, 16), 0);
    EXPECT_EQ(memcmp(m.plan_id.bytes, _plan.plan_id.bytes, 16), 0);
    EXPECT_TRUE(m.slots[0].prev_voter);
    EXPECT_FALSE(m.slots[0].voter);
    EXPECT_FALSE(m.slots[1].prev_voter);
    EXPECT_TRUE(m.slots[1].voter);
    EXPECT_TRUE(rebuilt.pending_releases(_id).empty());
    for (size_t i = 0; i < copies.size(); ++i) {
        const auto current = meta(i ? _new : _old);
        const auto& before = copies[i].meta;
        EXPECT_EQ(current.promised.counter, before.promised.counter);
        EXPECT_EQ(current.accepted.counter, before.accepted.counter);
        EXPECT_EQ(current.config.epoch, before.config.epoch);
        EXPECT_TRUE(
            rawstor_object_same_membership(&current.config, &before.config, 1)
        );
    }
}

// The writer is open on the old copy alone when the commit reaches it.
TEST_F(MoveTest, a_running_writer_follows_a_move) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);

    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);
    run(*_queue, writer->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// A move made by another process: it reaches the OST under another name, so
// that nothing it learns of the copies is shared with the writer here.
class MissedMoveTest : public MoveTest {
protected:
    const rawstd::URI _elsewhere{
        "ost://localhost:" + std::to_string(rawstor::tests::port(8997))
    };
    std::unique_ptr<rawstor::Target> _target;
    std::unique_ptr<rawstor::Object> _writer;

    // A writer that has written, then saw nothing of the whole move.
    void move_past_writer() {
        _target = std::make_unique<rawstor::Target>(
            rawstd::URI::uriv(object().c_str())
        );
        _writer = run(*_queue, _target->open(*_queue, 0));
        run(*_queue, _writer->pwrite("first!", 6, 0, true));

        decide(
            _elsewhere, RAWSTOR_OBJECT_PHASE_JOINT,
            RAWSTOR_OBJECT_MEMBER_EXCLUDED
        );
        decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
        finish();
    }

    void release_old() {
        rawstor::Target old(rawstd::URI::uriv(copy_target(_elsewhere).c_str()));
        run(*_queue, old.remove(*_queue));
    }

    void check_written() {
        EXPECT_EQ(run(*_queue, _writer->pwrite("after!", 6, 0, true)), 6u);
        run(*_queue, _writer->close());
        EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
    }

    void check_read() {
        char buf[6] = {};
        EXPECT_EQ(run(*_queue, _writer->pread(buf, sizeof(buf), 0)), 6u);
        EXPECT_EQ(std::string(buf, sizeof(buf)), "first!");
        run(*_queue, _writer->close());
    }

    // The new copy holds what the old one did, as the resync leaves it.
    void copy_to_new() { write(*_queue, copy_target(_new), "first!"); }
};

TEST_F(MissedMoveTest, a_write_follows_a_move_off_a_released_copy) {
    move_past_writer();
    release_old();
    check_written();
}

TEST_F(MissedMoveTest, a_write_follows_a_move_off_a_dead_ost) {
    move_past_writer();
    _env.stop_ost();
    check_written();
}

TEST_F(MissedMoveTest, a_read_follows_a_move_off_a_released_copy) {
    move_past_writer();
    copy_to_new();
    release_old();
    check_read();
}

TEST_F(MissedMoveTest, a_read_follows_a_move_off_a_dead_ost) {
    move_past_writer();
    copy_to_new();
    _env.stop_ost();
    check_read();
}

// An object open for reading alone follows the chunk as well, and stays
// read-only.
class MissedReadOnlyTest : public MissedMoveTest {
protected:
    void read_past_move(
        const std::function<void()>& lose_old, int flags = RAWSTOR_READONLY
    ) {
        rawstor::Target target(rawstd::URI::uriv(object().c_str()));
        auto reader = run(*_queue, target.open(*_queue, flags));
        char buf[6] = {};
        run(*_queue, reader->pread(buf, sizeof(buf), 0));

        decide(
            _elsewhere, RAWSTOR_OBJECT_PHASE_JOINT,
            RAWSTOR_OBJECT_MEMBER_EXCLUDED
        );
        decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
        finish();
        write(*_queue, copy_target(_new), "after!");
        lose_old();

        EXPECT_EQ(run(*_queue, reader->pread(buf, sizeof(buf), 0)), 6u);
        EXPECT_EQ(std::string(buf, sizeof(buf)), "after!");
        EXPECT_THROW(
            run(*_queue, reader->pwrite("write!", 6, 0, true)),
            std::system_error
        );
        run(*_queue, reader->close());
        EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
    }
};

TEST_F(MissedReadOnlyTest, a_read_follows_a_move_off_a_released_copy) {
    read_past_move([this] { release_old(); });
}

TEST_F(MissedReadOnlyTest, a_read_follows_a_move_off_a_dead_ost) {
    read_past_move([this] { _env.stop_ost(); });
}

// The old copy is still there, fenced by the move.
TEST_F(MissedReadOnlyTest, a_read_follows_a_move_off_a_copy_left_behind) {
    read_past_move([] {});
}

// A forced open reads the members as they are, until they are not the chunk's.
TEST_F(MissedReadOnlyTest, a_forced_read_follows_a_move_off_a_released_copy) {
    read_past_move([this] { release_old(); }, RAWSTOR_READONLY | RAWSTOR_FORCE);
}

TEST_F(MissedReadOnlyTest, a_forced_read_follows_a_move_off_a_dead_ost) {
    read_past_move(
        [this] { _env.stop_ost(); }, RAWSTOR_READONLY | RAWSTOR_FORCE
    );
}

TEST_F(
    MissedReadOnlyTest, a_forced_read_follows_a_move_off_a_copy_left_behind
) {
    read_past_move([] {}, RAWSTOR_READONLY | RAWSTOR_FORCE);
}

// The MDS is away when the writer asks it where the chunk went: the writer
// asks again.
TEST_F(MissedMoveTest, a_write_follows_once_the_mds_is_back) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    run(*_queue, writer->pwrite("joint!", 6, 0, true));
    finish();
    rawstor::Target old(rawstd::URI::uriv(copy_target(_old).c_str()));
    run(*_queue, old.remove(*_queue));

    _env.stop_mds();
    EXPECT_THROW(
        run(*_queue, writer->pwrite("lost!!", 6, 0, true)), std::system_error
    );
    _env.start_mds();

    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);
    run(*_queue, writer->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// What was written and not yet flushed is flushed where the chunk went.
TEST_F(MissedMoveTest, a_close_follows_a_move_off_a_released_copy) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));
    decide(
        _elsewhere, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED
    );
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    run(*_queue, writer->pwrite("joint!", 6, 0, false));
    finish();
    release_old();

    EXPECT_NO_THROW(run(*_queue, writer->close()));
    EXPECT_EQ(read(*_queue, copy_target(_new)), "joint!");
}

// The new copy cannot be opened for a while after the change: the write waits
// for it.
TEST_F(MoveTest, a_write_waits_for_a_chunk_that_cannot_be_opened_yet) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    RawstdUUIDString uuid;
    rawstd_uuid_to_string(&_id, &uuid);
    const std::filesystem::path copy =
        std::filesystem::path(_new.path().str()) / uuid;
    const std::filesystem::path parked = copy.string() + ".parked";
    std::filesystem::rename(copy, parked);

    auto one = [&](size_t i) -> rawstd::Task<void> {
        if (i == 0) {
            co_await writer->pwrite("after!", 6, 0, true);
        } else {
            co_await _queue->timeout(200 * 1000);
            std::filesystem::rename(parked, copy);
        }
    };
    run(*_queue, rawstd::gather(2, one));
    run(*_queue, writer->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// The writer opened the chunk with both copies, at the add record, when the
// commit reaches them: the list of members stays.
TEST_F(MoveTest, a_running_writer_on_both_copies_follows_a_move) {
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);

    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);
    run(*_queue, writer->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// Two queues of one process hold the chunk open: once one of them has written
// through the new copy, the other reads and writes there too.
TEST_F(MoveTest, every_queue_follows_a_move) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto first = run(*_queue, target.open(*_queue, 0));
    auto second = run(*_queue, target.open(*_queue, 0));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);

    // Writes under way at the change are all repeated on the new copy.
    const std::string parts = "after!";
    auto write_one = [&](size_t i) {
        return first->pwrite(parts.data() + i, 1, i, false);
    };
    run(*_queue, rawstd::gather(parts.size(), write_one));
    run(*_queue, first->flush());

    std::string held(parts.size(), '\0');
    EXPECT_EQ(run(*_queue, second->pread(held.data(), held.size(), 0)), 6u);
    EXPECT_EQ(held, parts);
    EXPECT_EQ(run(*_queue, second->pwrite("second", 6, 0, true)), 6u);

    run(*_queue, first->close());
    run(*_queue, second->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "second");
    EXPECT_EQ(read(*_queue, copy_target(_old)), "before");
}

// A still names the joint record, which the MDS retains until plan close.
// Following it through A+B must leave the settled writer on B alone.
TEST_F(MoveTest, following_a_joint_record_keeps_the_settled_writer) {
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    settle();

    const rawstd::URI mds(_env.location());
    auto writer =
        run(*_queue,
            rawstor::Chunk::create(*_queue, {_new}, _id, 0, 0, {}, mds));
    auto delayed =
        run(*_queue,
            rawstor::Chunk::create(*_queue, {_old}, _id, 0, 0, {}, mds));
    run(*_queue, delayed->close());
    _env.stop_mds();
    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);
    run(*_queue, writer->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

TEST_F(MoveTest, a_published_move_can_be_opened_while_the_old_writer_is_idle) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto idle = run(*_queue, target.open(*_queue, 0));
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    finish();

    auto current = run(*_queue, target.open(*_queue, 0));
    EXPECT_EQ(run(*_queue, current->pwrite("after!", 6, 0, true)), 6u);
    std::string data(6, '\0');
    EXPECT_EQ(run(*_queue, idle->pread(data.data(), data.size(), 0)), 6u);
    EXPECT_EQ(data, "after!");
    run(*_queue, idle->close());
    run(*_queue, current->close());
}

// The writer learns of a move only after the MDS has retired the revision the
// old copy still names.
TEST_F(MoveTest, a_writer_asleep_through_a_move_follows_it) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    finish();

    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);
    run(*_queue, writer->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// A stale list may no longer have a reachable endpoint at all.
TEST_F(MoveTest, an_open_recovers_without_a_connection_to_the_old_store) {
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    finish();

    const std::vector<rawstd::URI> gone{rawstd::URI("ost://127.0.0.1:1")};
    auto chunk =
        run(*_queue,
            rawstor::Chunk::create(
                *_queue, gone, _id, 0, 0, {}, rawstd::URI(_env.location())
            ));
    EXPECT_EQ(run(*_queue, chunk->pwrite("after!", 6, 0, true)), 6u);
    run(*_queue, chunk->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "after!");
}

// A queue can supersede a chunk just before another queue closes it.
// Without a replacement to flush the writes, clean close must fail.
TEST_F(MoveTest, a_superseded_chunk_cannot_report_a_clean_close) {
    auto pending_queue = rawio::Queue::create(16);
    auto chunk =
        run(*pending_queue, rawstor::Chunk::create(
                                *pending_queue, {_old}, _id, 0, 0, {},
                                rawstd::URI(_env.location())
                            ));
    // Target strips the object path, leaving a trailing slash on the
    // same OST location. Both opens must share the supersession mark.
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    EXPECT_EQ(run(*pending_queue, chunk->pwrite("first!", 6, 0, false)), 6u);
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    // Leave the stale write pending while the other queue reopens.
    auto pending = chunk->pwrite("stale!", 6, 0, false);
    ASSERT_FALSE(pending.done());
    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);
    try {
        run(*pending_queue, chunk->close());
        FAIL() << "clean close skipped the flush";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EIO);
    }
    EXPECT_TRUE(pending.done());
    EXPECT_THROW(pending.get(), std::system_error);
    run(*_queue, writer->close());
}

TEST_F(MoveTest, a_writer_cannot_acknowledge_a_move_without_the_mds) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    _env.stop_mds();

    auto expect_error = [&](auto operation, int expected) {
        try {
            run(*_queue, std::move(operation));
            FAIL() << "operation succeeded on the old copy";
        } catch (const std::system_error& error) {
            EXPECT_EQ(error.code().value(), expected);
        }
    };
    expect_error(writer->pwrite("after!", 6, 0, true), EIO);
    expect_error(writer->flush(), EIO);
    std::string data(6, '\0');
    expect_error(writer->pread(data.data(), data.size(), 0), ESTALE);
    expect_error(writer->close(), EIO);
}

// A queue that wrote nothing since the move finds the old copy gone.
TEST_F(MoveTest, a_queue_follows_a_move_after_the_old_copy_is_gone) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto first = run(*_queue, target.open(*_queue, 0));
    auto second = run(*_queue, target.open(*_queue, 0));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(run(*_queue, first->pwrite("after!", 6, 0, true)), 6u);
    finish();
    rawstor::Target old(rawstd::URI::uriv(copy_target(_old).c_str()));
    run(*_queue, old.remove(*_queue));

    EXPECT_EQ(run(*_queue, second->pwrite("second", 6, 0, true)), 6u);
    run(*_queue, first->close());
    run(*_queue, second->close());
    EXPECT_EQ(read(*_queue, copy_target(_new)), "second");
}

// A flush and a close issued while writes are being repeated wait for them.
TEST_F(MoveTest, a_close_waits_for_writes_under_way_at_a_move) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));

    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);

    const std::string parts = "after!";
    auto one = [&](size_t i) -> rawstd::Task<size_t> {
        if (i < parts.size()) {
            co_return co_await writer->pwrite(parts.data() + i, 1, i, false);
        }
        if (i == parts.size()) {
            co_await writer->flush();
        } else {
            co_await writer->close();
        }
        co_return 0;
    };
    run(*_queue, rawstd::gather(parts.size() + 2, one));

    EXPECT_EQ(read(*_queue, copy_target(_new)), parts);
}

// A mirrored chunk with a witness that a plan takes to three mirrors: the
// witness leaves and a data member is added, of a greater width than the ones
// that stay. The test makes the added copy and writes the register values the
// way an executor would.
class MirrorsTest : public ::testing::Test {
protected:
    rawstor::tests::TmpDir _a;
    rawstor::tests::TmpDir _b;
    rawstor::tests::TmpDir _c;
    rawstor::tests::ObjectEnv _env;
    std::unique_ptr<rawio::Queue> _queue = rawio::Queue::create(16);
    RawstorObjectSpec _spec{};
    RawstdUUID _id = make_id();
    rawstor::mds::Plan _plan{};
    // The members of the add record: the data ones, the witness last.
    rawstor::mds::WireChunkMembership _members;
    size_t _added = 0;
    static constexpr size_t data_members = 3;
    // The voter set of the chunk before the change.
    RawstorObjectVoterSet _source{};

    static rawstor::mdsserver::TopologyOST
    local(const rawstor::tests::TmpDir& dir, const char* id, const char* host) {
        rawstor::mdsserver::TopologyOST ost{};
        if (rawstd_uuid_from_string(&ost.id, id) < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        ost.location = dir.uri();
        ost.weight = 100;
        ost.path[0] = "dc1";
        ost.path[1] = "row1";
        ost.path[2] = "rack1";
        ost.path[3] = host;
        return ost;
    }

    MirrorsTest() :
        _env(
            8998, 8999,
            {local(_a, "018f4e2a-0000-7000-8000-000000000002", "host2"),
             local(_b, "018f4e2a-0000-7000-8000-000000000003", "host3"),
             local(_c, "018f4e2a-0000-7000-8000-000000000004", "host4")}
        ) {
        _spec.size = chunk_size;
        _spec.chunk_size = chunk_size;
        _spec.width = 2;
        _spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
    }

    std::string object() const {
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&_id, &uuid);
        return _env.location() + "/" + uuid;
    }

    std::string copy_target(size_t member) const {
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&_id, &uuid);
        return _members.slots[member].location + "/" + uuid;
    }

    RawstorObjectMeta meta(size_t member) {
        rawstor::Target t(rawstd::URI::uriv(copy_target(member).c_str()));
        return run(*_queue, t.meta(*_queue)).at(0);
    }

    bool witness(size_t member) const {
        return _members.slots[member].member_role == RAWSTOR_MEMBER_WITNESS;
    }

    rawstor::mds::WireChunkMembership members(const uint8_t (&revision)[16]) {
        RawstdUUID id;
        memcpy(id.bytes, revision, sizeof(id.bytes));
        auto mds =
            run(*_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
        rawstor::mds::WireChunkMembership ret =
            run(*_queue, mds->resolve_membership(_id, 0, id));
        run(*_queue, mds->close());
        return ret;
    }

    // Creates the object, with its two copies.
    virtual void create() {
        rawstor::Target target(rawstd::URI::uriv(object().c_str()));
        run(*_queue, target.create(*_queue, _spec));
    }

    void SetUp() override {
        create();
        write(*_queue, object(), "before");

        auto mds =
            run(*_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
        const RawstdUUID operation_id = make_id();
        run(*_queue, mds->operation_start_mirrors(_id, operation_id, 3));
        _plan = run(*_queue, mds->plan_create(_id, 0, operation_id, make_id()));
        run(*_queue, mds->close());

        _members = members(_plan.add_revision.bytes);
        ASSERT_EQ(_members.slots.size(), 4u);
        // Three data members, and the witness last.
        ASSERT_FALSE(witness(2));
        ASSERT_TRUE(witness(3));
        const rawstor::mds::WireChunkMembership before =
            members(_plan.source_revision.bytes);
        ASSERT_EQ(before.slots.size(), 3u);
        for (size_t i = 0; i < _members.slots.size(); ++i) {
            bool stays = false;
            for (const rawstor::mds::WireSlot& slot : before.slots) {
                stays |= slot.location == _members.slots[i].location;
            }
            if (!stays) {
                _added = i;
            }
        }
        const size_t kept = _added == 0 ? 1 : 0;
        const RawstorObjectMeta held = meta(kept);
        _source = held.config.source;

        // The added copy, filled the way a resync would.
        RawstdUUID owner;
        memcpy(owner.bytes, held.account_id, sizeof(owner.bytes));
        RawstorObjectSpec spec = _spec;
        spec.width = 3;
        auto added =
            run(*_queue,
                rawstor::Slot::create(
                    *_queue, rawstd::URI(_members.slots[_added].location)
                ));
        run(*_queue, added->create(_id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
        run(*_queue, added->close());
        write(*_queue, copy_target(_added), "before");
    }

    // Writes the joint or the settled value to every member of it.
    void decide(RawstorObjectMembershipPhase phase) {
        const bool joint = phase == RAWSTOR_OBJECT_PHASE_JOINT;
        const size_t count = joint ? _members.slots.size() : data_members;
        RawstorObjectConfig latest{};
        // Above every ballot the members have seen, the writers' included.
        uint64_t ballot = 0;
        for (size_t i = 0; i < count; ++i) {
            const RawstorObjectMeta held = meta(i);
            if (held.config.epoch > latest.epoch) {
                latest = held.config;
            }
            ballot = std::max(
                {ballot, held.promised.counter + 1, held.accepted.counter + 1}
            );
        }
        for (size_t i = 0; i < count; ++i) {
            const bool added = i == _added;
            const bool gone = joint && witness(i);
            RawstorObjectConfig config = latest;
            config.epoch += 1;
            memcpy(
                config.revision,
                joint ? _plan.joint_revision.bytes
                      : _plan.settled_revision.bytes,
                sizeof(config.revision)
            );
            config.phase = phase;
            memcpy(config.plan_id, _plan.plan_id.bytes, sizeof(config.plan_id));
            config.plan_gen = _plan.generation;
            RawstorObjectVoterSet target{};
            memcpy(
                target.revision, _plan.joint_revision.bytes,
                sizeof(target.revision)
            );
            target.data = 3;
            target.member = !gone;
            if (joint) {
                config.source = _source;
                config.source.member = !added;
                config.target = target;
            } else {
                config.source = target;
                config.target = {};
            }
            config.role = gone ? RAWSTOR_OBJECT_MEMBER_EXCLUDED
                               : RAWSTOR_OBJECT_MEMBER_IN_SYNC;
            rawstor::Target t(rawstd::URI::uriv(copy_target(i).c_str()));
            RawstorObjectMeta reply{};
            ASSERT_TRUE(
                run(*_queue,
                    t.sync_accept(*_queue, 0, {ballot, 1}, {}, config, reply))
            ) << _members.slots[i].location;
        }
    }

    void publish() {
        Connection mds(8998);
        ASSERT_GE(
            mds.request(
                   RAWSTOR_CMD_OBJ_PLAN_PUBLISH,
                   op(_plan.plan_id.bytes, {}, _plan.generation)
            )
                .res,
            0
        );
    }

    // Writes through the object, then checks that every data member of the
    // three mirrors took the write.
    void write_and_check(const std::string& data) {
        write(*_queue, object(), data);
        EXPECT_EQ(read(*_queue, object()), data);
        for (size_t i = 0; i < data_members; ++i) {
            EXPECT_EQ(read(*_queue, copy_target(i), RAWSTOR_FORCE), data)
                << _members.slots[i].location;
        }
    }
};

// A chunk with one of the copies that stay on the OST, which can be stopped.
class CopyOnOstTest : public MirrorsTest {
protected:
    // Placement is by the object's id: ids are drawn until one has a copy on
    // the OST.
    void create() override {
        const int max_tries = 100;
        for (int tries = 1; tries <= max_tries; ++tries) {
            _id = make_id();
            MirrorsTest::create();
            auto mds = run(
                *_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location()))
            );
            const std::vector<rawstd::URI> copies =
                run(*_queue, mds->resolve_targets(_id));
            run(*_queue, mds->close());
            // The data copies come first, the witness last.
            for (size_t i = 0; i < 2; ++i) {
                if (copies.at(i).str().starts_with("ost://")) {
                    return;
                }
            }
            rawstor::Target target(rawstd::URI::uriv(object().c_str()));
            run(*_queue, target.remove(*_queue));
        }
        FAIL() << "no object was placed on the OST";
    }
};

// A published change is settled by a majority of the new copies.
TEST_F(CopyOnOstTest, a_published_plan_is_finished_without_one_of_its_copies) {
    decide(RAWSTOR_OBJECT_PHASE_JOINT);
    auto mds =
        run(*_queue,
            rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
    _plan.state =
        run(*_queue, mds->plan_publish(_plan.plan_id, _plan.generation));
    run(*_queue, mds->close());
    const RawstorObjectMeta before = meta(_added);
    RawstdUUID account;
    memcpy(account.bytes, before.account_id, sizeof(account.bytes));

    _env.stop_ost();
    rawstor::ChunkMove executor(*_queue, rawstd::URI(_env.location()), _plan);
    ASSERT_NO_THROW(run(*_queue, executor.run(account)));
    EXPECT_EQ(
        memcmp(
            meta(_added).config.revision, _plan.settled_revision.bytes,
            sizeof(_plan.settled_revision.bytes)
        ),
        0
    );
}

TEST_F(MirrorsTest, an_unresolved_recovery_voter_preserves_the_quorum) {
    auto record = members(_plan.source_revision.bytes);
    auto& witness = record.slots.back();
    witness.location.clear();
    witness.ost_id = {};
    auto open = [&] {
        std::vector<rawstd::URI> locations;
        for (const auto& slot : record.slots) {
            locations.push_back(rawstor::mds::slot_location(slot));
        }
        return run(
            *_queue,
            rawstor::Chunk::create(
                *_queue, locations, _id, 0, RAWSTOR_READONLY, {},
                rawstd::URI(_env.location()), record.membership.revision
            )
        );
    };
    auto chunk = open();
    std::string data(6, '\0');
    EXPECT_EQ(run(*_queue, chunk->pread(data.data(), data.size(), 0)), 6u);
    EXPECT_EQ(data, "before");
    run(*_queue, chunk->close());
    chunk.reset();

    record.slots[1].location.clear();
    record.slots[1].ost_id = {};
    EXPECT_THROW(open(), std::system_error);
}

TEST_F(MirrorsTest, a_commit_and_its_publication_are_followed) {
    decide(RAWSTOR_OBJECT_PHASE_JOINT);
    write_and_check("after!");
    for (size_t i = 0; i < _members.slots.size(); ++i) {
        EXPECT_EQ(
            memcmp(
                meta(i).config.revision, _plan.joint_revision.bytes,
                sizeof(_plan.joint_revision.bytes)
            ),
            0
        ) << _members.slots[i].location;
    }

    // Three data members, though two of them were made for two mirrors.
    decide(RAWSTOR_OBJECT_PHASE_SETTLED);
    // A forced reader stays on the published members, the witness among them,
    // though their records already count three data members.
    EXPECT_EQ(read(*_queue, object(), RAWSTOR_FORCE), "after!");
    publish();
    write_and_check("again!");
}

// A writer that stays open goes through both changes.
TEST_F(MirrorsTest, a_running_writer_follows_a_commit_and_its_publication) {
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*_queue, target.open(*_queue, 0));
    run(*_queue, writer->pwrite("first!", 6, 0, true));

    decide(RAWSTOR_OBJECT_PHASE_JOINT);
    EXPECT_EQ(run(*_queue, writer->pwrite("after!", 6, 0, true)), 6u);

    decide(RAWSTOR_OBJECT_PHASE_SETTLED);
    publish();
    EXPECT_EQ(run(*_queue, writer->pwrite("again!", 6, 0, true)), 6u);
    run(*_queue, writer->flush());
    run(*_queue, writer->close());

    for (size_t i = 0; i < data_members; ++i) {
        EXPECT_EQ(read(*_queue, copy_target(i), RAWSTOR_FORCE), "again!")
            << _members.slots[i].location;
    }
}

TEST_F(MirrorsTest, concurrent_buffered_writes_follow_membership_changes) {
    auto queue = rawio::Queue::create(128);
    rawstor::Target target(rawstd::URI::uriv(object().c_str()));
    auto writer = run(*queue, target.open(*queue, 0));
    run(*queue, writer->pwrite("first!", 6, 0, false));
    constexpr size_t depth = 8;
    constexpr size_t block_size = 4096;
    std::string expected;
    auto write_batch = [&](char value) {
        std::vector<std::string> blocks;
        expected.clear();
        for (size_t i = 0; i < depth; ++i) {
            blocks.emplace_back(block_size, value + static_cast<char>(i));
            expected += blocks.back();
        }
        auto one = [&](size_t i) -> rawstd::Task<void> {
            EXPECT_EQ(
                co_await writer->pwrite(
                    blocks[i].data(), block_size, i * block_size, false
                ),
                block_size
            );
        };
        run(*queue, rawstd::gather(depth, one));
    };

    decide(RAWSTOR_OBJECT_PHASE_JOINT);
    write_batch('a');
    decide(RAWSTOR_OBJECT_PHASE_SETTLED);
    publish();
    write_batch('k');
    run(*queue, writer->flush());
    run(*queue, writer->close());
    for (size_t i = 0; i < data_members; ++i) {
        rawstor::Target copy(rawstd::URI::uriv(copy_target(i).c_str()));
        auto reader =
            run(*_queue, copy.open(*_queue, RAWSTOR_READONLY | RAWSTOR_FORCE));
        std::string data(expected.size(), '\0');
        EXPECT_EQ(
            run(*_queue, reader->pread(data.data(), data.size(), 0)),
            data.size()
        );
        EXPECT_EQ(data, expected) << _members.slots[i].location;
        run(*_queue, reader->close());
    }
}

} // namespace

namespace {

// Keeps the OST of a store registered and at work for the MDS, on a thread of
// its own.
class RegisteredOst {
private:
    rawstor::ostserver::Registrar _registrar;
    std::thread _thread;

    static rawstor::ostserver::Registrar::Config config(
        const char* id, const std::string& location, const char* domain,
        const std::string& mds
    ) {
        rawstor::ostserver::Registrar::Config ret;
        EXPECT_EQ(rawstd_uuid_from_string(&ret.id, id), 0);
        ret.mds = mds;
        ret.location = location;
        ret.weight = 100;
        ret.domain = domain;
        return ret;
    }

public:
    RegisteredOst(
        const char* id, const std::string& location, const char* domain,
        const std::string& store,
        const std::string& mds = rawstor::tests::loc("mds", 8996)
    ) :
        _registrar(
            config(id, location, domain, mds), rawstd::URI(store), nullptr
        ),
        _thread([this]() { _registrar.loop(); }) {}
    RegisteredOst(const RegisteredOst&) = delete;
    RegisteredOst& operator=(const RegisteredOst&) = delete;

    ~RegisteredOst() {
        _registrar.stop();
        _thread.join();
    }
};

// A second rawstor-ost, on a store of its own.
class SecondOst {
private:
    int _listen_fd;
    int _wake_write_fd = -1;
    std::thread _thread;

protected:
    rawstor::tests::TmpDir _second_store;

public:
    std::string store() const { return _second_store.uri(); }

    explicit SecondOst(unsigned int port = 8988) :
        _listen_fd(
            rawstor::ostserver::Server::bind_listen(
                "127.0.0.1", rawstor::tests::port(port)
            )
        ) {
        rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
        _wake_write_fd = wake.release_write();
        _thread = std::thread([this, wake_fd = wake.release_read(),
                               store = _second_store.uri()]() {
            rawstor::ostserver::Server s(
                64, _listen_fd, store.c_str(), wake_fd
            );
            s.loop();
            close(wake_fd);
        });
    }
    SecondOst(const SecondOst&) = delete;
    SecondOst& operator=(const SecondOst&) = delete;

    ~SecondOst() {
        char byte = 0;
        ssize_t ignored = ::write(_wake_write_fd, &byte, 1);
        (void)ignored;
        _thread.join();
        close(_wake_write_fd);
        close(_listen_fd);
    }
};

bool eventually(const std::function<bool()>& condition) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!condition()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
}

class VersionMoveTest : private SecondOst, public MoveTest {
protected:
    VersionMoveTest() : MoveTest(rawstor::tests::loc("ost", 8988)) {
        _start_operation = false;
    }

    void SetUp() override { prepare(); }
};

// Check the head before reading it: an open for reading may heal a lost copy.
TEST_F(VersionMoveTest, copied_versions_leave_the_destination_clean) {
    std::vector<std::pair<std::string, std::string>> versions;
    for (const char* data : {"first!", "second"}) {
        write(*_queue, object(), data);
        const RawstdUUID id = make_id();
        RawstdUUIDString version;
        rawstd_uuid_to_string(&id, &version);
        ASSERT_GT(create_version(*_queue, object() + "/" + version), 0);
        versions.emplace_back(version, data);
    }
    write(*_queue, object(), "latest");
    const auto changed =
        run(*_queue,
            rawstor::Target(rawstd::URI::uriv(object().c_str()))
                .migrate(*_queue, _old.str(), _new.str(), 1, 1, {}, {}));
    ASSERT_EQ(changed.moved, 1u);
    ASSERT_TRUE(changed.failed.empty());
    ASSERT_TRUE(eventually([&] { return meta(_new).writers == 0; }));
    EXPECT_EQ(meta(_new).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(read(*_queue, copy_target(_new), RAWSTOR_READONLY), "latest");
    for (const auto& [version, data] : versions) {
        EXPECT_EQ(
            read(*_queue, copy_target(_new) + "/" + version, RAWSTOR_READONLY),
            data
        );
    }
}

// A move between two OSTs that the MDS can reach through their registrars,
// left by its executor where each test says.
class PlanEnderTest : private SecondOst, public MoveTest {
protected:
    std::unique_ptr<RegisteredOst> _old_ost;
    std::unique_ptr<RegisteredOst> _new_ost;

protected:
    // The liveness lease must tolerate scheduler pauses during wire setup.
    PlanEnderTest() : MoveTest(rawstor::tests::loc("ost", 8988), 1000) {}

    // The OSTs heartbeat from the start: the MDS places nothing on one it has
    // not heard from for a few intervals.
    void SetUp() override {
        _old_ost = std::make_unique<RegisteredOst>(
            "018f4e2a-0000-7000-8000-000000000001", _old.str(),
            "dc1/row1/rack1/host1", _env.ost_location()
        );
        _new_ost = std::make_unique<RegisteredOst>(
            "018f4e2a-0000-7000-8000-000000000002", _new.str(),
            "dc1/row1/rack1/host2", _second_store.uri()
        );
        ASSERT_TRUE(eventually([&]() {
            return _env.store().backend_available(_local.id);
        }));
        prepare();
    }

    rawstor::mdsserver::PlanState state() {
        return _env.store().find_plan(_plan.plan_id)->state;
    }

    // Lets the MDS end the plan, and waits for it to.
    bool ended_as(rawstor::mdsserver::PlanState expected) {
        _env.start_plan_ender();
        return eventually([&] { return state() == expected; });
    }

    bool released(const rawstd::URI& location) {
        return eventually([&] { return gone(location); });
    }

    bool records(const rawstd::URI& location, const RawstdUUID& revision) {
        return memcmp(
                   meta(location).config.revision, revision.bytes,
                   sizeof(revision.bytes)
               ) == 0;
    }

    void check_writable() {
        EXPECT_EQ(read(*_queue, object()), "before");
        write(*_queue, object(), "after!");
        EXPECT_EQ(read(*_queue, object()), "after!");
    }

    // The operation is over: the object takes another one.
    void check_operation_done() {
        auto mds =
            run(*_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
        EXPECT_NO_THROW(
            run(*_queue, mds->operation_start_mirrors(_id, make_id(), 1))
        );
        run(*_queue, mds->close());
    }
};

TEST_F(PlanEnderTest, a_plan_nothing_was_decided_of_is_aborted) {
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::aborted));
    EXPECT_TRUE(records(_old, _plan.abort_revision));
    check_writable();
    check_operation_done();
}

TEST_F(PlanEnderTest, an_added_copy_is_given_up_and_released) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::aborted));
    EXPECT_TRUE(records(_old, _plan.abort_revision));
    EXPECT_TRUE(released(_new));
    check_writable();
}

// The commit reached no old voter: it is not decided, and is given up.
TEST_F(PlanEnderTest, a_commit_the_old_voters_missed_is_given_up) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::aborted));
    EXPECT_TRUE(records(_old, _plan.abort_revision));
    EXPECT_TRUE(released(_new));
    check_writable();
}

TEST_F(PlanEnderTest, a_commit_an_old_voter_took_is_completed) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::closed));
    EXPECT_TRUE(records(_new, _plan.settled_revision));
    EXPECT_TRUE(released(_old));
    check_writable();
    check_operation_done();
}

// Left between publish and close: only settling and releasing remain.
TEST_F(PlanEnderTest, a_published_plan_is_closed) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    Connection mds(8996);
    ASSERT_GE(
        mds.request(
               RAWSTOR_CMD_OBJ_PLAN_PUBLISH,
               op(_plan.plan_id.bytes, {}, _plan.generation)
        )
            .res,
        0
    );
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::closed));
    EXPECT_TRUE(records(_new, _plan.settled_revision));
    EXPECT_TRUE(released(_old));
    check_writable();
}

// Without a majority of the old voters nothing is decided: the plan waits for
// them to be back.
TEST_F(PlanEnderTest, a_plan_waits_for_a_voter_that_is_away) {
    const uint64_t generation = _plan.generation;
    _old_ost.reset();
    _env.start_plan_ender();
    ASSERT_TRUE(eventually([&] {
        return _env.store().find_plan(_plan.plan_id)->generation > generation;
    }));
    // Longer than a request is waited for.
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(state(), rawstor::mdsserver::PlanState::created);
    _old_ost = std::make_unique<RegisteredOst>(
        "018f4e2a-0000-7000-8000-000000000001", _old.str(),
        "dc1/row1/rack1/host1", _env.ost_location()
    );
    EXPECT_TRUE(eventually([&] {
        return state() == rawstor::mdsserver::PlanState::aborted;
    }));
    check_writable();
}

// An executor that wakes up finds its plan ended and changes nothing.
TEST_F(PlanEnderTest, the_executor_of_an_ended_plan_is_refused) {
    allocate_new();
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::aborted));
    rawstor::ChunkMove executor(*_queue, rawstd::URI(_env.location()), _plan);
    EXPECT_THROW(run(*_queue, executor.run(account())), std::system_error);
    EXPECT_TRUE(records(_old, _plan.abort_revision));
    check_writable();
}

// A writer that keeps the object open keeps writing while the MDS ends the plan
// of the chunk under it.
class PlanEnderWriterTest : public PlanEnderTest {
protected:
    void write_while_ending(rawstor::mdsserver::PlanState expected) {
        rawstor::Target target(rawstd::URI::uriv(object().c_str()));
        auto writer = run(*_queue, target.open(*_queue, 0));
        run(*_queue, writer->pwrite("first!", 6, 0, true));

        _env.start_plan_ender();
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(20);
        unsigned int written = 0;
        std::string last;
        while (state() != expected) {
            ASSERT_LT(std::chrono::steady_clock::now(), deadline);
            last = std::to_string(100000 + written++);
            ASSERT_EQ(
                run(*_queue, writer->pwrite(last.data(), 6, 0, true)), 6u
            );
        }
        last = "last!!";
        ASSERT_EQ(run(*_queue, writer->pwrite(last.data(), 6, 0, true)), 6u);
        run(*_queue, writer->close());
        EXPECT_EQ(read(*_queue, object()), last);
    }
};

TEST_F(PlanEnderWriterTest, a_writer_goes_on_while_a_plan_is_given_up) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    write_while_ending(rawstor::mdsserver::PlanState::aborted);
    EXPECT_TRUE(released(_new));
}

TEST_F(PlanEnderWriterTest, a_writer_follows_a_commit_the_mds_completes) {
    allocate_new();
    decide(_old, RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_new, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decide(_old, RAWSTOR_OBJECT_PHASE_JOINT, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    write_while_ending(rawstor::mdsserver::PlanState::closed);
    EXPECT_EQ(read(*_queue, copy_target(_new)), "last!!");
    EXPECT_TRUE(released(_old));
}

// The requests of a round are held in memory: a restarted MDS asks again.
TEST_F(PlanEnderTest, an_mds_restarted_amid_a_round_ends_the_plan) {
    _old_ost.reset();
    const uint64_t generation = _plan.generation;
    _env.start_plan_ender();
    ASSERT_TRUE(eventually([&] {
        return _env.store().find_plan(_plan.plan_id)->generation > generation;
    }));
    _env.stop_mds();
    _env.start_mds();
    _old_ost = std::make_unique<RegisteredOst>(
        "018f4e2a-0000-7000-8000-000000000001", _old.str(),
        "dc1/row1/rack1/host1", _env.ost_location()
    );
    ASSERT_TRUE(ended_as(rawstor::mdsserver::PlanState::aborted));
    check_writable();
    check_operation_done();
}

// A chunk of two copies and a witness on the MDS, over three OSTs that take
// data: one of them is where a copy can move to.
class MirrorEnderTest : public ::testing::Test {
private:
    SecondOst _second{8962};
    SecondOst _third{8963};

    static std::vector<rawstor::mdsserver::TopologyOST> topology() {
        auto backend = [](const char* id, unsigned int port, const char* host,
                          rawstor::mdsserver::Role role) {
            rawstor::mdsserver::TopologyOST ret{};
            EXPECT_EQ(rawstd_uuid_from_string(&ret.id, id), 0);
            ret.location = rawstor::tests::loc("ost", port);
            ret.roles = {role};
            ret.weight = 100;
            ret.path[0] = "dc1";
            ret.path[1] = "row1";
            ret.path[2] = "rack1";
            ret.path[3] = host;
            return ret;
        };
        return {
            backend(
                "018f4e2a-0000-7000-8000-000000000002", 8962, "host2",
                rawstor::mdsserver::Role::Data
            ),
            backend(
                "018f4e2a-0000-7000-8000-000000000003", 8963, "host3",
                rawstor::mdsserver::Role::Data
            ),
            backend(
                "018f4e2a-0000-7000-8000-000000000004", 8960, "host4",
                rawstor::mdsserver::Role::Witness
            )
        };
    }

protected:
    rawstor::tests::ObjectEnv _env{8960, 8961, topology(), 1, 200};
    std::unique_ptr<rawio::Queue> _queue = rawio::Queue::create(16);
    RawstdUUID _id = make_id();
    std::string _object;
    std::unique_ptr<rawstor::Slot> _mds;
    // By the port of the OST's location.
    std::map<unsigned int, std::unique_ptr<RegisteredOst>> _osts;

    void TearDown() override {
        if (_mds) {
            run(*_queue, _mds->close());
        }
    }

    static std::string location_of(unsigned int port) {
        return rawstor::tests::loc("ost", port);
    }

    void start_ost(unsigned int port) {
        const std::map<unsigned int, std::pair<const char*, const char*>> ids =
            {{8961,
              {"018f4e2a-0000-7000-8000-000000000001", "dc1/row1/rack1/host1"}},
             {8962,
              {"018f4e2a-0000-7000-8000-000000000002", "dc1/row1/rack1/host2"}},
             {8963,
              {"018f4e2a-0000-7000-8000-000000000003",
               "dc1/row1/rack1/host3"}}};
        const std::string store = port == 8961   ? _env.ost_location()
                                  : port == 8962 ? _second.store()
                                                 : _third.store();
        _osts[port] = std::make_unique<RegisteredOst>(
            ids.at(port).first, location_of(port), ids.at(port).second, store,
            rawstor::tests::loc("mds", 8960)
        );
    }

    // The OSTs heartbeat from the start: the MDS places nothing on one it has
    // not heard from for a few intervals.
    void create(unsigned int width) {
        for (unsigned int port : {8961u, 8962u, 8963u}) {
            start_ost(port);
        }
        _mds =
            run(*_queue,
                rawstor::Slot::create(*_queue, rawstd::URI(_env.location())));
        RawstorObjectSpec spec{};
        spec.size = chunk_size;
        spec.chunk_size = chunk_size;
        spec.width = width;
        spec.failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
        // Placement is by the object's id, and a witness may land on an OST
        // too: ids are drawn until the MDS holds it.
        for (int tries = 1;; ++tries) {
            _id = make_id();
            RawstdUUIDString uuid;
            rawstd_uuid_to_string(&_id, &uuid);
            _object = _env.location() + "/" + uuid;
            rawstor::Target t(rawstd::URI::uriv(_object.c_str()));
            run(*_queue, t.create(*_queue, spec));
            if (width % 2 != 0 || witness_location() == location_of(8960)) {
                break;
            }
            run(*_queue, t.remove(*_queue));
            ASSERT_LT(tries, 100) << "no witness was placed on the MDS";
        }
        write(*_queue, _object, "mirror");
    }

    std::string witness_location() {
        for (const auto& slot :
             run(*_queue, _mds->resolve_membership(_id, 0, {})).slots) {
            if (slot.member_role == RAWSTOR_MEMBER_WITNESS) {
                const std::string location =
                    rawstor::mds::slot_location(slot).str();
                return location.substr(0, location_of(8960).size());
            }
        }
        return {};
    }

    // The ports of the OSTs holding a data copy of the chunk.
    std::vector<unsigned int> data_ports() {
        std::vector<unsigned int> ret;
        for (const auto& slot :
             run(*_queue, _mds->resolve_membership(_id, 0, {})).slots) {
            if (slot.member_role != RAWSTOR_MEMBER_DATA) {
                continue;
            }
            const std::string location =
                rawstor::mds::slot_location(slot).str();
            for (unsigned int port : {8961u, 8962u, 8963u}) {
                if (location.starts_with(location_of(port))) {
                    ret.push_back(port);
                }
            }
        }
        return ret;
    }

    rawstor::mds::Plan plan(const RawstdUUID& operation) {
        return run(*_queue, _mds->plan_create(_id, 0, operation, make_id()));
    }

    rawstor::mdsserver::PlanState state(const rawstor::mds::Plan& plan) {
        return _env.store().find_plan(plan.plan_id)->state;
    }

    void check_whole() {
        EXPECT_EQ(read(*_queue, _object), "mirror");
        write(*_queue, _object, "again!");
        EXPECT_EQ(read(*_queue, _object), "again!");
        // The operation is over: the object takes another one.
        EXPECT_NO_THROW(
            run(*_queue, _mds->operation_start_mirrors(_id, make_id(), 1))
        );
    }
};

// With one of the two copies away, the other and the witness the MDS holds
// are the majority that decides; with both away there is none.
TEST_F(MirrorEnderTest, the_witness_on_the_mds_makes_the_majority) {
    create(2);
    const std::vector<unsigned int> ports = data_ports();
    ASSERT_EQ(ports.size(), 2u);
    const unsigned int spare = 8961 + 8962 + 8963 - ports[0] - ports[1];
    const RawstdUUID operation = make_id();
    run(*_queue, _mds->operation_start_migrate(
                     _id, operation, location_of(ports[0]), location_of(spare)
                 ));
    const rawstor::mds::Plan moving = plan(operation);
    _osts.erase(ports[0]);
    _osts.erase(ports[1]);

    _env.start_plan_ender();
    ASSERT_TRUE(eventually([&] {
        return _env.store().find_plan(moving.plan_id)->generation >
               moving.generation;
    }));
    // Longer than a request is waited for.
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_EQ(state(moving), rawstor::mdsserver::PlanState::created);

    start_ost(ports[1]);
    ASSERT_TRUE(eventually([&] {
        return state(moving) == rawstor::mdsserver::PlanState::aborted;
    }));
    start_ost(ports[0]);
    check_whole();
}

// A change of mirrors left before it decided anything, adding a copy and a
// witness.
TEST_F(MirrorEnderTest, an_abandoned_change_of_mirrors_is_given_up) {
    create(1);
    const RawstdUUID operation = make_id();
    run(*_queue, _mds->operation_start_mirrors(_id, operation, 2));
    const rawstor::mds::Plan adding = plan(operation);

    _env.start_plan_ender();
    ASSERT_TRUE(eventually([&] {
        return state(adding) == rawstor::mdsserver::PlanState::aborted;
    }));
    EXPECT_EQ(data_ports().size(), 1u);
    check_whole();
}

} // namespace
