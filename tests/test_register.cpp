#include "opts.h"
#include "ports.hpp"
#include "register.hpp"
#include "revision.hpp"
#include "server.hpp"
#include "session.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <atomic>
#include <cstring>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

/*
 * The requests of a chunk's configuration register (docs/multiattach.md,
 * "The register"): SYNC_PREPARE/SYNC_ACCEPT against one member, reached
 * through Target as rawstor_target_sync_prepare()/_accept() reach it.
 */

namespace {

template <typename T>
T run(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    return t.get();
}

void run(rawio::Queue& q, rawstd::Task<void> t) {
    while (!t.done()) {
        q.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    t.get();
}

RawstdUUID new_id() {
    RawstdUUID id;
    if (rawstd_uuid7_init(&id) != 0) {
        throw std::runtime_error("rawstd_uuid7_init() failed");
    }
    return id;
}

std::string id_string(const RawstdUUID& id) {
    RawstdUUIDString s;
    rawstd_uuid_to_string(&id, &s);
    return s;
}

} // namespace

// A file:// copy is a member of its own: the register requests act on its
// record directly, in this process.
TEST(RegisterTest, file_member_promises_and_accepts) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    RawstdUUID id = new_id();
    rawstor::Target target(
        {rawstd::URI(rawstd::URI(dir.uri()), id_string(id))}
    );
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 2,
        .failure_domain = RAWSTOR_OBJ_DOMAIN_RACK,
    };
    run(*queue, target.create(*queue, spec));

    RawstorObjectMeta reply{};
    bool accepted = run(*queue, target.sync_prepare(*queue, 0, {4, 1}, reply));
    EXPECT_TRUE(accepted);
    EXPECT_EQ(reply.promised.counter, 4u);

    accepted = run(*queue, target.sync_prepare(*queue, 0, {3, 9}, reply));
    EXPECT_FALSE(accepted);
    EXPECT_EQ(reply.promised.counter, 4u);
    EXPECT_EQ(reply.promised.proposer, 1u);

    RawstorObjectConfig config{};
    config.epoch = 9;
    config.sync_history[0] = 0x99;
    config.resync_owner = 1;
    config.resync_renewal = 0xfedcba98;
    config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    accepted =
        run(*queue,
            target.sync_accept(*queue, 0, {4, 1}, {5, 1}, config, reply));
    EXPECT_TRUE(accepted);

    // What the member persisted, read back the ordinary way.
    RawstorObjectMeta meta =
        run(*queue, run(*queue, target.chunks(*queue)).front().meta(*queue))
            .front();
    // The policy the copy was created under outlives a rewrite of its record.
    EXPECT_EQ(meta.spec.stripe_width, 2u);
    EXPECT_EQ(meta.spec.failure_domain, (unsigned int)RAWSTOR_OBJ_DOMAIN_RACK);
    EXPECT_EQ(meta.config.epoch, 9u);
    EXPECT_EQ(meta.config.sync_history[0], 0x99u);
    EXPECT_EQ(meta.config.resync_owner, 1u);
    EXPECT_EQ(meta.config.resync_renewal, 0xfedcba98u);
    EXPECT_EQ(meta.accepted.counter, 4u);
    EXPECT_EQ(meta.promised.counter, 5u);

    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);

    // A ballot below the promise is refused, and the member keeps what it
    // holds.
    config.epoch = 10;
    EXPECT_FALSE(
        run(*queue, target.sync_accept(*queue, 0, {4, 9}, {}, config, reply))
    );
    EXPECT_EQ(reply.config.epoch, 9u);
    meta = run(*queue, run(*queue, target.chunks(*queue)).front().meta(*queue))
               .front();
    EXPECT_EQ(meta.config.epoch, 9u);
    EXPECT_EQ(meta.promised.counter, 5u);
    EXPECT_EQ(meta.accepted.counter, 4u);
    EXPECT_FALSE(run(*queue, target.sync_prepare(*queue, 0, {4, 9}, reply)));
}

// A member takes a value that changes the membership its record refers to,
// its own `member` bits included, only with a higher epoch, as it takes a new
// role; a health change keeps the membership at a higher epoch.
TEST(RegisterTest, file_member_takes_a_new_membership_with_a_higher_epoch) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    RawstdUUID id = new_id();
    rawstor::Target target(
        {rawstd::URI(rawstd::URI(dir.uri()), id_string(id))}
    );
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));
    auto record = [&] {
        return run(*queue,
                   run(*queue, target.chunks(*queue)).front().meta(*queue))
            .front();
    };
    auto accept = [&](const RawstorObjectConfig& config) {
        RawstorObjectMeta reply{};
        return run(
            *queue,
            target.sync_accept(
                *queue, 0, rawstor::tests::above(record()), {}, config, reply
            )
        );
    };

    const RawstorObjectConfig created = record().config;
    ASSERT_GT(created.epoch, 0u);
    EXPECT_TRUE(rawstor_object_uuid_nil(created.revision));

    RawstorObjectConfig managed = created;
    rawstor::tests::set_uuid(managed.revision, 1);
    managed.source = rawstor::tests::voter_set(1, 1, 0, 1);
    EXPECT_FALSE(accept(managed));
    EXPECT_TRUE(rawstor_object_uuid_nil(record().config.revision));

    ++managed.epoch;
    EXPECT_TRUE(accept(managed));
    RawstorObjectConfig recorded = record().config;
    EXPECT_TRUE(rawstor_object_same_membership(&recorded, &managed, 1));

    RawstorObjectConfig not_a_member = managed;
    not_a_member.source.member = 0;
    EXPECT_FALSE(accept(not_a_member));
    EXPECT_EQ(record().config.source.member, 1u);

    RawstorObjectConfig health = managed;
    ++health.epoch;
    health.sync_history[1] = health.sync_history[0];
    health.sync_history[0] = 0x42;
    EXPECT_TRUE(accept(health));
    recorded = record().config;
    EXPECT_EQ(recorded.sync_history[0], 0x42u);
    EXPECT_TRUE(rawstor_object_same_membership(&recorded, &managed, 1));

    RawstorObjectConfig malformed = health;
    ++malformed.epoch;
    malformed.phase = RAWSTOR_OBJECT_PHASE_JOINT;
    try {
        accept(malformed);
        ADD_FAILURE() << "accepted";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
}

// A request may move a member's counters forward by a bounded amount: a
// peer cannot exhaust the counter space, which no proposer could recover
// from. The bound is counted from what the member holds.
TEST(RegisterTest, file_member_refuses_a_ballot_beyond_its_reach) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    RawstdUUID id = new_id();
    rawstor::Target target(
        {rawstd::URI(rawstd::URI(dir.uri()), id_string(id))}
    );
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    const uint64_t jump = uint64_t(1) << 28;
    auto error_of = [&](rawstd::Task<bool> task) {
        try {
            run(*queue, std::move(task));
        } catch (const std::system_error& e) {
            return e.code().value();
        }
        return 0;
    };
    RawstorObjectMeta reply{};
    RawstorObjectConfig config{};

    // Just beyond the reach of a member holding the decision that created it,
    // under ballot 1.
    EXPECT_EQ(
        error_of(target.sync_prepare(*queue, 0, {jump + 2, 1}, reply)), EINVAL
    );
    EXPECT_EQ(
        error_of(
            target.sync_accept(*queue, 0, {jump + 2, 1}, {}, config, reply)
        ),
        EINVAL
    );
    // The next ballot to promise is bound the same way.
    EXPECT_EQ(
        error_of(
            target.sync_accept(*queue, 0, {1, 1}, {jump + 2, 1}, config, reply)
        ),
        EINVAL
    );
    RawstorObjectMeta meta = run(*queue, target.meta(*queue)).front();
    EXPECT_EQ(meta.promised.counter, 1u);
    EXPECT_EQ(meta.accepted.counter, 1u);

    // Exactly the reach is granted, and the reach moves with the member.
    EXPECT_TRUE(
        run(*queue, target.sync_prepare(*queue, 0, {jump + 1, 1}, reply))
    );
    EXPECT_EQ(reply.promised.counter, jump + 1);
    EXPECT_EQ(
        error_of(target.sync_prepare(*queue, 0, {2 * jump + 2, 1}, reply)),
        EINVAL
    );
    EXPECT_TRUE(
        run(*queue, target.sync_prepare(*queue, 0, {2 * jump + 1, 1}, reply))
    );
}

// An ost:// member: the request goes out as SYNC_ACCEPT with every field
// of the value, and the member's reply -- here a refusal -- comes back
// with its record.
TEST(RegisterTest, ost_member_request_and_reply) {
    rawstor::tests::Server server(8753, 256);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    RawstdUUID id = new_id();
    rawstor::Target target(
        {rawstd::URI(
             rawstd::URI((rawstor::tests::loc("ost", 8754))), id_string(id)
         ),
         rawstd::URI(
             rawstd::URI((rawstor::tests::loc("ost", 8753))), id_string(id)
         )}
    );

    // Accepts the connection the request below opens; left open for the
    // whole test.
    rawstor::tests::Session session(server);

    RawstorFrameMetaPayload meta{};
    meta.member_role = RAWSTOR_MEMBER_DATA;
    meta.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    meta.width = 3;
    session.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);

    RawstorFrameSyncPropose seen{};
    std::atomic<bool> got{false};
    server.read(
        "SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
        [&seen, &got](const void* buf) {
            memcpy(&seen, buf, sizeof(seen));
            got = true;
        }
    );

    RawstorObjectConfig config{};
    config.epoch = 3;
    config.sync_history[0] = 0x33;
    config.sync_history[1] = 0x22;
    config.resync_owner = 0x77;
    config.resync_renewal = 0x89abcdef;
    config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;
    rawstor::tests::set_uuid(config.revision, 12);
    config.source = rawstor::tests::voter_set(12, 2, 1, 1);
    RawstorObjectMeta reply{};
    rawstd::Task<bool> task =
        target.sync_accept(*queue, 1, {5, 0x77}, {6, 0x77}, config, reply);

    for (int i = 0; i < 5000 && !got; ++i) {
        try {
            queue->wait_timeout(1);
        } catch (const std::exception&) {
        }
    }
    ASSERT_TRUE(got);
    EXPECT_EQ(seen.head.cmd, RAWSTOR_CMD_SYNC_ACCEPT);
    EXPECT_EQ(memcmp(seen.payload.object_id, id.bytes, sizeof(id.bytes)), 0);
    EXPECT_EQ(seen.payload.ballot.counter, 5u);
    EXPECT_EQ(seen.payload.next.counter, 6u);
    EXPECT_EQ(seen.payload.config.epoch, 3u);
    EXPECT_EQ(seen.payload.config.sync_history[1], 0x22u);
    EXPECT_EQ(seen.payload.config.resync_owner, 0x77u);
    EXPECT_EQ(seen.payload.config.resync_renewal, 0x89abcdefu);
    EXPECT_EQ(seen.payload.config.role, RAWSTOR_OBJECT_MEMBER_SYNCING);
    uint8_t revision[16];
    rawstor::tests::set_uuid(revision, 12);
    EXPECT_EQ(
        memcmp(seen.payload.config.revision, revision, sizeof(revision)), 0
    );
    EXPECT_EQ(seen.payload.config.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_EQ(seen.payload.config.source.data, 2u);
    EXPECT_EQ(seen.payload.config.source.witnesses, 1u);
    EXPECT_EQ(seen.payload.config.source.member, 1u);

    struct {
        RawstorFrameResponse response;
        RawstorFrameSyncReplyPayload reply;
    } __attribute__((packed)) out{};
    out.response.head = {
        .magic = RAWSTOR_MAGIC,
        .cmd = RAWSTOR_CMD_SYNC_ACCEPT,
        .cid = seen.head.cid,
    };
    out.response.body.res = static_cast<int32_t>(sizeof(out.reply));
    out.reply.ok = 0;
    out.reply.meta.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    out.reply.meta.member_role = RAWSTOR_MEMBER_DATA;
    out.reply.meta.width = 3;
    out.reply.meta.writers = 4;
    out.reply.meta.config.epoch = 8;
    out.reply.meta.config.resync_renewal = 0xfedcba98;
    out.reply.meta.config.role = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    rawstor::tests::set_uuid(out.reply.meta.config.revision, 13);
    rawstor::tests::set_uuid(out.reply.meta.config.source.revision, 12);
    out.reply.meta.config.source.data = 2;
    out.reply.meta.config.source.witnesses = 1;
    out.reply.meta.promised = {9, 0x11};
    out.reply.meta.accepted = {8, 0x11};
    server.write("SYNC_ACCEPT >>>", &out, sizeof(out));

    bool accepted = run(*queue, std::move(task));
    EXPECT_FALSE(accepted);
    EXPECT_EQ(reply.config.epoch, 8u);
    EXPECT_EQ(reply.config.resync_renewal, 0xfedcba98u);
    EXPECT_EQ(reply.writers, 4u);
    EXPECT_EQ(reply.promised.counter, 9u);
    EXPECT_EQ(reply.accepted.proposer, 0x11u);
    EXPECT_EQ(reply.config.role, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    uint8_t thirteen[16];
    uint8_t twelve[16];
    rawstor::tests::set_uuid(thirteen, 13);
    rawstor::tests::set_uuid(twelve, 12);
    EXPECT_EQ(memcmp(reply.config.revision, thirteen, 16), 0);
    EXPECT_EQ(memcmp(reply.config.source.revision, twelve, 16), 0);
    EXPECT_EQ(reply.config.source.member, 0u);
}

TEST(RegisterTest, c_api_reports_acceptance_refusal_and_errors_in_result) {
    rawstor::tests::TmpDir dir;
    auto queue = rawio::Queue::create(64);
    RawstdUUID id = new_id();
    std::string uri = dir.uri() + "/" + id_string(id);
    rawstor::Target target({rawstd::URI(uri)});
    RawstorObjectSpec spec{
        .size = 4096,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0
    };
    run(*queue, target.create(*queue, spec));
    RawstorObjectMeta meta{};
    std::optional<ssize_t> result;
    auto cb = [](ssize_t value, void* data) {
        *static_cast<std::optional<ssize_t>*>(data) = value;
        return 0;
    };
    auto wait = [&] {
        while (!result) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        ssize_t value = *result;
        result.reset();
        return value;
    };
    RawstorObjectBallot ballot{4, 1};
    ASSERT_EQ(
        rawstor_target_sync_prepare(
            queue.get(), uri.c_str(), 0, &ballot, &meta, cb, &result
        ),
        0
    );
    EXPECT_EQ(wait(), 1);
    EXPECT_EQ(meta.promised.counter, 4u);
    ballot = {3, 9};
    ASSERT_EQ(
        rawstor_target_sync_prepare(
            queue.get(), uri.c_str(), 0, &ballot, &meta, cb, &result
        ),
        0
    );
    EXPECT_EQ(wait(), 0);
    EXPECT_EQ(meta.promised.counter, 4u);
    EXPECT_EQ(meta.promised.proposer, 1u);

    ballot = {4, 1};
    RawstorObjectBallot next{5, 1};
    RawstorObjectConfig config{};
    config.epoch = 9;
    config.sync_history[0] = 42;
    ASSERT_EQ(
        rawstor_target_sync_accept(
            queue.get(), uri.c_str(), 0, &ballot, &next, &config, &meta, cb,
            &result
        ),
        0
    );
    EXPECT_EQ(wait(), 1);
    EXPECT_EQ(meta.config.epoch, 9u);
    EXPECT_EQ(meta.config.sync_history[0], 42u);
    EXPECT_EQ(meta.accepted.counter, 4u);
    ASSERT_EQ(
        rawstor_target_sync_accept(
            queue.get(), uri.c_str(), 0, &ballot, &next, &config, &meta, cb,
            &result
        ),
        0
    );
    EXPECT_EQ(wait(), 0);
    EXPECT_EQ(meta.promised.counter, 5u);
    EXPECT_EQ(meta.config.sync_history[0], 42u);

    std::string missing = dir.uri() + "/" + id_string(new_id());
    ASSERT_EQ(
        rawstor_target_sync_prepare(
            queue.get(), missing.c_str(), 0, &ballot, &meta, cb, &result
        ),
        0
    );
    EXPECT_EQ(wait(), -ENOENT);
}
