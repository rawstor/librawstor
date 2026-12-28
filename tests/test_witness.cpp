#include "backend.hpp"
#include "location.hpp"
#include "object.hpp"
#include "object_env.hpp"
#include "opts.h"
#include "owner.hpp"
#include "ports.hpp"
#include "register.hpp"
#include "server.hpp"
#include "session.hpp"
#include "slot.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <atomic>
#include <barrier>
#include <filesystem>
#include <gtest/gtest.h>
#include <memory>
#include <optional>
#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>
#include <rawstor/rawstor.h>
#include <rawstor/target.h>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>

namespace {
template <typename T>
T run(rawio::Queue& queue, rawstd::Task<T> task) {
    while (!task.done()) {
        queue.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    if constexpr (std::is_void_v<T>) {
        task.get();
    } else {
        return task.get();
    }
}
rawstd::Task<void> pause(rawio::Queue& queue) {
    co_await queue.timeout(1000);
}

RawstdUUID new_id() {
    RawstdUUID id{};
    if (rawstd_uuid7_init(&id) != 0) {
        throw std::runtime_error("uuid");
    }
    return id;
}
std::string id_string(const RawstdUUID& id) {
    RawstdUUIDString text;
    rawstd_uuid_to_string(&id, &text);
    return text;
}
class HiddenLocation {
    std::filesystem::path _path;
    std::filesystem::path _offline;

public:
    explicit HiddenLocation(const rawstor::tests::TmpDir& dir) :
        _path(dir.path()),
        _offline(dir.path().string() + "-offline") {
        std::filesystem::rename(_path, _offline);
    }
    ~HiddenLocation() { std::filesystem::rename(_offline, _path); }
};
class WitnessTest : public testing::Test {
protected:
    rawstor::tests::TmpDir a, b, w;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(128);
    RawstdUUID id = new_id();
    RawstorObjectSpec spec{};
    std::unique_ptr<rawstor::Target> target;
    std::string witness;
    void
    create(const std::string& witness_uri = "", const std::string& b_uri = "") {
        witness = witness_uri.empty() ? w.uri() : witness_uri;
        spec.size = 65536;
        spec.width = 2;
        target = std::make_unique<rawstor::Target>(std::vector<rawstd::URI>{
            rawstd::URI(a.uri() + "/" + id_string(id)),
            rawstd::URI(
                (b_uri.empty() ? b.uri() : b_uri) + "/" + id_string(id)
            ),
            rawstd::URI(witness + "/" + id_string(id) + "/0")
        });
        run(*queue, target->create(*queue, spec));
    }
    void create_four(const std::string& c_uri, const std::string& d_uri) {
        witness = w.uri();
        spec.size = 65536;
        spec.width = 4;
        target = std::make_unique<rawstor::Target>(std::vector<rawstd::URI>{
            rawstd::URI(a.uri() + "/" + id_string(id)),
            rawstd::URI(b.uri() + "/" + id_string(id)),
            rawstd::URI(c_uri + "/" + id_string(id)),
            rawstd::URI(d_uri + "/" + id_string(id)),
            rawstd::URI(witness + "/" + id_string(id) + "/0")
        });
        run(*queue, target->create(*queue, spec));
    }
    void write(rawstor::Object& object, const std::string& value = "hello") {
        EXPECT_EQ(
            run(*queue, object.pwrite(value.data(), value.size(), 0, false)),
            value.size()
        );
    }
    void seed() {
        auto object = run(*queue, target->open(*queue, 0));
        write(*object);
        run(*queue, object->close(true));
    }
    std::vector<RawstorObjectMeta> metas() {
        return run(
            *queue, run(*queue, target->chunks(*queue)).front().meta(*queue)
        );
    }
    rawstor::tests::Configuration proposed_config() {
        const auto records = metas();
        rawstor::tests::Configuration config = records.front().config;
        ++config.config.epoch;
        config.roles.resize(records.size());
        for (size_t i = 0; i < records.size(); ++i) {
            config.roles[i] = records[i].config.role;
        }
        return config;
    }
    void set_witness_config(rawstor::tests::Configuration config) {
        auto slot =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
        if (config.config.epoch == 0) {
            run(*queue, slot->remove(id, 0));
            run(*queue, slot->create(
                            id, 0, spec, RAWSTOR_MEMBER_WITNESS,
                            rawstor::tests::default_owner()
                        ));
        } else {
            run(*queue,
                rawstor::tests::force_config(
                    *slot, id, 0, static_cast<uint8_t>(spec.width), config
                ));
        }
        run(*queue, slot->close());
    }
    void refused() {
        try {
            auto object = run(*queue, target->open(*queue, 0));
            run(*queue, object->close(false));
            FAIL() << "unsafe open succeeded";
        } catch (const std::system_error& e) {
            EXPECT_TRUE(
                e.code().value() == ENOTCONN ||
                e.code().value() == ENOTRECOVERABLE
            ) << e.what();
        }
    }
};
} // namespace

// A release bounded by a plan takes only a copy that names that plan, or that
// has no record yet.
TEST_F(WitnessTest, a_bounded_release_takes_the_copy_of_its_plan_only) {
    rawstor::tests::ObjectEnv servers(29605, 29606);
    spec.size = 65536;
    spec.width = 1;
    const RawstdUUID plan = new_id();
    const RawstdUUID other = new_id();
    for (const std::string& location :
         {a.uri(), std::string((rawstor::tests::loc("ost", 29606)))}) {
        SCOPED_TRACE(location);
        id = new_id();
        auto slot =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(location)));
        auto allocate = [&] {
            run(*queue, slot->create(
                            id, 0, spec, RAWSTOR_MEMBER_DATA,
                            rawstor::tests::default_owner()
                        ));
        };

        allocate();
        run(*queue, slot->release(id, 0, other));
        EXPECT_THROW(run(*queue, slot->meta(id, 0)), std::system_error);

        allocate();
        rawstor::tests::Configuration config{};
        config.config.epoch = 1;
        const RawstdUUID revision = new_id();
        memcpy(config.config.revision, revision.bytes, 16);
        memcpy(config.config.source.revision, revision.bytes, 16);
        config.config.source.data = 1;
        config.config.source.member = 1;
        memcpy(config.config.plan_id, plan.bytes, 16);
        config.roles = {RAWSTOR_OBJECT_MEMBER_IN_SYNC};
        run(*queue, rawstor::tests::force_config(*slot, id, 0, 0, config));

        try {
            run(*queue, slot->release(id, 0, other));
            ADD_FAILURE() << "another plan released the copy";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ESTALE);
        }
        EXPECT_EQ(run(*queue, slot->meta(id, 0)).size(), 1u);
        run(*queue, slot->release(id, 0, plan));
        EXPECT_THROW(run(*queue, slot->meta(id, 0)), std::system_error);
        run(*queue, slot->close());
    }
}

// A copy owed as a release goes only while the debt is confirmed, under the
// lock of its record.
TEST_F(WitnessTest, an_owed_copy_is_removed_only_while_it_is_owed) {
    spec.size = 65536;
    spec.width = 1;
    id = new_id();
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(a.uri())));
    run(*queue,
        slot->create(
            id, 0, spec, RAWSTOR_MEMBER_DATA, rawstor::tests::default_owner()
        ));
    auto answer = [](bool owed) -> std::function<rawstd::Task<bool>()> {
        return [owed]() -> rawstd::Task<bool> { co_return owed; };
    };

    EXPECT_FALSE(run(*queue, slot->remove_owed(id, 0, answer(false))));
    EXPECT_EQ(run(*queue, slot->meta(id, 0)).size(), 1u);
    EXPECT_TRUE(run(*queue, slot->remove_owed(id, 0, answer(true))));
    EXPECT_THROW(run(*queue, slot->meta(id, 0)), std::system_error);
    // Gone already: the debt is paid.
    EXPECT_TRUE(run(*queue, slot->remove_owed(id, 0, answer(true))));
    run(*queue, slot->close());
}

// The debt is confirmed with the copy gone already and paid right after: an
// allocation that comes then is not taken for the owed copy.
TEST_F(WitnessTest, an_allocation_waits_for_the_removal_of_an_owed_copy) {
    spec.size = 65536;
    spec.width = 1;
    id = new_id();
    auto collector =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(a.uri())));
    auto executor =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(a.uri())));
    // create() takes its arguments by reference and outlives the expression
    // that starts it here.
    const RawstdUUID owner = rawstor::tests::default_owner();
    std::optional<rawstd::Task<void>> allocation;
    auto owed = [&]() -> rawstd::Task<bool> {
        allocation.emplace(
            executor->create(id, 0, spec, RAWSTOR_MEMBER_DATA, owner)
        );
        // Long enough for an allocation that nothing holds back.
        co_await queue->timeout(100000);
        co_return true;
    };

    EXPECT_TRUE(run(*queue, collector->remove_owed(id, 0, owed)));
    run(*queue, std::move(*allocation));
    EXPECT_EQ(run(*queue, executor->meta(id, 0)).size(), 1u);
    run(*queue, collector->close());
    run(*queue, executor->close());
}

TEST_F(WitnessTest, metadata_only_creation_and_clean_close) {
    create();
    seed();
    auto metadata = metas();
    ASSERT_EQ(metadata.size(), 3u);
    EXPECT_EQ(metadata[2].member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(metadata[2].spec.size, spec.size);
    EXPECT_EQ(metadata[2].spec.width, 2u);
    EXPECT_EQ(run(*queue, target->spec(*queue)).width, 2u);
    EXPECT_EQ(metadata[2].state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(
        metadata[2].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    EXPECT_NE(metadata[2].config.sync_history[0], 0u);
}

TEST_F(WitnessTest, rejects_member_role_inconsistent_with_location_order) {
    for (size_t index = 0; index < 3; ++index) {
        SCOPED_TRACE(index);
        id = new_id();
        create();
        const std::vector<std::string> locations{a.uri(), b.uri(), w.uri()};
        auto slot =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(locations[index])));
        run(*queue, slot->remove(id, 0));
        run(*queue,
            slot->create(
                id, 0, spec,
                index == 2 ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS,
                rawstor::tests::default_owner()
            ));
        run(*queue, slot->close());
        EXPECT_THROW(run(*queue, target->open(*queue, 0)), std::system_error);
    }
}

TEST_F(WitnessTest, clean_witness_allows_one_data_member_down) {
    create();
    seed();
    auto previous = metas()[2].config.sync_history[0];
    HiddenLocation offline(b);
    auto object = run(*queue, target->open(*queue, 0));
    std::string data(5, '\0');
    EXPECT_EQ(run(*queue, object->pread(data.data(), data.size(), 0)), 5u);
    EXPECT_EQ(data, "hello");
    write(*object, "newer");
    auto metadata = metas();
    EXPECT_NE(metadata[2].config.sync_history[0], previous);
    EXPECT_EQ(
        metadata[2].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, witness_never_takes_a_sync_set_no_data_member_took) {
    auto server_b = std::make_unique<rawstor::tests::ObjectEnv>(29621, 29622);
    create("", (rawstor::tests::loc("ost", 29622)));
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    const auto before = metas();
    server_b.reset();
    {
        // The survivor answers the data write on its open file, but not the
        // configuration that excludes its peer.
        HiddenLocation offline(a);
        std::string value = "newer";
        EXPECT_THROW(
            run(*queue, object->pwrite(value.data(), value.size(), 0, false)),
            std::system_error
        );
        const auto witness_record = metas()[2];
        EXPECT_EQ(
            witness_record.config.sync_history[0],
            before[2].config.sync_history[0]
        );
    }
    EXPECT_THROW(run(*queue, object->close(false)), std::system_error);
}

TEST_F(WitnessTest, degraded_witness_only_approves_recorded_survivor) {
    create();
    seed();
    auto config = proposed_config();
    config.roles[1] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    run(*queue, rawstor::tests::force_config(*queue, *target, 0, config));
    set_witness_config(config);
    {
        HiddenLocation offline(b);
        auto object = run(*queue, target->open(*queue, 0));
        run(*queue, object->close(false));
    }
    HiddenLocation offline(a);
    refused();
}

TEST_F(WitnessTest, dirty_witness_votes_for_matching_configuration) {
    create();
    seed();
    set_witness_config(metas()[0].config);
    HiddenLocation offline(b);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    run(*queue, object->close(false));
}

TEST_F(WitnessTest, empty_witness_abstains_and_data_quorum_reattaches) {
    create();
    seed();
    set_witness_config(rawstor::tests::Configuration{});
    {
        HiddenLocation offline(b);
        refused();
    }
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    bool rejoined = false;
    for (unsigned i = 0; i < 2000; ++i) {
        auto metadata = metas();
        if (metadata[2].config.sync_history[0] ==
                metadata[0].config.sync_history[0] &&
            metadata[2].config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            rejoined = true;
            break;
        }
        run(*queue, pause(*queue));
    }
    ASSERT_TRUE(rejoined);
    run(*queue, object->close(true));
    EXPECT_EQ(
        metas()[2].config.sync_history[0], metas()[0].config.sync_history[0]
    );
}

TEST_F(WitnessTest, witness_newer_generation_vetoes_ancestor) {
    create();
    seed();
    auto config = proposed_config();
    config.config.sync_history[1] = config.config.sync_history[0];
    config.config.sync_history[0] ^= 0x12345678;
    ++config.config.epoch;
    config.roles[1] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    run(*queue, rawstor::tests::force_config(*queue, *target, 0, config));
    set_witness_config(config);
    HiddenLocation offline(a);
    refused();
}

namespace {

// The majority's configuration, five sync sets on: the data member 1 and
// the witness have taken it, the data member 0 is left to the caller.
rawstor::tests::Configuration
five_sets_on(rawstor::tests::Configuration config, uint64_t epoch_ahead) {
    config.config.epoch += epoch_ahead;
    config.config.sync_history[0] = 0x5555555555555555ull;
    config.config.sync_history[1] = 0x4444444444444444ull;
    config.config.sync_history[2] = 0x3333333333333333ull;
    config.config.sync_history[3] = 0x2222222222222222ull;
    config.config.sync_history[4] = 0x1111111111111111ull;
    return config;
}

} // namespace

// A data member down for five degraded opens has dropped out of the history
// of the others (case F4 of docs/mirroring.md, then F7). The witness and the
// other data member are the majority and agree on a lineage; the returning
// member is at a lower epoch. It is stale and is resynced, not a split brain.
TEST_F(WitnessTest, data_member_left_behind_beyond_the_history_is_resynced) {
    create();
    seed();
    // The data member 0 stays as it was, behind.
    auto survivor = five_sets_on(proposed_config(), 5);
    survivor.roles[0] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    run(*queue, rawstor::tests::force_config(*queue, *target, 1, survivor));
    set_witness_config(survivor);

    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    bool rejoined = false;
    for (unsigned i = 0; i < 2000; ++i) {
        auto metadata = metas();
        if (metadata[0].config.sync_history[0] ==
                metadata[1].config.sync_history[0] &&
            metadata[0].config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            rejoined = true;
            break;
        }
        run(*queue, pause(*queue));
    }
    ASSERT_TRUE(rejoined);
    run(*queue, object->close(true));
    EXPECT_EQ(
        metas()[0].config.sync_history[0], metas()[1].config.sync_history[0]
    );
}

// The returning member is not at a lower epoch than the majority: it may
// hold writes the majority lacks, so the lineages cannot be told apart.
TEST_F(WitnessTest, member_of_the_same_epoch_on_another_lineage_is_refused) {
    create();
    seed();
    auto survivor = five_sets_on(proposed_config(), 5);
    survivor.roles[0] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    run(*queue, rawstor::tests::force_config(*queue, *target, 1, survivor));
    set_witness_config(survivor);

    auto other = survivor;
    other.config.sync_history[0] = 0x7777777777777777ull;
    other.config.sync_history[1] = 0x6666666666666666ull;
    other.config.sync_history[2] = 0;
    other.config.sync_history[3] = 0;
    other.config.sync_history[4] = 0;
    other.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    run(*queue, rawstor::tests::force_config(*queue, *target, 0, other));
    refused();
}

// A configuration of the same sync set recorded on the witness alone was not
// decided: the data members that missed it open the chunk and write.
TEST_F(WitnessTest, partial_decision_on_witness_keeps_the_set) {
    create();
    seed();
    set_witness_config(proposed_config());
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    run(*queue, object->close(true));
    auto metadata = metas();
    for (size_t i = 0; i < metadata.size(); ++i) {
        EXPECT_EQ(metadata[i].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_EQ(metadata[i].config.epoch, metadata[2].config.epoch) << i;
        EXPECT_EQ(
            metadata[i].config.sync_history[0],
            metadata[2].config.sync_history[0]
        ) << i;
    }
}

// With a data member down the configuration may have been decided with it:
// the open is refused until it is back.
TEST_F(WitnessTest, partial_decision_on_witness_waits_for_all) {
    create();
    seed();
    set_witness_config(proposed_config());
    {
        HiddenLocation offline(b);
        refused();
    }
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    run(*queue, object->close(true));
    auto metadata = metas();
    for (size_t i = 0; i < metadata.size(); ++i) {
        EXPECT_EQ(metadata[i].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_EQ(
            metadata[i].config.sync_history[0],
            metadata[2].config.sync_history[0]
        ) << i;
    }
}

// A configuration of the same sync set recorded on one data member alone.
TEST_F(WitnessTest, partial_decision_on_a_data_member_keeps_the_set) {
    create();
    seed();
    run(*queue,
        rawstor::tests::force_config(*queue, *target, 0, proposed_config()));
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    run(*queue, object->close(true));
    auto metadata = metas();
    for (size_t i = 0; i < metadata.size(); ++i) {
        EXPECT_EQ(metadata[i].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_EQ(metadata[i].config.epoch, metadata[0].config.epoch) << i;
        EXPECT_EQ(
            metadata[i].config.sync_history[0],
            metadata[0].config.sync_history[0]
        ) << i;
    }
}

// A writer killed during a resync, before its last decision reached the
// witness: the data copies decided it, and the witness that missed it still
// votes, the resync target being of no use to the quorum.
TEST_F(WitnessTest, witness_behind_an_interrupted_resync_still_votes) {
    for (uint64_t behind : {1, 2}) {
        SCOPED_TRACE(behind);
        id = new_id();
        create();
        seed();
        auto config = proposed_config();
        config.config.epoch += behind - 1;
        config.roles[1] = RAWSTOR_OBJECT_MEMBER_SYNCING;
        run(*queue, rawstor::tests::force_config(*queue, *target, 0, config));
        run(*queue, rawstor::tests::force_config(*queue, *target, 1, config));
        auto object = run(*queue, target->open(*queue, 0));
        write(*object, "newer");
        run(*queue, object->close(true));
        const auto metadata = metas();
        EXPECT_EQ(metadata[2].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
        EXPECT_EQ(metadata[2].config.epoch, metadata[0].config.epoch);
        EXPECT_EQ(
            metadata[2].config.sync_history[0],
            metadata[0].config.sync_history[0]
        );
    }
}

// A behind witness that no longer answers is no part of a recovered value: a
// value counting it would leave out the healing copy the round needs.
TEST_F(WitnessTest, unreachable_behind_witness_keeps_no_healing_copy_out) {
    create();
    seed();
    auto object = run(*queue, target->open(*queue, 0));
    auto config = proposed_config();
    config.roles[1] = RAWSTOR_OBJECT_MEMBER_HEALING;
    config.config.resync_owner = 1;
    run(*queue, rawstor::tests::force_config(*queue, *target, 0, config));
    run(*queue, rawstor::tests::force_config(*queue, *target, 1, config));
    {
        HiddenLocation offline(w);
        write(*object, "newer");
        run(*queue, object->close(false));
    }
}

TEST_F(WitnessTest, data_quorum_works_when_witness_is_down) {
    create();
    seed();
    HiddenLocation offline(w);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, witness_assisted_write_requires_durable_witness_update) {
    create();
    seed();
    HiddenLocation offline_b(b);
    auto object = run(*queue, target->open(*queue, 0));
    HiddenLocation offline_w(w);
    std::string value = "unsafe";
    EXPECT_THROW(
        run(*queue, object->pwrite(value.data(), value.size(), 0, false)),
        std::system_error
    );
    run(*queue, object->close(false));
}

TEST_F(WitnessTest, unclean_close_retains_dirty_configuration) {
    create();
    seed();
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    run(*queue, object->close(false));
    // A witness has no copy and no writer session: its state stays as created.
    for (const auto& meta : metas()) {
        if (meta.member_role == RAWSTOR_MEMBER_DATA) {
            EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
        }
    }
    HiddenLocation offline(b);
    auto reopened = run(*queue, target->open(*queue, 0));
    run(*queue, reopened->close(false));
}

TEST_F(WitnessTest, witness_alone_cannot_serve_data) {
    create();
    seed();
    HiddenLocation offline_a(a), offline_b(b);
    refused();
}

TEST_F(WitnessTest, ost_forwards_witness_creation_and_state) {
    rawstor::tests::ObjectEnv servers(29601, 29602);
    create((rawstor::tests::loc("ost", 29602)));
    seed();
    EXPECT_EQ(metas()[2].spec.size, spec.size);
    HiddenLocation offline(b);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, mds_stores_witness_and_votes) {
    rawstor::tests::ObjectEnv servers(29603, 29604);
    create("ost" + servers.location().substr(3));
    EXPECT_EQ(metas()[2].spec.size, spec.size);
    const auto slots = run(*queue, target->slots(*queue));
    ASSERT_EQ(slots.size(), 3u);
    for (size_t i = 0; i < slots.size(); ++i) {
        ASSERT_EQ(slots[i].uris().size(), 1u);
        EXPECT_EQ(slots[i].uris().front().str(), target->uris()[i].str());
    }
    EXPECT_EQ(slots.back().uris().front().scheme(), "ost");
    EXPECT_EQ(
        run(*queue, slots.back().meta(*queue)).front().member_role,
        RAWSTOR_MEMBER_WITNESS
    );
    seed();
    EXPECT_EQ(metas()[2].spec.size, spec.size);
    {
        HiddenLocation offline(b);
        auto object = run(*queue, target->open(*queue, 0));
        write(*object);
        run(*queue, object->close(true));
        EXPECT_EQ(metas()[2].member_role, RAWSTOR_MEMBER_WITNESS);
    }
    run(*queue, target->remove(*queue));
}

TEST_F(
    WitnessTest, runtime_degrade_updates_witness_and_allows_survivor_restart
) {
    auto servers = std::make_unique<rawstor::tests::ObjectEnv>(29605, 29606);
    create("", (rawstor::tests::loc("ost", 29606)));
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    servers.reset();
    write(*object, "newer");
    auto metadata = metas();
    EXPECT_EQ(
        metadata[2].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    EXPECT_LT(metadata[1].config.epoch, metadata[2].config.epoch);
    run(*queue, object->close(false));
    object = run(*queue, target->open(*queue, 0));
    std::string data(5, '\0');
    EXPECT_EQ(run(*queue, object->pread(data.data(), data.size(), 0)), 5u);
    EXPECT_EQ(data, "newer");
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, witness_quorum_recreates_missing_copy_and_resyncs) {
    create();
    seed();
    auto metadata = metas();
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(b.uri())));
    run(*queue, slot->remove(id, 0));
    run(*queue, slot->close());
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    bool synced = false;
    for (unsigned i = 0; i < 2000; ++i) {
        metadata = metas();
        if (metadata[1].config.sync_history[0] ==
                metadata[0].config.sync_history[0] &&
            metadata[1].config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            synced = true;
            break;
        }
        run(*queue, pause(*queue));
    }
    ASSERT_TRUE(synced);
    run(*queue, object->close(true));
    EXPECT_EQ(
        metas()[2].config.sync_history[0], metas()[0].config.sync_history[0]
    );
    HiddenLocation offline(a);
    object = run(*queue, target->open(*queue, 0));
    std::string data(5, '\0');
    EXPECT_EQ(run(*queue, object->pread(data.data(), data.size(), 0)), 5u);
    EXPECT_EQ(data, "newer");
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, rejects_witness_with_odd_number_of_data_members) {
    rawstor::tests::TmpDir c;
    id = new_id();
    spec.size = 65536;
    spec.width = 3;
    witness = w.uri();
    target = std::make_unique<rawstor::Target>(std::vector<rawstd::URI>{
        rawstd::URI(a.uri() + "/" + id_string(id)),
        rawstd::URI(b.uri() + "/" + id_string(id)),
        rawstd::URI(c.uri() + "/" + id_string(id)),
        rawstd::URI(witness + "/" + id_string(id) + "/0")
    });
    EXPECT_THROW(run(*queue, target->create(*queue, spec)), std::system_error);
    EXPECT_THROW(run(*queue, target->open(*queue, 0)), std::system_error);
}

TEST_F(WitnessTest, readonly_open_never_rewrites_witness) {
    create();
    seed();
    rawstor::tests::Configuration config = metas()[0].config;
    set_witness_config(config);
    auto object = run(*queue, target->open(*queue, RAWSTOR_READONLY));
    run(*queue, object->close(true));
    EXPECT_EQ(metas()[2].config.sync_history[0], config.config.sync_history[0]);
}

TEST_F(WitnessTest, newly_created_object_can_open_degraded_before_first_write) {
    create();
    auto previous = metas()[2].config.sync_history[0];
    ASSERT_NE(previous, 0u);
    HiddenLocation offline(b);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    EXPECT_NE(metas()[2].config.sync_history[0], previous);
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, matching_location_count_creates_only_data_members) {
    spec.size = 65536;
    spec.width = 3;
    target = std::make_unique<rawstor::Target>(std::vector<rawstd::URI>{
        rawstd::URI(a.uri() + "/" + id_string(id)),
        rawstd::URI(b.uri() + "/" + id_string(id)),
        rawstd::URI(w.uri() + "/" + id_string(id))
    });
    run(*queue, target->create(*queue, spec));
    for (const auto& metadata : metas()) {
        EXPECT_EQ(metadata.member_role, RAWSTOR_MEMBER_DATA);
    }
}

TEST_F(WitnessTest, last_location_is_witness_and_preserves_data_quorum) {
    create();
    EXPECT_EQ(metas()[0].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(metas()[1].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(metas()[2].member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(run(*queue, target->spec(*queue)).size, spec.size);
    seed();
    HiddenLocation offline(b);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, witness_records_and_votes_are_per_chunk) {
    witness = w.uri();
    spec.size = 131072;
    spec.chunk_size = 65536;
    spec.width = 2;
    rawstor::Location location(
        {rawstd::URI(a.uri()), rawstd::URI(b.uri()), rawstd::URI(witness)}
    );
    target = std::make_unique<rawstor::Target>(
        run(*queue, location.create(*queue, id, spec))
    );
    HiddenLocation offline(b);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    std::string value = "second";
    EXPECT_EQ(
        run(*queue, object->pwrite(value.data(), value.size(), 65536, false)),
        value.size()
    );
    run(*queue, object->close(true));
    auto first =
        run(*queue, run(*queue, target->chunks(*queue)).front().meta(*queue));
    auto second =
        run(*queue, run(*queue, target->chunks(*queue)).at(1).meta(*queue));
    EXPECT_EQ(first[2].config.sync_history[0], first[0].config.sync_history[0]);
    EXPECT_EQ(
        second[2].config.sync_history[0], second[0].config.sync_history[0]
    );
    EXPECT_NE(
        first[2].config.sync_history[0], second[2].config.sync_history[0]
    );
}

TEST_F(
    WitnessTest, failed_first_write_preserves_matching_member_configuration
) {
    auto servers = std::make_unique<rawstor::tests::ObjectEnv>(29607, 29608);
    create("", (rawstor::tests::loc("ost", 29608)));
    auto object = run(*queue, target->open(*queue, 0));
    servers.reset();
    {
        HiddenLocation offline_w(w);
        std::string value = "unsafe";
        EXPECT_THROW(
            run(*queue, object->pwrite(value.data(), value.size(), 0, false)),
            std::system_error
        );
        run(*queue, object->close(false));
    }
    EXPECT_EQ(metas()[2].state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    object = run(*queue, target->open(*queue, 0));
    std::string data(6, '\0');
    EXPECT_EQ(run(*queue, object->pread(data.data(), data.size(), 0)), 6u);
    EXPECT_EQ(data, std::string(6, '\0'));
    write(*object, "safe");
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, listed_target_keeps_mds_witness_and_its_vote) {
    rawstor::tests::ObjectEnv servers(29609, 29610);
    create("ost" + servers.location().substr(3));
    seed();
    rawstor::Location location(
        {rawstd::URI(a.uri()), rawstd::URI(b.uri()), rawstd::URI(witness)}
    );
    std::list<rawstor::Target> listed;
    RawstorPaginationToken token{};
    run(*queue, location.list(*queue, 1, listed, token));
    ASSERT_EQ(listed.size(), 1u);
    ASSERT_EQ(listed.front().uris().size(), 3u);
    EXPECT_EQ(listed.front().uris()[2].scheme(), "ost");
    HiddenLocation offline(b);
    auto object = run(*queue, listed.front().open(*queue, 0));
    write(*object);
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, listing_keeps_data_and_witness_records_in_shared_store) {
    create();
    RawstdUUID data_id = new_id();
    rawstor::Target data({rawstd::URI(w.uri() + "/" + id_string(data_id))});
    RawstorObjectSpec data_spec{};
    data_spec.width = 1;
    data_spec.size = 65536;
    run(*queue, data.create(*queue, data_spec));
    rawstor::Location location({rawstd::URI(witness)});
    std::list<rawstor::Target> listed;
    RawstorPaginationToken token{};
    run(*queue, location.list(*queue, 0, listed, token));
    ASSERT_EQ(listed.size(), 2u);
    unsigned witnesses = 0, data_members = 0;
    for (const auto& entry : listed) {
        auto metadata =
            run(*queue, run(*queue, entry.chunks(*queue)).front().meta(*queue));
        ASSERT_EQ(metadata.size(), 1u);
        witnesses += metadata.front().member_role == RAWSTOR_MEMBER_WITNESS;
        data_members += metadata.front().member_role == RAWSTOR_MEMBER_DATA;
    }
    EXPECT_EQ(witnesses, 1u);
    EXPECT_EQ(data_members, 1u);
}

TEST_F(WitnessTest, explicit_exclusion_invalidates_member_vote) {
    create();
    seed();
    auto config = proposed_config();
    config.roles[2] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(w.uri())));
    run(*queue, rawstor::tests::force_config(*slot, id, 0, 2, config));
    run(*queue, slot->close());
    HiddenLocation offline(b);
    refused();
}

TEST_F(WitnessTest, mds_explicit_exclusion_invalidates_member_vote) {
    rawstor::tests::ObjectEnv servers(29611, 29612);
    create("ost" + servers.location().substr(3));
    seed();
    auto config = proposed_config();
    config.roles[2] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
    run(*queue, rawstor::tests::force_config(*slot, id, 0, 2, config));
    run(*queue, slot->close());
    HiddenLocation offline(b);
    refused();
}

TEST_F(WitnessTest, four_data_members_write_and_restart_on_half_plus_witness) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    seed();
    HiddenLocation offline_c(c), offline_d(d);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    auto metadata = metas();
    ASSERT_EQ(metadata.size(), 5u);
    EXPECT_EQ(
        metadata[4].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    EXPECT_EQ(
        metadata[4].config.sync_history[0], metadata[1].config.sync_history[0]
    );
    EXPECT_LT(metadata[2].config.epoch, metadata[4].config.epoch);
    EXPECT_LT(metadata[3].config.epoch, metadata[4].config.epoch);
    EXPECT_EQ(metadata[4].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    run(*queue, object->close(false));
    object = run(*queue, target->open(*queue, 0));
    std::string value(5, '\0');
    EXPECT_EQ(run(*queue, object->pread(value.data(), value.size(), 0)), 5u);
    EXPECT_EQ(value, "newer");
    write(*object, "again");
    run(*queue, object->close(true));
    object = run(*queue, target->open(*queue, 0));
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, four_data_members_require_two_matching_data_votes) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    seed();
    auto config = proposed_config();
    ++config.config.epoch;
    run(*queue, rawstor::tests::force_config(*queue, *target, 1, config));
    HiddenLocation offline_c(c), offline_d(d);
    refused();
}

TEST_F(WitnessTest, four_data_members_reject_one_data_plus_witness) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    seed();
    HiddenLocation offline_b(b), offline_c(c), offline_d(d);
    refused();
}

TEST_F(WitnessTest, half_of_four_requires_durable_witness_before_write) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    seed();
    HiddenLocation offline_c(c), offline_d(d);
    auto object = run(*queue, target->open(*queue, 0));
    HiddenLocation offline_w(w);
    std::string value = "unsafe";
    EXPECT_THROW(
        run(*queue, object->pwrite(value.data(), value.size(), 0, false)),
        std::system_error
    );
    run(*queue, object->close(false));
}

TEST_F(WitnessTest, four_runtime_degrade_persists_witness_before_ack) {
    auto server_c = std::make_unique<rawstor::tests::ObjectEnv>(29613, 29614);
    auto server_d = std::make_unique<rawstor::tests::ObjectEnv>(29615, 29616);
    create_four(
        (rawstor::tests::loc("ost", 29614)), (rawstor::tests::loc("ost", 29616))
    );
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    server_c.reset();
    server_d.reset();
    write(*object, "newer");
    auto metadata = metas();
    EXPECT_EQ(
        metadata[4].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    EXPECT_EQ(
        metadata[4].config.sync_history[0], metadata[1].config.sync_history[0]
    );
    EXPECT_LT(metadata[2].config.epoch, metadata[4].config.epoch);
    EXPECT_LT(metadata[3].config.epoch, metadata[4].config.epoch);
    run(*queue, object->close(false));
    object = run(*queue, target->open(*queue, 0));
    std::string value(5, '\0');
    run(*queue, object->pread(value.data(), value.size(), 0));
    EXPECT_EQ(value, "newer");
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, four_runtime_degrade_freezes_without_witness) {
    auto server_c = std::make_unique<rawstor::tests::ObjectEnv>(29617, 29618);
    auto server_d = std::make_unique<rawstor::tests::ObjectEnv>(29619, 29620);
    create_four(
        (rawstor::tests::loc("ost", 29618)), (rawstor::tests::loc("ost", 29620))
    );
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    server_c.reset();
    server_d.reset();
    HiddenLocation offline_w(w);
    std::string value = "unsafe";
    EXPECT_THROW(
        run(*queue, object->pwrite(value.data(), value.size(), 0, false)),
        std::system_error
    );
    EXPECT_THROW(run(*queue, object->close(false)), std::system_error);
}

TEST_F(WitnessTest, four_data_members_continue_on_three_without_witness) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    seed();
    HiddenLocation offline_d(d), offline_w(w);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    auto metadata = metas();
    EXPECT_LT(metadata[4].config.epoch, metadata[0].config.epoch);
    EXPECT_EQ(
        metadata[1].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    EXPECT_EQ(
        metadata[2].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, six_data_members_write_on_three_plus_witness) {
    rawstor::tests::TmpDir c, d, e, f;
    witness = w.uri();
    spec.size = 65536;
    spec.width = 6;
    std::vector<rawstd::URI> members;
    for (const auto& uri :
         {a.uri(), b.uri(), c.uri(), d.uri(), e.uri(), f.uri(), witness}) {
        members.emplace_back(uri + "/" + id_string(id));
    }
    target = std::make_unique<rawstor::Target>(members);
    run(*queue, target->create(*queue, spec));
    seed();
    HiddenLocation offline_d(d), offline_e(e), offline_f(f);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object, "newer");
    EXPECT_EQ(
        metas()[6].config.sync_history[0], metas()[0].config.sync_history[0]
    );
    run(*queue, object->close(false));
    object = run(*queue, target->open(*queue, 0));
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, rejects_witness_with_single_data_member) {
    spec.size = 65536;
    spec.width = 1;
    witness = w.uri();
    target = std::make_unique<rawstor::Target>(std::vector<rawstd::URI>{
        rawstd::URI(a.uri() + "/" + id_string(id)),
        rawstd::URI(witness + "/" + id_string(id) + "/0")
    });
    EXPECT_THROW(run(*queue, target->create(*queue, spec)), std::system_error);
    EXPECT_THROW(run(*queue, target->open(*queue, 0)), std::system_error);
}

TEST_F(WitnessTest, metadata_failure_records_final_composition_before_ack) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    auto previous = metas()[0].config.sync_history[0];
    auto object = run(*queue, target->open(*queue, 0));
    HiddenLocation offline_d(d);
    write(*object, "newer");
    auto metadata = metas();
    EXPECT_NE(metadata[0].config.sync_history[0], previous);
    for (size_t index : {0u, 1u, 2u, 4u}) {
        EXPECT_EQ(
            metadata[index].config.sync_history[0],
            metadata[0].config.sync_history[0]
        );
        EXPECT_LT(metadata[3].config.epoch, metadata[index].config.epoch);
        EXPECT_EQ(metadata[4].config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    }
    run(*queue, object->close(false));
}

TEST_F(WitnessTest, abandoned_idle_queue_does_not_lose_other_writer) {
    create();
    auto second_queue = rawio::Queue::create(128);
    auto writer = run(*queue, target->open(*queue, 0));
    auto idle = run(*second_queue, target->open(*second_queue, 0));
    write(*writer);
    run(*second_queue, idle->close(false));
    // A witness has no copy and no writer session: its state stays as created.
    for (const auto& meta : metas()) {
        if (meta.member_role == RAWSTOR_MEMBER_DATA) {
            EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
        }
    }
    run(*queue, writer->close(true));
    for (const auto& meta : metas()) {
        EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    }
}

TEST_F(WitnessTest, abandoned_writer_keeps_all_members_lost_after_clean_close) {
    create();
    auto second_queue = rawio::Queue::create(128);
    auto first = run(*queue, target->open(*queue, 0));
    auto second = run(*second_queue, target->open(*second_queue, 0));
    write(*first);
    run(*queue, first->close(false));
    std::string value = "newer";
    run(*second_queue, second->pwrite(value.data(), value.size(), 0, false));
    run(*second_queue, second->close(true));
    // A witness has no copy and no writer session: its state stays as created.
    for (const auto& meta : metas()) {
        if (meta.member_role == RAWSTOR_MEMBER_DATA) {
            EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
        }
    }
}

TEST_F(WitnessTest, writer_queues_share_witness_until_last_clean_close) {
    create();
    auto second_queue = rawio::Queue::create(128);
    auto first = run(*queue, target->open(*queue, 0));
    auto second = run(*second_queue, target->open(*second_queue, 0));
    write(*first);
    run(*queue, first->close(true));
    std::string value = "newer";
    EXPECT_EQ(
        run(*second_queue,
            second->pwrite(value.data(), value.size(), 0, false)),
        value.size()
    );
    run(*second_queue, second->close(true));
    EXPECT_EQ(metas()[2].state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    HiddenLocation offline_b(b);
    auto reopened = run(*queue, target->open(*queue, 0));
    std::string actual(value.size(), '\0');
    run(*queue, reopened->pread(actual.data(), actual.size(), 0));
    EXPECT_EQ(actual, value);
    run(*queue, reopened->close(true));
}

TEST_F(WitnessTest, concurrent_writer_queues_share_half_plus_witness) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    HiddenLocation offline_c(c), offline_d(d);
    constexpr size_t writers = 3;
    std::barrier opened(static_cast<std::ptrdiff_t>(writers));
    std::atomic<unsigned> failures{0};
    std::vector<std::thread> threads;
    for (size_t index = 0; index < writers; ++index) {
        threads.emplace_back([&, index]() {
            bool arrived = false;
            try {
                auto writer_queue = rawio::Queue::create(128);
                auto object =
                    run(*writer_queue, target->open(*writer_queue, 0));
                opened.arrive_and_wait();
                arrived = true;
                std::string value = "writer-" + std::to_string(index);
                for (unsigned repeat = 0; repeat < 8; ++repeat) {
                    auto written =
                        run(*writer_queue,
                            object->pwrite(
                                value.data(), value.size(), index * 4096, false
                            ));
                    if (written != value.size()) {
                        ++failures;
                    }
                }
                run(*writer_queue, object->close(true));
            } catch (const std::exception& error) {
                if (!arrived) {
                    opened.arrive_and_drop();
                }
                ++failures;
                ADD_FAILURE() << error.what();
            }
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    ASSERT_EQ(failures.load(), 0u);
    auto metadata = metas();
    EXPECT_EQ(metadata[4].state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(
        metadata[4].config.sync_history[0], metadata[0].config.sync_history[0]
    );
    EXPECT_EQ(
        metadata[4].config.sync_history[0], metadata[1].config.sync_history[0]
    );
    auto object = run(*queue, target->open(*queue, 0));
    for (size_t index = 0; index < writers; ++index) {
        std::string expected = "writer-" + std::to_string(index);
        std::string actual(expected.size(), '\0');
        run(*queue, object->pread(actual.data(), actual.size(), index * 4096));
        EXPECT_EQ(actual, expected);
    }
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, native_witness_update_preserves_register_ballots) {
    create();
    auto config = proposed_config();
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
    RawstorObjectBallot ballot{1, 42}, next{2, 42};
    RawstorObjectMeta meta{};
    ASSERT_TRUE(run(*queue, slot->sync_prepare(id, 0, ballot, meta)));
    ASSERT_TRUE(run(
        *queue, slot->sync_accept(id, 0, 2, ballot, next, config.config, meta)
    ));
    run(*queue, slot->close());
    auto metadata = metas()[2];
    EXPECT_EQ(metadata.accepted.counter, ballot.counter);
    EXPECT_EQ(metadata.accepted.proposer, ballot.proposer);
    EXPECT_EQ(metadata.promised.counter, next.counter);
    EXPECT_EQ(metadata.promised.proposer, next.proposer);
}

TEST_F(WitnessTest, returning_witness_rejoins_without_data_io) {
    create();
    seed();
    auto object = run(*queue, target->open(*queue, 0));
    {
        HiddenLocation offline(w);
        write(*object, "newer");
        EXPECT_LT(metas()[2].config.epoch, metas()[0].config.epoch);
    }
    bool rejoined = false;
    for (unsigned i = 0; i < 2000; ++i) {
        auto metadata = metas();
        if (metadata[2].config.sync_history[0] ==
                metadata[0].config.sync_history[0] &&
            metadata[2].config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            rejoined = true;
            break;
        }
        run(*queue, pause(*queue));
    }
    ASSERT_TRUE(rejoined);
    run(*queue, object->close(true));
    for (const auto& meta : metas()) {
        EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    }
    HiddenLocation offline_b(b);
    object = run(*queue, target->open(*queue, 0));
    std::string data(5, '\0');
    run(*queue, object->pread(data.data(), data.size(), 0));
    EXPECT_EQ(data, "newer");
    write(*object, "again");
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, witness_rejoin_without_client_write_closes_cleanly) {
    create();
    seed();
    set_witness_config(rawstor::tests::Configuration{});
    auto object = run(*queue, target->open(*queue, 0));
    bool rejoined = false;
    for (unsigned i = 0; i < 2000; ++i) {
        auto metadata = metas();
        if (metadata[2].config.sync_history[0] ==
                metadata[0].config.sync_history[0] &&
            metadata[2].config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            rejoined = true;
            break;
        }
        run(*queue, pause(*queue));
    }
    ASSERT_TRUE(rejoined);
    run(*queue, object->close(true));
    for (const auto& meta : metas()) {
        EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    }
}

TEST_F(WitnessTest, missing_witness_is_recreated_with_its_expected_role) {
    create();
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
    run(*queue, slot->remove(id, 0));
    run(*queue, slot->close());
    auto metadata = metas();
    EXPECT_EQ(metadata[2].state, RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE);
    EXPECT_EQ(metadata[2].spec.width, 0u);
    EXPECT_EQ(metadata[2].member_role, 0);
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    metadata = metas();
    EXPECT_EQ(metadata[2].member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(metadata[2].spec.size, spec.size);
    run(*queue, object->close(true));
}

TEST_F(WitnessTest, mds_lists_objects_and_witnesses_with_one_cursor) {
    rawstor::tests::ObjectEnv servers(29623, 29624);
    create("ost" + servers.location().substr(3));
    RawstdUUID object_id = new_id();
    rawstor::Target data(
        {rawstd::URI(servers.location() + "/" + id_string(object_id))}
    );
    RawstorObjectSpec data_spec{};
    data_spec.size = 65536;
    data_spec.chunk_size = 65536;
    data_spec.width = 1;
    run(*queue, data.create(*queue, data_spec));
    rawstor::Location location({rawstd::URI(servers.location())});
    RawstorPaginationToken token{};
    unsigned witnesses = 0, objects = 0;
    for (unsigned page = 0; page < 4; ++page) {
        std::list<rawstor::Target> listed;
        run(*queue, location.list(*queue, 1, listed, token));
        if (listed.empty()) {
            break;
        }
        ASSERT_EQ(listed.size(), 1u);
        auto metadata = run(
            *queue,
            run(*queue, listed.front().chunks(*queue)).front().meta(*queue)
        );
        ASSERT_EQ(metadata.size(), 1u);
        ASSERT_EQ(listed.front().uris().size(), 1u);
        if (metadata.front().member_role == RAWSTOR_MEMBER_WITNESS) {
            EXPECT_EQ(
                listed.front().uris().front().str(),
                "ost" + servers.location().substr(3) + "/" + id_string(id) +
                    "/0"
            );
        } else {
            EXPECT_EQ(
                listed.front().uris().front().str(), data.uris().front().str()
            );
        }
        witnesses += metadata.front().member_role == RAWSTOR_MEMBER_WITNESS;
        objects += metadata.front().member_role == RAWSTOR_MEMBER_DATA;
        if (rawstor_pagination_token_empty(&token)) {
            break;
        }
    }
    EXPECT_EQ(witnesses, 1u);
    EXPECT_EQ(objects, 1u);
    EXPECT_TRUE(rawstor_pagination_token_empty(&token));
}

TEST_F(WitnessTest, plain_mds_witness_listing_preserves_all_chunk_offsets) {
    rawstor::tests::ObjectEnv servers(29625, 29626);
    witness = "ost" + servers.location().substr(3);
    spec.size = 131072;
    spec.chunk_size = 65536;
    spec.width = 2;
    rawstor::Location location(
        {rawstd::URI(a.uri()), rawstd::URI(b.uri()), rawstd::URI(witness)}
    );
    target = std::make_unique<rawstor::Target>(
        run(*queue, location.create(*queue, id, spec))
    );
    rawstor::Location witness_location({rawstd::URI(witness)});
    std::list<rawstor::Target> witness_records;
    RawstorPaginationToken witness_token{};
    run(*queue,
        witness_location.list(*queue, 1, witness_records, witness_token));
    ASSERT_EQ(witness_records.size(), 1u);
    ASSERT_EQ(witness_records.front().uris().size(), 2u);
    EXPECT_EQ(
        run(*queue, witness_records.front().spec(*queue)).size, spec.size
    );
    std::list<rawstor::Target> listed;
    RawstorPaginationToken token{};
    run(*queue, location.list(*queue, 1, listed, token));
    ASSERT_EQ(listed.size(), 1u);
    ASSERT_EQ(listed.front().uris().size(), 6u);
    HiddenLocation offline_b(b);
    auto object = run(*queue, listed.front().open(*queue, 0));
    std::string value = "last chunk";
    EXPECT_EQ(
        run(*queue, object->pwrite(value.data(), value.size(), 65536, false)),
        value.size()
    );
    run(*queue, object->close(true));
}

TEST_F(
    WitnessTest, uri_scheme_distinguishes_logical_chunks_and_native_witnesses
) {
    rawstor::tests::ObjectEnv servers(29627, 29628);
    create("ost" + servers.location().substr(3));
    auto object_id = id;
    rawstor::Target data(
        {rawstd::URI(servers.location() + "/" + id_string(object_id))}
    );
    RawstorObjectSpec data_spec{};
    data_spec.size = 65536;
    data_spec.chunk_size = 65536;
    data_spec.width = 1;
    run(*queue, data.create(*queue, data_spec));
    rawstor::Target logical_chunk(
        {rawstd::URI(data.uris().front().str() + "/0")}
    );
    auto logical = run(*queue, logical_chunk.chunks(*queue));
    ASSERT_EQ(logical.size(), 1u);
    EXPECT_EQ(logical.front().uris().front().scheme(), "mds");
    auto physical = run(*queue, logical_chunk.slots(*queue));
    ASSERT_EQ(physical.size(), 1u);
    EXPECT_EQ(physical.front().uris().front().scheme(), "ost");
    auto logical_metadata = run(*queue, logical_chunk.meta(*queue));
    ASSERT_EQ(logical_metadata.size(), 1u);
    EXPECT_EQ(logical_metadata.front().member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(
        run(*queue, physical.front().meta(*queue)).front().member_role,
        RAWSTOR_MEMBER_DATA
    );
    auto backend =
        run(*queue,
            rawstor::Backend::create(*queue, rawstd::URI(servers.location())));
    auto versions = backend->list_versions(object_id, 0);
    auto member =
        run(*queue, rawstor::Backend::create(*queue, rawstd::URI(witness)));
    auto metadata = member->meta(id, 0);
    auto info = backend->info();
    EXPECT_TRUE(run(*queue, std::move(versions)).empty());
    auto records = run(*queue, std::move(metadata));
    ASSERT_EQ(records.size(), 1u);
    EXPECT_EQ(records.front().member_role, RAWSTOR_MEMBER_WITNESS);
    run(*queue, std::move(info));
    run(*queue, member->close());
    run(*queue, backend->close());
}

TEST_F(WitnessTest, snapshot_operations_preserve_file_witness) {
    create();
    auto version = new_id();
    rawstor::Target snapshot({rawstd::URI(
        witness + "/" + id_string(id) + "/0/" + id_string(version)
    )});
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
    run(*queue, slot->create_version(id, 0, version));
    run(*queue, slot->create_version(id, 0, version));
    EXPECT_TRUE(run(*queue, slot->list_versions(id, 0)).empty());
    run(*queue, slot->close());
    run(*queue, snapshot.remove(*queue));
    run(*queue, snapshot.remove(*queue));
    auto records = metas();
    ASSERT_EQ(records.size(), 3u);
    EXPECT_EQ(records.back().member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(records.back().state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST_F(WitnessTest, snapshot_operations_preserve_mds_witness) {
    rawstor::tests::ObjectEnv servers(29629, 29630);
    create("ost" + servers.location().substr(3));
    auto version = new_id();
    rawstor::Target snapshot({rawstd::URI(
        witness + "/" + id_string(id) + "/0/" + id_string(version)
    )});
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
    run(*queue, slot->create_version(id, 0, version));
    run(*queue, slot->create_version(id, 0, version));
    run(*queue, slot->close());
    run(*queue, snapshot.remove(*queue));
    run(*queue, snapshot.remove(*queue));
    auto records = metas();
    ASSERT_EQ(records.size(), 3u);
    EXPECT_EQ(records.back().member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(records.back().state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST_F(WitnessTest, snapshot_operations_preserve_ost_witness) {
    rawstor::tests::ObjectEnv servers(29631, 29632);
    create((rawstor::tests::loc("ost", 29632)));
    auto version = new_id();
    rawstor::Target snapshot({rawstd::URI(
        witness + "/" + id_string(id) + "/0/" + id_string(version)
    )});
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(witness)));
    run(*queue, slot->create_version(id, 0, version));
    run(*queue, slot->create_version(id, 0, version));
    EXPECT_TRUE(run(*queue, slot->list_versions(id, 0)).empty());
    run(*queue, slot->close());
    run(*queue, snapshot.remove(*queue));
    run(*queue, snapshot.remove(*queue));
    auto records = metas();
    ASSERT_EQ(records.size(), 3u);
    EXPECT_EQ(records.back().member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(records.back().state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST_F(WitnessTest, creation_initializes_plain_mirror_configuration) {
    RawstorObjectSpec data_spec{};
    data_spec.size = 65536;
    data_spec.width = 2;
    rawstor::Target data(
        {rawstd::URI(a.uri() + "/" + id_string(id)),
         rawstd::URI(b.uri() + "/" + id_string(id))}
    );
    run(*queue, data.create(*queue, data_spec));
    auto records =
        run(*queue, run(*queue, data.chunks(*queue)).front().meta(*queue));
    ASSERT_EQ(records.size(), 2u);
    ASSERT_NE(records.front().config.sync_history[0], 0u);
    for (const auto& record : records) {
        EXPECT_EQ(record.member_role, RAWSTOR_MEMBER_DATA);
        EXPECT_EQ(record.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
        EXPECT_EQ(record.config.epoch, 1u);
        EXPECT_EQ(
            record.config.sync_history[0],
            records.front().config.sync_history[0]
        );

        EXPECT_EQ(record.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    }
}

TEST_F(WitnessTest, witness_reports_spec_when_data_members_are_unavailable) {
    create();
    HiddenLocation offline_a(a), offline_b(b);
    auto reported = run(*queue, target->spec(*queue));
    EXPECT_EQ(reported.size, spec.size);
    EXPECT_EQ(reported.width, spec.width);
    refused();
}

TEST_F(WitnessTest, snapshot_skips_unreachable_trailing_witness) {
    create();
    HiddenLocation offline(w);
    rawstor::tests::Server first(29633, 256), second(29634, 256);
    RawstorFrameMetaPayload meta{};
    meta.size = spec.size;
    meta.width = 2;
    meta.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    meta.member_role = RAWSTOR_MEMBER_DATA;
    for (auto* server : {&first, &second}) {
        {
            rawstor::tests::Session session(*server);
            session.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
            server->wait_close("META peer closed");
        }
        // The write barrier brackets the CoW: FREEZE, CREATE_VERSION, THAW,
        // each on a connection of its own. Under it the copies are opened to
        // tell which are current.
        for (RawstorCommandType cmd :
             {RAWSTOR_CMD_FREEZE, RAWSTOR_CMD_CREATE_VERSION,
              RAWSTOR_CMD_THAW}) {
            if (cmd == RAWSTOR_CMD_CREATE_VERSION) {
                rawstor::tests::Session open(*server);
                open.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
                open.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
                open.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
                server->wait_close("open peer closed");
            }
            rawstor::tests::Session session(*server);
            session.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
            server->read(
                "snapshot command", sizeof(RawstorFrameBasic),
                [cmd](const void* data) {
                    const auto* frame =
                        static_cast<const RawstorFrameBasic*>(data);
                    EXPECT_EQ(frame->head.cmd, cmd);
                }
            );
            RawstorFrameResponse response{};
            response.head.magic = RAWSTOR_MAGIC;
            response.head.cmd = cmd;
            response.head.cid = 1;
            server->write("snapshot reply", &response, sizeof(response));
            server->wait_close("snapshot peer closed");
        }
    }
    std::string suffix = "/" + id_string(id) + "/0/" + id_string(new_id());
    rawstor::Target snapshot(
        {rawstd::URI((rawstor::tests::loc("ost", 29633)) + suffix),
         rawstd::URI((rawstor::tests::loc("ost", 29634)) + suffix),
         rawstd::URI(witness + suffix)}
    );
    EXPECT_NO_THROW(run(*queue, snapshot.create_version(*queue)));
}

// A version holds the data members only, while its records are those of the
// chunk with its witness.
TEST_F(WitnessTest, a_version_of_a_witnessed_chunk_opens_read_only) {
    create();
    seed();
    std::string suffix = "/" + id_string(id) + "/0/" + id_string(new_id());
    rawstor::Target version(
        {rawstd::URI(a.uri() + suffix), rawstd::URI(b.uri() + suffix)}
    );
    run(*queue, version.create_version(*queue));

    auto object = run(*queue, version.open(*queue, RAWSTOR_READONLY));
    char buf[5];
    EXPECT_EQ(run(*queue, object->pread(buf, sizeof(buf), 0)), sizeof(buf));
    EXPECT_EQ(std::string(buf, sizeof(buf)), "hello");
    run(*queue, object->close(false));
}

TEST_F(WitnessTest, a_version_below_quorum_opens_only_forced) {
    create();
    seed();
    std::string suffix = "/" + id_string(id) + "/0/" + id_string(new_id());
    rawstor::Target version(
        {rawstd::URI(a.uri() + suffix), rawstd::URI(b.uri() + suffix)}
    );
    run(*queue, version.create_version(*queue));

    HiddenLocation offline(b);
    try {
        run(*queue, version.open(*queue, RAWSTOR_READONLY));
        FAIL() << "a version below quorum opened";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOTCONN) << e.what();
    }

    auto object =
        run(*queue, version.open(*queue, RAWSTOR_READONLY | RAWSTOR_FORCE));
    char buf[5];
    EXPECT_EQ(run(*queue, object->pread(buf, sizeof(buf), 0)), sizeof(buf));
    EXPECT_EQ(std::string(buf, sizeof(buf)), "hello");
    run(*queue, object->close(false));
}

TEST_F(WitnessTest, conflicting_member_shapes_require_an_agreeing_quorum) {
    for (size_t index : {0u, 2u}) {
        SCOPED_TRACE(index);
        id = new_id();
        create();
        auto config = proposed_config();
        const std::string location = index == 0 ? a.uri() : w.uri();
        auto slot =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(location)));
        run(*queue, slot->remove(id, 0));
        auto oversized = spec;
        oversized.size *= 2;
        run(*queue,
            slot->create(
                id, 0, oversized,
                index == 0 ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS,
                rawstor::tests::default_owner()
            ));
        run(*queue, rawstor::tests::force_config(*slot, id, 0, index, config));
        run(*queue, slot->close());
        auto object = run(*queue, target->open(*queue, 0));
        write(*object, "surviving quorum");
        char byte{};
        EXPECT_THROW(
            run(*queue, object->pread(&byte, 1, spec.size)), std::system_error
        );
        run(*queue, object->close(true));
        auto records = metas();
        EXPECT_NE(
            records[index].config.sync_history[0],
            records[1].config.sync_history[0]
        );
        EXPECT_EQ(records[index].spec.size, oversized.size);
        auto missing =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(b.uri())));
        run(*queue, missing->remove(id, 0));
        refused();
        EXPECT_THROW(
            run(*queue, target->open(*queue, RAWSTOR_READONLY)),
            std::system_error
        );
        try {
            run(*queue, missing->meta(id, 0));
            FAIL() << "conflicting metadata allocated a replacement";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ENOENT);
        }
        run(*queue, missing->close());
    }
}

TEST_F(WitnessTest, close_does_not_send_leave_to_the_witness) {
    create();
    auto metadata = metas();
    rawstor::tests::Server server(29641, 256);
    auto session = std::make_unique<rawstor::tests::Session>(server);
    RawstorFrameMetaPayload reply{};
    ASSERT_EQ(rawstor_frame_meta_encode(&reply, &metadata.back()), 0);
    session->cmd_meta(RAWSTOR_MAGIC, 0, 0, reply);
    session->cmd_meta(RAWSTOR_MAGIC, 1, 0, reply);
    session->cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, reply);
    session->cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, reply);
    rawstor::Target mirrored(
        {rawstd::URI(a.uri() + "/" + id_string(id)),
         rawstd::URI(b.uri() + "/" + id_string(id)),
         rawstd::URI((rawstor::tests::loc("ost", 29641) + "/") + id_string(id))}
    );
    auto object = run(*queue, mirrored.open(*queue, 0));
    write(*object);
    run(*queue, object->close(true));
    // The data members left on their own and are clean; the witness has no
    // session to leave, so the scripted server expects no LEAVE from it.
    for (const auto& location : {a.uri(), b.uri()}) {
        rawstor::Target data({rawstd::URI(location + "/" + id_string(id))});
        EXPECT_EQ(
            run(*queue, run(*queue, data.chunks(*queue)).front().meta(*queue))
                .front()
                .state,
            RAWSTOR_OBJECT_SYNC_STATE_CLEAN
        );
    }
}

TEST_F(WitnessTest, data_only_mirror_uses_the_matching_quorum) {
    spec.size = 65536;
    spec.width = 3;
    target = std::make_unique<rawstor::Target>(std::vector<rawstd::URI>{
        rawstd::URI(a.uri() + "/" + id_string(id)),
        rawstd::URI(b.uri() + "/" + id_string(id)),
        rawstd::URI(w.uri() + "/" + id_string(id))
    });
    run(*queue, target->create(*queue, spec));
    seed();
    auto config = proposed_config();
    auto divergent =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(a.uri())));
    run(*queue, divergent->remove(id, 0));
    auto wrong = spec;
    wrong.size *= 2;
    run(*queue,
        divergent->create(
            id, 0, wrong, RAWSTOR_MEMBER_DATA, rawstor::tests::default_owner()
        ));
    run(*queue, rawstor::tests::force_config(*divergent, id, 0, 0, config));
    for (int flags : {RAWSTOR_READONLY, 0}) {
        auto object = run(*queue, target->open(*queue, flags));
        std::string value(5, '\0');
        EXPECT_EQ(
            run(*queue, object->pread(value.data(), value.size(), 0)),
            value.size()
        );
        EXPECT_EQ(value, "hello");
        char byte{};
        EXPECT_THROW(
            run(*queue, object->pread(&byte, 1, spec.size)), std::system_error
        );
        if (flags == 0) {
            write(*object, "hello again");
        }
        run(*queue, object->close(true));
    }
    auto record = run(*queue, divergent->meta(id, 0)).front();
    EXPECT_EQ(record.spec.size, wrong.size);
    EXPECT_EQ(record.config.sync_history[0], config.config.sync_history[0]);
    EXPECT_NE(
        metas()[0].config.sync_history[0], metas()[1].config.sync_history[0]
    );
    run(*queue, divergent->close());
}

TEST_F(WitnessTest, divergent_spec_fields_do_not_override_the_quorum) {
    for (size_t field : {0u, 1u, 2u}) {
        SCOPED_TRACE(field);
        id = new_id();
        create();
        auto config = proposed_config();
        auto wrong = spec;
        if (field == 0) {
            wrong.size /= 2;
        }
        if (field == 1) {
            wrong.width = 3;
        }
        if (field == 2) {
            wrong.chunk_size = 4096;
        }
        auto slot =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(a.uri())));
        run(*queue, slot->remove(id, 0));
        run(*queue, slot->create(
                        id, 0, wrong, RAWSTOR_MEMBER_DATA,
                        rawstor::tests::default_owner()
                    ));
        run(*queue, rawstor::tests::force_config(*slot, id, 0, 0, config));
        auto object = run(*queue, target->open(*queue, 0));
        std::string tail = "tail";
        EXPECT_EQ(
            run(*queue,
                object->pwrite(
                    tail.data(), tail.size(), spec.size - tail.size(), false
                )),
            tail.size()
        );
        run(*queue, object->close(true));
        EXPECT_NE(
            metas()[0].config.sync_history[0], metas()[1].config.sync_history[0]
        );
        EXPECT_EQ(
            run(*queue, slot->meta(id, 0)).front().config.sync_history[0],
            config.config.sync_history[0]
        );
        run(*queue, slot->close());
    }
}

TEST_F(WitnessTest, replacements_use_the_quorum_spec_with_a_divergent_member) {
    for (size_t index : {0u, 4u}) {
        SCOPED_TRACE(index);
        id = new_id();
        rawstor::tests::TmpDir c, d;
        create_four(c.uri(), d.uri());
        auto config = proposed_config();
        auto divergent =
            run(*queue, rawstor::Slot::create(
                            *queue, rawstd::URI(index == 0 ? a.uri() : w.uri())
                        ));
        run(*queue, divergent->remove(id, 0));
        auto wrong = spec;
        wrong.size *= 2;
        run(*queue,
            divergent->create(
                id, 0, wrong,
                index == 0 ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS,
                rawstor::tests::default_owner()
            ));
        run(*queue,
            rawstor::tests::force_config(*divergent, id, 0, index, config));
        auto missing =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(b.uri())));
        run(*queue, missing->remove(id, 0));
        auto object = run(*queue, target->open(*queue, 0));
        EXPECT_EQ(
            run(*queue, missing->meta(id, 0)).front().spec.size, spec.size
        );
        write(*object);
        run(*queue, object->close(true));
        auto records = metas();
        EXPECT_EQ(records[index].spec.size, wrong.size);
        EXPECT_EQ(
            records[index].config.sync_history[0], config.config.sync_history[0]
        );
        EXPECT_EQ(records[1].spec.size, spec.size);
        EXPECT_LT(
            records[index].config.epoch,
            records[index == 0 ? 2 : 0].config.epoch
        );
        run(*queue, missing->close());
        run(*queue, divergent->close());
    }
}

TEST_F(WitnessTest, spec_and_configuration_must_have_the_same_quorum) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    auto config = proposed_config();
    auto other = config;
    ++other.config.epoch;
    const std::vector<std::string> locations{
        a.uri(), b.uri(), c.uri(), d.uri(), w.uri()
    };
    for (size_t index = 2; index < locations.size(); ++index) {
        auto slot =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(locations[index])));
        if (index >= 3) {
            run(*queue, slot->remove(id, 0));
            auto wrong = spec;
            wrong.size *= 2;
            run(*queue,
                slot->create(
                    id, 0, wrong,
                    index == 4 ? RAWSTOR_MEMBER_WITNESS : RAWSTOR_MEMBER_DATA,
                    rawstor::tests::default_owner()
                ));
        }
        run(*queue, rawstor::tests::force_config(*slot, id, 0, index, other));
        run(*queue, slot->close());
    }
    refused();
    EXPECT_THROW(
        run(*queue, target->open(*queue, RAWSTOR_READONLY)), std::system_error
    );
}

TEST_F(WitnessTest, excluded_member_does_not_supply_a_spec_vote) {
    rawstor::tests::TmpDir c, d;
    create_four(c.uri(), d.uri());
    auto config = proposed_config();
    config.roles[2] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    const std::vector<std::string> locations{
        a.uri(), b.uri(), c.uri(), d.uri(), w.uri()
    };
    for (size_t index = 0; index < locations.size(); ++index) {
        auto slot =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(locations[index])));
        if (index >= 3) {
            run(*queue, slot->remove(id, 0));
            auto wrong = spec;
            wrong.size *= 2;
            run(*queue,
                slot->create(
                    id, 0, wrong,
                    index == 4 ? RAWSTOR_MEMBER_WITNESS : RAWSTOR_MEMBER_DATA,
                    rawstor::tests::default_owner()
                ));
        }
        run(*queue, rawstor::tests::force_config(*slot, id, 0, index, config));
        run(*queue, slot->close());
    }
    refused();
}

TEST_F(WitnessTest, repaired_spec_rejoins_through_the_probe) {
    struct ProbeOpts {
        ProbeOpts() {
            RawstorOpts opts{};
            opts.mirror_probe_interval = 1;
            rawstor_opts_initialize(&opts);
        }
        ~ProbeOpts() { rawstor_opts_initialize(nullptr); }
    } opts;
    create();
    auto config = proposed_config();
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(w.uri())));
    run(*queue, slot->remove(id, 0));
    auto wrong = spec;
    wrong.size *= 2;
    run(*queue, slot->create(
                    id, 0, wrong, RAWSTOR_MEMBER_WITNESS,
                    rawstor::tests::default_owner()
                ));
    run(*queue, rawstor::tests::force_config(*slot, id, 0, 2, config));
    auto object = run(*queue, target->open(*queue, 0));
    write(*object);
    for (size_t i = 0; i < 30; ++i) {
        run(*queue, pause(*queue));
    }
    auto records = metas();
    EXPECT_NE(
        records[2].config.sync_history[0], records[0].config.sync_history[0]
    );
    EXPECT_EQ(records[2].spec.size, wrong.size);
    EXPECT_EQ(records[2].config.sync_history[0], config.config.sync_history[0]);
    // The probe owns recreation while this mirror is open. Removing the
    // divergent copy lets it allocate the canonical shape without racing
    // a second creator in this test.
    run(*queue, slot->remove(id, 0));
    bool rejoined = false;
    for (size_t i = 0; i < 5000 && !rejoined; ++i) {
        run(*queue, pause(*queue));
        records = metas();
        rejoined = records[2].config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
                   records[2].config.epoch == records[0].config.epoch &&
                   records[2].config.sync_history[0] ==
                       records[0].config.sync_history[0];
    }
    EXPECT_TRUE(rejoined);
    EXPECT_EQ(records[2].spec.size, spec.size);
    EXPECT_EQ(records[2].spec.width, spec.width);
    EXPECT_EQ(records[2].spec.chunk_size, spec.chunk_size);
    EXPECT_EQ(records[2].member_role, RAWSTOR_MEMBER_WITNESS);
    run(*queue, object->close(true));
    run(*queue, slot->close());
}

TEST_F(WitnessTest, resync_commit_rechecks_the_returned_spec) {
    create();
    auto metadata = metas();
    RawstorFrameMetaPayload stale{};
    ASSERT_EQ(rawstor_frame_meta_encode(&stale, &metadata.back()), 0);
    stale.config = {};
    rawstor::tests::Server server(29642, 256);
    auto session = std::make_unique<rawstor::tests::Session>(server);
    session->cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
    session->cmd_meta(RAWSTOR_MAGIC, 1, 0, stale);
    // The SYNCING role: a prepare and an accept.
    session->cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, stale);
    session->cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, stale);
    auto changed = stale;
    changed.size *= 2;
    // The rejoin: the member's answer carries the refreshed metadata.
    session->cmd_meta(RAWSTOR_MAGIC, 6, 0, stale);
    session->cmd_sync_accept_request();
    session->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 7, 0, true, changed
    );
    rawstor::Target mirrored(
        {rawstd::URI(a.uri() + "/" + id_string(id)),
         rawstd::URI(b.uri() + "/" + id_string(id)),
         rawstd::URI((rawstor::tests::loc("ost", 29642) + "/") + id_string(id))}
    );
    rawstor::Target data({rawstd::URI(a.uri() + "/" + id_string(id))});
    auto object = run(*queue, mirrored.open(*queue, 0));
    bool excluded = false;
    for (size_t i = 0; i < 5000 && !excluded; ++i) {
        run(*queue, pause(*queue));
        auto record =
            run(*queue, run(*queue, data.chunks(*queue)).front().meta(*queue))
                .front();
        excluded = record.config.sync_history[0] !=
                       metadata[0].config.sync_history[0] &&
                   record.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
                   record.config.resync_owner == 0;
    }
    EXPECT_TRUE(excluded);
    write(*object, "still writable");
    run(*queue, object->close(true));
}
