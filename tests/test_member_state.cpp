#include "backend.hpp"
#include "object.hpp"
#include "object_env.hpp"
#include "opts.h"
#include "owner.hpp"
#include "ports.hpp"
#include "register.hpp"
#include "revision.hpp"
#include "slot.hpp"
#include "stderr_capture.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <array>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <exception>
#include <fstream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>

#include <cerrno>

/*
 * A copy keeps its own DIRTY/CLEAN/LOST from the sessions writing it
 * (docs/mirroring.md, "DIRTY, CLEAN and LOST"): a file:// copy opened
 * directly is its own member, in this process.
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

class MemberObject {
private:
    rawstor::tests::TmpDir _dir;
    RawstdUUID _id;

public:
    rawstor::Target target;

    MemberObject() :
        _id(new_id()),
        target({rawstd::URI(rawstd::URI(_dir.uri()), id_string(_id))}) {}

    explicit MemberObject(const rawstd::URI& location) :
        _id(new_id()),
        target({rawstd::URI(location, id_string(_id))}) {}

    void create(rawio::Queue& queue) {
        RawstorObjectSpec spec{
            .size = 1u << 20,
            .width = 1,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        run(queue, target.create(queue, spec));
    }

    RawstorObjectMeta meta(rawio::Queue& queue) {
        return run(queue, target.meta(queue)).front();
    }
};

void write_one(rawio::Queue& queue, rawstor::Object& object) {
    std::string data = "ping";
    run(queue, object.pwrite(data.data(), data.size(), 0, false));
}

} // namespace

TEST(MemberStateTest, unreachable_metadata_cannot_be_opened_for_io) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dir;
    const auto id = new_id();
    const rawstd::URI location(dir.uri());
    auto slot = run(*queue, rawstor::Slot::create(*queue, location));
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 1;
    run(*queue,
        slot->create(
            id, 0, spec, RAWSTOR_MEMBER_DATA, rawstor::tests::default_owner()
        ));
    auto backend = run(*queue, rawstor::Backend::create(*queue, location));
    run(*queue, backend->set_state(
                    id, 0, RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
                    RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE
                ));
    run(*queue, backend->close());
    EXPECT_EQ(
        run(*queue, slot->meta(id, 0)).front().state,
        RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE
    );
    try {
        run(*queue, slot->open({}, id, 0, 0, RawstdUUID{}));
        FAIL() << "Unreachable member opened for I/O";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOTCONN);
    }
    run(*queue, slot->close());
}

namespace {

// A copy of one member created in `dir`, with nobody holding it open.
struct DirtyCopy {
    rawstor::tests::TmpDir dir;
    RawstdUUID id = new_id();
    rawstd::URI location{dir.uri()};
};

void mark_dirty(rawio::Queue& queue, const DirtyCopy& copy) {
    auto backend = run(queue, rawstor::Backend::create(queue, copy.location));
    run(queue, backend->set_state(
                   copy.id, 0, RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
                   RAWSTOR_OBJECT_SYNC_STATE_DIRTY
               ));
    run(queue, backend->close());
}

std::unique_ptr<rawstor::Slot>
create_copy(rawio::Queue& queue, const DirtyCopy& copy) {
    auto slot = run(queue, rawstor::Slot::create(queue, copy.location));
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 1;
    run(queue, slot->create(
                   copy.id, 0, spec, RAWSTOR_MEMBER_DATA,
                   rawstor::tests::default_owner()
               ));
    return slot;
}

} // namespace

// The first session to write a copy finds it marked DIRTY, with no writer
// of this process to account for it: whoever marked it is gone, as when its
// server was restarted, and the copy may lack writes it acknowledged.
TEST(MemberStateTest, first_writer_loses_a_copy_left_dirty) {
    auto queue = rawio::Queue::create(64);
    DirtyCopy copy;
    auto slot = create_copy(*queue, copy);
    mark_dirty(*queue, copy);

    RawstorObjectMeta meta =
        run(*queue, slot->open({}, copy.id, 0, 0, RawstdUUID{}));
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    run(*queue, slot->close());
}

// A session that finds the copy DIRTY while another one writes it has
// nothing to lose: the mark is the writer's.
TEST(MemberStateTest, a_second_writer_leaves_a_dirty_copy_alone) {
    auto queue = rawio::Queue::create(64);
    DirtyCopy copy;
    auto first = create_copy(*queue, copy);
    run(*queue, first->open({}, copy.id, 0, 0, RawstdUUID{}));
    mark_dirty(*queue, copy);

    auto second = run(*queue, rawstor::Slot::create(*queue, copy.location));
    RawstorObjectMeta meta =
        run(*queue, second->open({}, copy.id, 0, 0, RawstdUUID{}));
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    run(*queue, second->close());
    run(*queue, first->close());
}

TEST(MemberStateTest, a_read_only_open_leaves_a_dirty_copy_alone) {
    auto queue = rawio::Queue::create(64);
    DirtyCopy copy;
    auto slot = create_copy(*queue, copy);
    mark_dirty(*queue, copy);

    RawstorObjectMeta meta =
        run(*queue, slot->open({}, copy.id, 0, RAWSTOR_READONLY, RawstdUUID{}));
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    run(*queue, slot->close());
}

TEST(MemberStateTest, first_write_dirties_and_clean_close_cleans) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);

    std::unique_ptr<rawstor::Object> object =
        run(*queue, f.target.open(*queue, 0));
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(f.meta(*queue).writers, 1u);

    write_one(*queue, *object);
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);

    run(*queue, object->close());
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(f.meta(*queue).writers, 0u);
}

TEST(MemberStateTest, last_clean_departure_cleans) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);

    std::unique_ptr<rawstor::Object> a = run(*queue, f.target.open(*queue, 0));
    std::unique_ptr<rawstor::Object> b = run(*queue, f.target.open(*queue, 0));
    EXPECT_EQ(f.meta(*queue).writers, 2u);

    write_one(*queue, *a);
    run(*queue, a->close());
    // b still has it open: the copy stays DIRTY.
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    EXPECT_EQ(f.meta(*queue).writers, 1u);

    run(*queue, b->close());
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST(MemberStateTest, abandoned_writer_loses_the_copy) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);

    std::unique_ptr<rawstor::Object> a = run(*queue, f.target.open(*queue, 0));
    std::unique_ptr<rawstor::Object> b = run(*queue, f.target.open(*queue, 0));
    write_one(*queue, *a);
    run(*queue, a->close(false));
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_LOST);

    // A later clean departure does not hide it, and neither does a new
    // configuration.
    write_one(*queue, *b);
    rawstor::tests::Configuration config = f.meta(*queue).config;
    config.config.epoch += 1;
    run(*queue, rawstor::tests::force_config(*queue, f.target, 0, config));
    run(*queue, b->close());
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_LOST);

    // Only the end of a heal does.
    run(*queue, rawstor::tests::force_heal_end(*queue, f.target, 0, config));
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST(MemberStateTest, abandoned_reader_changes_nothing) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);

    // Open for writing, but nothing written: leaving uncleanly loses
    // nothing.
    std::unique_ptr<rawstor::Object> a = run(*queue, f.target.open(*queue, 0));
    run(*queue, a->close(false));
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST(
    MemberStateTest, accepted_configuration_keeps_the_state_and_records_roles
) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);

    std::unique_ptr<rawstor::Object> a = run(*queue, f.target.open(*queue, 0));
    write_one(*queue, *a);

    rawstor::tests::Configuration config{};
    config.config.epoch = 4;
    config.config.sync_history[0] = 0x44;
    config.roles.resize(1);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    run(*queue, rawstor::tests::force_config(*queue, f.target, 0, config));

    RawstorObjectMeta meta = f.meta(*queue);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    EXPECT_EQ(meta.config.epoch, 4u);
    EXPECT_EQ(meta.config.sync_history[0], 0x44u);

    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);

    run(*queue, a->close());
}

TEST(MemberStateTest, another_copys_resync_does_not_clear_lost) {
    auto queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);
    auto writer = run(*queue, f.target.open(*queue, 0));
    write_one(*queue, *writer);
    run(*queue, writer->close(false));
    ASSERT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_LOST);

    rawstor::tests::Configuration config = f.meta(*queue).config;
    config.roles.resize(1);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    ++config.config.epoch;
    config.config.resync_owner = 7;
    run(*queue, rawstor::tests::force_config(*queue, f.target, 0, config));
    ++config.config.epoch;
    ++config.config.sync_history[0];
    config.config.resync_owner = 0;
    run(*queue, rawstor::tests::force_config(*queue, f.target, 0, config));
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_LOST);

    run(*queue, rawstor::tests::force_heal_end(*queue, f.target, 0, config));
    EXPECT_EQ(f.meta(*queue).state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST(MemberStateTest, stale_read_does_not_fall_back_to_an_older_replica) {
    auto queue = rawio::Queue::create(16);
    rawstor::tests::TmpDir first, second;
    const auto id = id_string(new_id());
    rawstor::Target target(
        {rawstd::URI(rawstd::URI(first.uri()), id),
         rawstd::URI(rawstd::URI(second.uri()), id)}
    );
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 2;
    run(*queue, target.create(*queue, spec));
    auto reader = run(*queue, target.open(*queue, RAWSTOR_READONLY));

    rawstor::tests::Configuration next{};
    next.config = run(*queue, target.meta(*queue)).front().config;
    ++next.config.epoch;
    run(*queue, rawstor::tests::force_config(*queue, target, 0, next));

    char byte = 0;
    try {
        run(*queue, reader->pread(&byte, 1, 0));
        ADD_FAILURE() << "read succeeded under a stale configuration";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ESTALE);
    }
    run(*queue, reader->close());
}

TEST(MemberStateTest, role_change_requires_a_new_epoch) {
    auto queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);
    auto meta = f.meta(*queue);
    rawstor::tests::Configuration config = meta.config;
    config.roles.resize(1);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_SYNCING;
    config.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;
    EXPECT_FALSE(
        run(*queue,
            f.target.sync_accept(
                *queue, 0, rawstor::tests::above(meta), {}, config.config, meta
            ))
    );
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ++config.config.epoch;
    EXPECT_TRUE(
        run(*queue,
            f.target.sync_accept(
                *queue, 0, rawstor::tests::above(meta), {}, config.config, meta
            ))
    );
    auto persisted = f.meta(*queue);
    EXPECT_EQ(persisted.config.epoch, config.config.epoch);
    EXPECT_EQ(persisted.config.role, RAWSTOR_OBJECT_MEMBER_SYNCING);
}

TEST(MemberStateTest, healing_role_change_requires_a_new_epoch) {
    auto queue = rawio::Queue::create(64);
    MemberObject f;
    f.create(*queue);
    auto meta = f.meta(*queue);
    rawstor::tests::Configuration config = meta.config;
    config.roles.resize(1);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_HEALING;
    config.config.role = RAWSTOR_OBJECT_MEMBER_HEALING;
    EXPECT_FALSE(
        run(*queue,
            f.target.sync_accept(
                *queue, 0, rawstor::tests::above(meta), {}, config.config, meta
            ))
    );
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ++config.config.epoch;
    EXPECT_TRUE(
        run(*queue,
            f.target.sync_accept(
                *queue, 0, rawstor::tests::above(meta), {}, config.config, meta
            ))
    );
    auto persisted = f.meta(*queue);
    EXPECT_EQ(persisted.config.epoch, config.config.epoch);
    EXPECT_EQ(persisted.config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
}

// An mds:// object passes its writer's departure on to the chunks it
// opens: a clean close leaves their copies CLEAN, an abandoned one LOST.
// The OST marks a dropped session's copy as it notices the drop, on its
// own thread, so the state is waited for.
TEST(MemberStateTest, mds_object_passes_departure_to_its_chunks) {
    rawstor::tests::ObjectEnv env(8830, 8831);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    rawstor::Target target(
        {rawstd::URI(rawstd::URI(env.location()), id_string(new_id()))}
    );
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 1u << 20,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    auto wait_state = [&](RawstorObjectSyncStateValue state) {
        RawstorObjectSyncStateValue seen = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
        for (int i = 0; i < 500; ++i) {
            seen = run(*queue,
                       run(*queue, target.chunks(*queue)).front().meta(*queue))
                       .front()
                       .state;
            if (seen == state) {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return seen;
    };

    std::unique_ptr<rawstor::Object> a = run(*queue, target.open(*queue, 0));
    write_one(*queue, *a);
    EXPECT_EQ(
        wait_state(RAWSTOR_OBJECT_SYNC_STATE_DIRTY),
        RAWSTOR_OBJECT_SYNC_STATE_DIRTY
    );
    run(*queue, a->close());
    EXPECT_EQ(
        wait_state(RAWSTOR_OBJECT_SYNC_STATE_CLEAN),
        RAWSTOR_OBJECT_SYNC_STATE_CLEAN
    );

    std::unique_ptr<rawstor::Object> b = run(*queue, target.open(*queue, 0));
    write_one(*queue, *b);
    run(*queue, b->close(false));
    EXPECT_EQ(
        wait_state(RAWSTOR_OBJECT_SYNC_STATE_LOST),
        RAWSTOR_OBJECT_SYNC_STATE_LOST
    );
}

// Each writer has its own thread and Queue; metadata uses a third Slot.
// Phase barriers let us inspect completed operations without timing probes.
namespace {

void expect_clear_lost_with_writer(MemberObject& f) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    f.create(*queue);
    auto first = run(*queue, f.target.open(*queue, 0));
    auto second = run(*queue, f.target.open(*queue, 0));
    write_one(*queue, *first);
    run(*queue, first->close(false));
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    RawstorObjectMeta meta = f.meta(*queue);
    while (meta.state != RAWSTOR_OBJECT_SYNC_STATE_LOST &&
           std::chrono::steady_clock::now() < deadline) {
        meta = f.meta(*queue);
    }
    ASSERT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    ASSERT_EQ(meta.writers, 1u);
    rawstor::tests::Configuration config = meta.config;
    ++config.config.epoch;
    run(*queue, rawstor::tests::force_heal_end(*queue, f.target, 0, config));
    meta = f.meta(*queue);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    EXPECT_EQ(meta.writers, 1u);
    EXPECT_EQ(meta.config.epoch, config.config.epoch + 2);
    write_one(*queue, *second);
    run(*queue, second->close());
}

void expect_thread_shared_copy_state(MemberObject& f) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    f.create(*queue);
    std::barrier phase(3);
    std::array<std::exception_ptr, 2> errors{};
    std::array<std::thread, 2> writers;
    for (size_t i = 0; i < writers.size(); ++i) {
        writers[i] = std::thread([&, i]() {
            std::unique_ptr<rawio::Queue> worker_queue;
            std::unique_ptr<rawstor::Object> object;
            for (unsigned int step = 0; step < 4; ++step) {
                phase.arrive_and_wait();
                if (!errors[i]) {
                    try {
                        if (step == 0) {
                            worker_queue = rawio::Queue::create(64);
                            object =
                                run(*worker_queue,
                                    f.target.open(*worker_queue, 0));
                        } else if (step == 1) {
                            std::string data(4096, static_cast<char>('A' + i));
                            run(*worker_queue, object->pwrite(
                                                   data.data(), data.size(),
                                                   i * data.size(), false
                                               ));
                        } else if (step == i + 2) {
                            run(*worker_queue, object->close());
                        }
                    } catch (...) {
                        errors[i] = std::current_exception();
                    }
                }
                phase.arrive_and_wait();
            }
        });
    }
    for (unsigned int step = 0; step < 4; ++step) {
        phase.arrive_and_wait();
        if (step == 1) {
            // Metadata-only access competes with both first DIRTY marks.
            rawstor::tests::Configuration config{};
            config.config.epoch = 4;
            config.config.sync_history[0] = 0x44;
            config.roles.resize(1);
            config.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
            EXPECT_NO_THROW(
                run(*queue,
                    rawstor::tests::force_config(*queue, f.target, 0, config))
            );
        }
        phase.arrive_and_wait();
        EXPECT_NO_THROW({
            RawstorObjectMeta meta = f.meta(*queue);
            // A remote close completes before the server retires its session.
            const auto deadline =
                std::chrono::steady_clock::now() + std::chrono::seconds(5);
            const uint32_t expected_writers =
                step < 2 ? 2u : (step == 2 ? 1u : 0u);
            while (meta.writers != expected_writers &&
                   std::chrono::steady_clock::now() < deadline) {
                meta = f.meta(*queue);
            }
            EXPECT_EQ(meta.writers, step < 2 ? 2u : (step == 2 ? 1u : 0u));
            EXPECT_EQ(
                meta.state, step == 0 || step == 3
                                ? RAWSTOR_OBJECT_SYNC_STATE_CLEAN
                                : RAWSTOR_OBJECT_SYNC_STATE_DIRTY
            );
            if (step > 0) {
                EXPECT_EQ(meta.config.epoch, 4u);
                EXPECT_EQ(meta.config.sync_history[0], 0x44u);
            }
        });
    }
    for (std::thread& writer : writers) {
        writer.join();
    }
    for (const auto& error : errors) {
        if (error) {
            EXPECT_NO_THROW(std::rethrow_exception(error));
        }
    }
    std::unique_ptr<rawstor::Object> reader =
        run(*queue, f.target.open(*queue, RAWSTOR_READONLY));
    std::string actual(8192, '\0');
    EXPECT_EQ(
        run(*queue, reader->pread(actual.data(), actual.size(), 0)),
        actual.size()
    );
    EXPECT_EQ(actual, std::string(4096, 'A') + std::string(4096, 'B'));
    run(*queue, reader->close());
}

} // namespace

TEST(MemberStateTest, threads_share_copy_state_and_metadata_transitions) {
    MemberObject f;
    expect_thread_shared_copy_state(f);
}

TEST(MemberStateTest, ost_threads_share_copy_state_and_metadata_transitions) {
    rawstor::tests::ObjectEnv env(8788, 8789);
    MemberObject f(rawstd::URI((rawstor::tests::loc("ost", 8789))));
    expect_thread_shared_copy_state(f);
}

namespace {

void expect_metadata_rounds_wait_for_admitted_writes(bool second_accept) {
    rawstor::tests::TmpDir dir;
    auto data_queue = rawio::Queue::create(32);
    auto metadata_queue = rawio::Queue::create(32);
    const rawstd::URI location(dir.uri());
    const RawstdUUID id = new_id();
    const RawstdUUID owner = rawstor::tests::default_owner();
    auto writer =
        run(*data_queue, rawstor::Slot::create(*data_queue, location));
    auto controller =
        run(*metadata_queue, rawstor::Slot::create(*metadata_queue, location));
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 1;
    run(*data_queue, writer->create(id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
    RawstorObjectConfig initial{};
    initial.epoch = 1;
    initial.sync_history[0] = 0x44;
    initial.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    RawstorObjectMeta reply{};
    ASSERT_TRUE(
        run(*metadata_queue,
            controller->sync_accept(id, 0, 0, {1, 7}, {}, initial, reply))
    );
    run(*data_queue, writer->open({}, id, 0, 0, RawstdUUID{}));
    const std::string warm = "warm";
    run(*data_queue, writer->pwrite(warm.data(), warm.size(), 0, false, 1));
    const std::string data(4096, 'w');
    auto written = writer->pwrite(data.data(), data.size(), 4096, false, 1);
    EXPECT_FALSE(written.done());

    RawstorObjectConfig first_config = initial;
    first_config.epoch = 2;
    RawstorObjectMeta first_reply{};
    const RawstorObjectBallot first_ballot{2, 7};
    const RawstorObjectBallot second_ballot{3, 7};
    const RawstorObjectBallot next{};
    auto first = controller->sync_accept(
        id, 0, 0, first_ballot, next, first_config, first_reply
    );
    // This record-only operation can finish once the epoch barrier lets the
    // admitted write acquire its DIRTY-mark lock. The data queue stays paused.
    run(*metadata_queue, controller->set_owner(id, 0, owner));
    EXPECT_FALSE(first.done());
    EXPECT_FALSE(written.done());

    RawstorObjectMeta second_reply{};
    RawstorObjectConfig second_config = initial;
    second_config.epoch = 3;
    auto second =
        second_accept
            ? controller->sync_accept(
                  id, 0, 0, second_ballot, next, second_config, second_reply
              )
            : controller->sync_prepare(id, 0, second_ballot, second_reply);
    // Drive the competing round without releasing the original data write.
    run(*metadata_queue, controller->set_owner(id, 0, owner));
    if (second_accept) {
        EXPECT_FALSE(second.done())
            << "new epoch accepted before an older write settled";
    }
    EXPECT_FALSE(written.done());
    EXPECT_EQ(run(*data_queue, std::move(written)), data.size());
    run(*metadata_queue, std::move(first));
    EXPECT_TRUE(run(*metadata_queue, std::move(second)));

    const auto current = run(*metadata_queue, controller->meta(id, 0)).front();
    try {
        EXPECT_EQ(
            run(*data_queue,
                writer->pwrite(
                    data.data(), data.size(), 8192, false, current.config.epoch
                )),
            data.size()
        );
    } catch (const std::system_error& error) {
        ADD_FAILURE() << "accepted epoch " << current.config.epoch
                      << " was refused: " << error.what();
    }
    run(*data_queue, writer->close());
    run(*metadata_queue, controller->close());
}

void expect_copy_write_requests(
    const rawstd::URI& location,
    RawstorObjectMemberRole role = RAWSTOR_OBJECT_MEMBER_SYNCING
) {
    auto queue = rawio::Queue::create(16);
    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString id_string;
    rawstd_uuid_to_string(&id, &id_string);
    rawstor::Target target({rawstd::URI(location, id_string)});
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));
    auto writer = run(*queue, rawstor::Slot::create(*queue, location));
    auto peer = run(*queue, rawstor::Slot::create(*queue, location));
    run(*queue, writer->open({}, id, 0, 0, RawstdUUID{}));
    run(*queue, peer->open({}, id, 0, 0, RawstdUUID{}));

    auto reader = run(*queue, rawstor::Slot::create(*queue, location));
    run(*queue, reader->open({}, id, 0, RAWSTOR_READONLY, RawstdUUID{}));
    auto expect_stale = [&](rawstd::Task<size_t> task) {
        try {
            run(*queue, std::move(task));
            ADD_FAILURE() << "stale request accepted";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ESTALE);
        }
    };
    rawstor::tests::Configuration config{};
    config.config.epoch = 5;
    config.roles.resize(1);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    run(*queue, rawstor::tests::force_config(*peer, id, 0, 0, config));
    std::string client_data(512, 'W');
    char byte = 0;
    iovec part{&byte, 1};
    for (uint64_t epoch : {0, 4}) {
        expect_stale(reader->pread(&byte, 1, 0, epoch));
        expect_stale(reader->preadv(&part, 1, 1, 0, epoch));
    }
    EXPECT_EQ(run(*queue, reader->pread(&byte, 1, 0, 5)), 1u);
    EXPECT_EQ(run(*queue, reader->preadv(&part, 1, 1, 0, 5)), 1u);
    run(*queue, reader->close());
    expect_stale(
        writer->pwrite(client_data.data(), client_data.size(), 512, false, 4)
    );
    iovec stale_iov{client_data.data(), client_data.size()};
    expect_stale(
        writer->pwritev(&stale_iov, 1, client_data.size(), 512, false, 4)
    );
    expect_stale(writer->discard(512, 0, 4));
    expect_stale(writer->write_zeroes(512, 0, false, false, 4));
    try {
        run(*queue, writer->flush(4));
        ADD_FAILURE() << "stale flush accepted";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ESTALE);
    }
    // RESYNC needs a copy currently tracking client writes.
    expect_stale(writer->resync_pwrite(
        client_data.data(), client_data.size(), 0, false, 5
    ));

    config.config.epoch = 7;
    config.roles[0] = role;
    run(*queue, rawstor::tests::force_config(*peer, id, 0, 0, config));
    ASSERT_EQ(
        run(*queue, writer->pwrite(
                        client_data.data(), client_data.size(), 512, false, 7
                    )),
        client_data.size()
    );
    // Protect only the bytes written, including partial sectors.
    ASSERT_EQ(
        run(*queue, writer->pwrite(client_data.data(), 10, 1636, false, 7)), 10u
    );
    std::string prefix(12, 'P');
    ASSERT_EQ(
        run(*queue,
            writer->pwrite(prefix.data(), prefix.size(), 1628, false, 7)),
        prefix.size()
    );
    std::string left = "abc";
    std::string right = "xyz";
    iovec parts[] = {{left.data(), left.size()}, {right.data(), right.size()}};
    ASSERT_EQ(run(*queue, writer->pwritev(parts, 2, 6, 1533, false, 7)), 6u);
    std::string repair(2048, 'R');
    ASSERT_EQ(
        run(*queue,
            peer->resync_pwrite(repair.data(), repair.size(), 0, false, 7)),
        repair.size()
    );
    std::string data(2048, '\0');
    ASSERT_EQ(
        run(*queue, writer->pread(data.data(), data.size(), 0, 7)), data.size()
    );
    std::string expected(2048, 'R');
    expected.replace(512, client_data.size(), client_data);
    expected.replace(1636, 10, client_data.data(), 10);
    expected.replace(1628, prefix.size(), prefix);
    expected.replace(1533, 6, left + right);
    EXPECT_EQ(data, expected);
    ASSERT_EQ(
        run(*queue, peer->resync_write_zeroes(data.size(), 0, false, false, 7)),
        data.size()
    );
    ASSERT_EQ(
        run(*queue, writer->pread(data.data(), data.size(), 0, 7)), data.size()
    );
    expected.assign(2048, '\0');
    expected.replace(512, client_data.size(), client_data);
    expected.replace(1636, 10, client_data.data(), 10);
    expected.replace(1628, prefix.size(), prefix);
    expected.replace(1533, 6, left + right);
    EXPECT_EQ(data, expected);

    // Raising the configuration on another open preserves admitted data.
    std::string block(4096, 'A');
    auto written = writer->pwrite(block.data(), block.size(), 4096, false, 7);
    bool remote = location.scheme() == "ost";
    if (remote) {
        // A second connection may deliver SET_CONFIG before the first
        // connection has delivered this write. Await its acknowledgement.
        EXPECT_EQ(run(*queue, std::move(written)), block.size());
    }
    config.config.epoch = 9;
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    run(*queue, rawstor::tests::force_config(*peer, id, 0, 0, config));
    std::string actual(block.size(), '\0');
    ASSERT_EQ(
        run(*queue, peer->pread(actual.data(), actual.size(), 4096, 9)),
        actual.size()
    );
    EXPECT_EQ(actual, block);
    if (!remote) {
        EXPECT_EQ(run(*queue, std::move(written)), block.size());
    }
    expect_stale(
        writer->pwrite(client_data.data(), client_data.size(), 0, false, 7)
    );
    expect_stale(
        peer->resync_pwrite(repair.data(), repair.size(), 0, false, 9)
    );
    // The copy has a record: a request with no epoch is refused too.
    expect_stale(
        writer->pwrite(client_data.data(), client_data.size(), 0, false, 0)
    );
    EXPECT_EQ(
        run(*queue, writer->pwrite(
                        client_data.data(), client_data.size(), 0, false, 9
                    )),
        client_data.size()
    );
    run(*queue, writer->flush(9));
    run(*queue, peer->flush(9));
    run(*queue, writer->leave());
    run(*queue, peer->leave());
    run(*queue, writer->close());
    run(*queue, peer->close());
    auto meta =
        run(*queue, run(*queue, target.chunks(*queue)).front().meta(*queue))
            .front();
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(meta.writers, 0u);
}

} // namespace

TEST(MemberStateTest, a_prepare_cannot_leave_an_unaccepted_epoch_fenced) {
    expect_metadata_rounds_wait_for_admitted_writes(false);
}

TEST(MemberStateTest, a_second_epoch_waits_for_every_older_admitted_write) {
    expect_metadata_rounds_wait_for_admitted_writes(true);
}

TEST(MemberStateTest, an_ost_client_does_not_fence_an_unaccepted_epoch) {
    rawstor::tests::ObjectEnv env(26300, 26301);
    auto data_queue = rawio::Queue::create(32);
    auto metadata_queue = rawio::Queue::create(32);
    auto native_queue = rawio::Queue::create(32);
    const rawstd::URI location(rawstor::tests::loc("ost", 26301));
    const RawstdUUID id = new_id();
    const RawstdUUID owner = rawstor::tests::default_owner();
    auto native = run(
        *native_queue,
        rawstor::Slot::create(*native_queue, rawstd::URI(env.ost_location()))
    );
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 1;
    run(*native_queue, native->create(id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
    RawstorObjectConfig config{};
    config.epoch = 1;
    config.sync_history[0] = 0x44;
    config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    RawstorObjectMeta reply{};
    ASSERT_TRUE(run(
        *native_queue, native->sync_accept(id, 0, 0, {1, 7}, {}, config, reply)
    ));
    auto writer =
        run(*data_queue, rawstor::Slot::create(*data_queue, location));
    auto controller =
        run(*metadata_queue, rawstor::Slot::create(*metadata_queue, location));
    run(*data_queue, writer->open({}, id, 0, 0, RawstdUUID{}));
    const std::string data(4096, 'w');
    run(*data_queue, writer->pwrite(data.data(), data.size(), 0, false, 1));
    auto written = writer->pwrite(data.data(), data.size(), 4096, false, 1);
    EXPECT_FALSE(written.done());

    config.epoch = 2;
    const RawstorObjectBallot proposed{2, 7};
    const RawstorObjectBallot next{};
    RawstorObjectMeta proposed_reply{};
    auto accepted = controller->sync_accept(
        id, 0, 0, proposed, next, config, proposed_reply
    );
    run(*metadata_queue, controller->set_owner(id, 0, owner));
    // This request reaches the store independently of the client's register
    // lock, as another process's prepare would.
    RawstorObjectMeta promised{};
    ASSERT_TRUE(
        run(*native_queue, native->sync_prepare(id, 0, {3, 7}, promised))
    );
    try {
        run(*data_queue, std::move(written));
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), ESTALE);
    }
    run(*metadata_queue, std::move(accepted));
    const auto current = run(*native_queue, native->meta(id, 0)).front();
    try {
        EXPECT_EQ(
            run(*data_queue,
                writer->pwrite(
                    data.data(), data.size(), 8192, false, current.config.epoch
                )),
            data.size()
        );
    } catch (const std::system_error& error) {
        ADD_FAILURE() << "remote accepted epoch " << current.config.epoch
                      << " was refused: " << error.what();
    }
    run(*data_queue, writer->close());
    run(*metadata_queue, controller->close());
    run(*native_queue, native->close());
}

TEST(MemberStateTest, shared_copy_fences_and_preserves_client_sectors) {
    rawstor::tests::TmpDir dir;
    expect_copy_write_requests(rawstd::URI(dir.uri()));
}

TEST(MemberStateTest, ost_forwards_copy_write_requests_to_slot) {
    rawstor::tests::ObjectEnv env(8796, 8797);
    expect_copy_write_requests(rawstd::URI((rawstor::tests::loc("ost", 8797))));
}

TEST(MemberStateTest, healing_preserves_concurrent_client_writes) {
    rawstor::tests::TmpDir dir;
    expect_copy_write_requests(
        rawstd::URI(dir.uri()), RAWSTOR_OBJECT_MEMBER_HEALING
    );
}

TEST(MemberStateTest, ost_healing_preserves_concurrent_client_writes) {
    rawstor::tests::ObjectEnv env(8796, 8797);
    expect_copy_write_requests(
        rawstd::URI((rawstor::tests::loc("ost", 8797))),
        RAWSTOR_OBJECT_MEMBER_HEALING
    );
}

TEST(MemberStateTest, clear_lost_keeps_an_open_writer_dirty) {
    MemberObject f;
    expect_clear_lost_with_writer(f);
}

TEST(MemberStateTest, ost_clear_lost_keeps_an_open_writer_dirty) {
    rawstor::tests::ObjectEnv env(8786, 8787);
    MemberObject f(rawstd::URI((rawstor::tests::loc("ost", 8787))));
    expect_clear_lost_with_writer(f);
}

TEST(
    MemberStateTest,
    resync_tracking_bounds_fragmentation_and_reuses_merged_ranges
) {
    rawstor::tests::TmpDir dir;
    auto queue = rawio::Queue::create(16);
    RawstdUUID id = new_id();
    rawstd::URI location(dir.uri());
    rawstor::Target target({rawstd::URI(location, id_string(id))});
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));
    auto slot = run(*queue, rawstor::Slot::create(*queue, location));
    run(*queue, slot->open({}, id, 0, 0, RawstdUUID{}));
    rawstor::tests::Configuration config{};
    config.config.epoch = 2;
    config.roles.resize(1);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_SYNCING;
    run(*queue, rawstor::tests::force_config(*slot, id, 0, 0, config));
    char data = 'B';
    size_t count = 0;
    bool limited = false;
    for (; count < 250000; ++count) {
        try {
            run(*queue, slot->pwrite(&data, 1, 2 * count, false, 2));
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ENOBUFS);
            limited = true;
            break;
        }
    }
    EXPECT_TRUE(limited);
    EXPECT_GT(count, 1u);
    // Updating an existing range needs no extra capacity; bridging two
    // ranges frees capacity for a new, disjoint write.
    EXPECT_EQ(run(*queue, slot->pwrite(&data, 1, 0, false, 2)), 1u);
    EXPECT_EQ(run(*queue, slot->pwrite(&data, 1, 1, false, 2)), 1u);
    EXPECT_EQ(run(*queue, slot->pwrite(&data, 1, 2 * count, false, 2)), 1u);
    std::string repair(4, 'R');
    EXPECT_EQ(
        run(*queue,
            slot->resync_pwrite(repair.data(), repair.size(), 0, false, 2)),
        repair.size()
    );
    std::string actual(4, '\0');
    EXPECT_EQ(
        run(*queue, slot->pread(actual.data(), actual.size(), 0, 2)),
        actual.size()
    );
    EXPECT_EQ(actual, "BBBR");
    run(*queue, slot->leave());
    run(*queue, slot->close());
}

TEST(ProtocolTest, config_wire_layout_preserves_existing_offsets) {
    EXPECT_EQ(sizeof(RawstorFrameConfig), 152u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, epoch), 0u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, sync_history), 8u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, resync_owner), 48u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, role), 56u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, phase), 57u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, reserved), 58u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, resync_renewal), 60u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, revision), 64u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, plan_id), 80u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, plan_gen), 96u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, source), 104u);
    EXPECT_EQ(offsetof(RawstorFrameConfig, target), 128u);

    RawstorFrameConfig wire{};
    RawstorObjectConfig config{};
    config.resync_renewal = UINT32_MAX;
    ASSERT_EQ(rawstor_frame_config_decode(&wire, &config), 0);
    EXPECT_EQ(config.resync_renewal, 0u);
}

TEST(ProtocolTest, metadata_round_trip_preserves_members_and_register) {
    for (auto role : {RAWSTOR_MEMBER_DATA, RAWSTOR_MEMBER_WITNESS}) {
        RawstorObjectMeta input{};
        input.spec = {
            .size = UINT64_C(1) << 63,
            .width = 254,
            .chunk_size = UINT64_C(1) << 63,
            .stripe_width = UINT64_MAX,
            .failure_domain = 5
        };
        input.member_role = role;
        input.state = RAWSTOR_OBJECT_SYNC_STATE_LOST;
        input.writers = 3;
        input.config.epoch = 23;
        input.config.sync_history[0] = 42;
        input.config.sync_history[4] = 19;
        input.config.resync_owner = 11;
        input.config.resync_renewal = UINT32_MAX;
        input.config.role = RAWSTOR_OBJECT_MEMBER_HEALING;
        input.promised = {5, 7};
        input.accepted = {3, 9};
        RawstorFrameMetaPayload wire{};
        ASSERT_EQ(rawstor_frame_meta_encode(&wire, &input), 0);
        RawstorObjectMeta output{};
        ASSERT_EQ(rawstor_frame_meta_decode(&wire, &output), 0);
        EXPECT_EQ(output.spec.size, input.spec.size);
        EXPECT_EQ(output.spec.width, input.spec.width);
        EXPECT_EQ(output.spec.chunk_size, input.spec.chunk_size);
        EXPECT_EQ(output.spec.stripe_width, input.spec.stripe_width);
        EXPECT_EQ(output.spec.failure_domain, input.spec.failure_domain);
        EXPECT_EQ(output.member_role, role);
        EXPECT_EQ(output.state, input.state);
        EXPECT_EQ(output.writers, input.writers);
        EXPECT_EQ(output.config.epoch, input.config.epoch);
        EXPECT_EQ(output.config.sync_history[0], input.config.sync_history[0]);
        EXPECT_EQ(output.config.sync_history[4], 19u);
        EXPECT_EQ(output.config.resync_owner, 11u);
        EXPECT_EQ(output.config.resync_renewal, UINT32_MAX);
        EXPECT_EQ(output.config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
        EXPECT_EQ(output.promised.counter, 5u);
        EXPECT_EQ(output.promised.proposer, 7u);
        EXPECT_EQ(output.accepted.counter, 3u);
        EXPECT_EQ(output.accepted.proposer, 9u);
    }
}

TEST(ProtocolTest, conversion_rejects_unrepresentable_metadata) {
    RawstorObjectMeta meta{};
    meta.member_role = RAWSTOR_MEMBER_DATA;
    meta.spec.width = 256;
    RawstorFrameMetaPayload wire{};
    EXPECT_EQ(rawstor_frame_meta_encode(&wire, &meta), EINVAL);
    meta.spec.width = 2;
    meta.spec.chunk_size = 3;
    EXPECT_EQ(rawstor_frame_meta_encode(&wire, &meta), EINVAL);
    meta.spec.chunk_size = 4096;
    ASSERT_EQ(rawstor_frame_meta_encode(&wire, &meta), 0);
    wire.chunk_shift = 64;
    EXPECT_EQ(rawstor_frame_meta_decode(&wire, &meta), EPROTO);
    wire.chunk_shift = 12;
    wire.member_role = 0;
    EXPECT_EQ(rawstor_frame_meta_decode(&wire, &meta), EPROTO);
    wire.member_role = RAWSTOR_MEMBER_DATA;
    wire.config.role =
        static_cast<RawstorObjectMemberRole>(RAWSTOR_OBJECT_MEMBER_HEALING + 1);
    EXPECT_EQ(rawstor_frame_meta_decode(&wire, &meta), EPROTO);
}

TEST(ProtocolTest, config_encoding_preserves_the_local_role) {
    RawstorObjectConfig config{};
    config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    RawstorFrameConfig wire;
    memset(&wire, 0xff, sizeof(wire));
    ASSERT_EQ(rawstor_frame_config_encode(&wire, &config), 0);
    EXPECT_EQ(wire.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(wire.epoch, 0u);
    EXPECT_EQ(sizeof(wire), 152u);
    for (uint8_t byte : wire.reserved) {
        EXPECT_EQ(byte, 0u);
    }
    for (uint8_t byte : wire.source.reserved) {
        EXPECT_EQ(byte, 0u);
    }
    config.role =
        static_cast<RawstorObjectMemberRole>(RAWSTOR_OBJECT_MEMBER_HEALING + 1);
    EXPECT_EQ(rawstor_frame_config_encode(&wire, &config), EINVAL);
}

// The membership reference and summary travel with the value, and a
// malformed one is refused on either side.
TEST(ProtocolTest, config_encoding_carries_the_membership) {
    RawstorObjectConfig config{};
    config.epoch = 3;
    rawstor::tests::set_uuid(config.revision, 41);
    config.phase = RAWSTOR_OBJECT_PHASE_ADD;
    rawstor::tests::set_uuid(config.plan_id, 7);
    config.plan_gen = 2;
    config.source = rawstor::tests::voter_set(40, 2, 1, 1);
    config.target = rawstor::tests::voter_set(42, 3, 0, 0);
    RawstorFrameConfig wire;
    ASSERT_EQ(rawstor_frame_config_encode(&wire, &config), 0);
    RawstorObjectConfig decoded;
    ASSERT_EQ(rawstor_frame_config_decode(&wire, &decoded), 0);
    EXPECT_TRUE(rawstor_object_same_membership(&decoded, &config, 1));
    EXPECT_EQ(memcmp(decoded.plan_id, config.plan_id, 16), 0);
    EXPECT_EQ(decoded.target.data, 3u);

    // The holders of one revision differ only in their own bits.
    RawstorObjectConfig other = config;
    other.source.member = 0;
    other.target.member = 1;
    EXPECT_TRUE(rawstor_object_same_membership(&other, &config, 0));
    EXPECT_FALSE(rawstor_object_same_membership(&other, &config, 1));
    other.plan_gen = 3;
    EXPECT_FALSE(rawstor_object_same_membership(&other, &config, 0));

    // Settled with a target, a set without voters, a bit other than 0 or 1,
    // and a revision 0 that names anything.
    RawstorFrameConfig bad = wire;
    bad.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
    EXPECT_EQ(rawstor_frame_config_decode(&bad, &decoded), EINVAL);
    bad = wire;
    bad.target.data = 0;
    EXPECT_EQ(rawstor_frame_config_decode(&bad, &decoded), EINVAL);
    bad = wire;
    bad.source.member = 2;
    EXPECT_EQ(rawstor_frame_config_decode(&bad, &decoded), EINVAL);
    RawstorObjectConfig plain{};
    rawstor::tests::set_uuid(plain.plan_id, 1);
    EXPECT_EQ(rawstor_frame_config_encode(&wire, &plain), EINVAL);
}

TEST(ProtocolTest, allocation_preserves_identity_and_placement) {
    RawstorObjectSpec input{
        .size = 16384,
        .width = 2,
        .chunk_size = 4096,
        .stripe_width = 3,
        .failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER
    };
    RawstorFrameAllocatePayload wire{};
    wire.object_id[0] = 17;
    wire.chunk_offset = 4096;
    ASSERT_EQ(
        rawstor_frame_allocate_encode(&wire, &input, RAWSTOR_MEMBER_WITNESS), 0
    );
    EXPECT_EQ(wire.object_id[0], 17);
    EXPECT_EQ(wire.chunk_offset, 4096u);
    RawstorObjectSpec output{};
    RawstorMemberRole role{};
    ASSERT_EQ(rawstor_frame_allocate_decode(&wire, &output, &role), 0);
    EXPECT_EQ(output.size, input.size);
    EXPECT_EQ(output.width, input.width);
    EXPECT_EQ(output.chunk_size, input.chunk_size);
    EXPECT_EQ(output.stripe_width, input.stripe_width);
    EXPECT_EQ(output.failure_domain, input.failure_domain);
    EXPECT_EQ(role, RAWSTOR_MEMBER_WITNESS);
}

TEST(ProtocolTest, rejects_unknown_sync_states_but_preserves_unreachable) {
    RawstorFrameMetaPayload wire{};
    wire.member_role = RAWSTOR_MEMBER_DATA;
    wire.width = 1;
    RawstorObjectMeta meta{};
    for (unsigned int state = 0; state <= UINT8_MAX; ++state) {
        wire.state = static_cast<RawstorSyncStateType>(state);
        int result = rawstor_frame_meta_decode(&wire, &meta);
        EXPECT_EQ(result, state <= RAWSTOR_OBJECT_SYNC_STATE_LOST ? 0 : EPROTO);
        if (result == 0) {
            EXPECT_EQ(static_cast<unsigned int>(meta.state), state);
        }
    }
}

TEST(MemberStateTest, unknown_persisted_state_is_rejected_for_io) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dir;
    const auto id = new_id();
    const rawstd::URI location(dir.uri());
    auto slot = run(*queue, rawstor::Slot::create(*queue, location));
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 1;
    run(*queue,
        slot->create(
            id, 0, spec, RAWSTOR_MEMBER_DATA, rawstor::tests::default_owner()
        ));
    auto backend = run(*queue, rawstor::Backend::create(*queue, location));
    run(*queue, backend->set_state(
                    id, 0, RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
                    static_cast<RawstorObjectSyncStateValue>(255)
                ));
    run(*queue, backend->close());
    try {
        run(*queue, slot->open({}, id, 0, 0, RawstdUUID{}));
        FAIL() << "Unknown sync state opened for I/O";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EILSEQ);
    }
    run(*queue, slot->close());
}

TEST(MemberStateTest, malformed_persisted_metadata_is_not_retried) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dir;
    const auto id = new_id();
    auto slot =
        run(*queue, rawstor::Slot::create(*queue, rawstd::URI(dir.uri())));
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 1;
    run(*queue,
        slot->create(
            id, 0, spec, RAWSTOR_MEMBER_DATA, rawstor::tests::default_owner()
        ));
    const auto path = dir.path() / id_string(id) / "0" / "meta";
    std::ifstream input(path, std::ios::binary);
    const std::string original((std::istreambuf_iterator<char>(input)), {});
    ASSERT_FALSE(original.empty());
    input.close();
    auto write_meta = [&](const std::string& contents) {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        output.write(contents.data(), contents.size());
        output.close();
        ASSERT_TRUE(output.good());
    };
    for (bool truncated : {false, true}) {
        SCOPED_TRACE(truncated);
        std::string malformed = original;
        malformed[0] = '!';
        if (truncated) {
            malformed.resize(3);
        }
        write_meta(malformed);
        rawstor::tests::ScopedStderrCapture capture;
        int error = 0;
        try {
            run(*queue, slot->meta(id, 0, RawstdUUID{}));
        } catch (const std::system_error& e) {
            error = e.code().value();
        }
        const auto log = capture.take();
        EXPECT_EQ(error, EILSEQ);
        EXPECT_NE(log.find("Malformed object meta:"), std::string::npos);
        EXPECT_EQ(
            log.find("Malformed object meta:"),
            log.rfind("Malformed object meta:")
        );
        EXPECT_EQ(log.find("retrying"), std::string::npos);
        write_meta(original);
        const auto records = run(*queue, slot->meta(id, 0, RawstdUUID{}));
        ASSERT_EQ(records.size(), 1u);
        EXPECT_EQ(records.front().state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    }
    run(*queue, slot->close());
}
