// An OST keeps itself in the topology of the MDS of its cluster (docs/mds.md,
// "OST registration"): a real ostserver::Registrar serving a file:// store,
// against a real mdsserver::Server.
#include "ports.hpp"
#include "rawio_sync.hpp"
#include "tmp_dir.hpp"

#include "mds_backend.hpp"

#include <mds/server.hpp>
#include <mds/store.hpp>

#include <ost/registrar.hpp>

#include "slot.hpp"

#include <rawio/queue.hpp>

#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#include <unistd.h>

namespace {

using rawstor::mdsserver::ObjectStore;
using rawstor::mdsserver::TopologyOST;
using rawstor::ostserver::Registrar;

const char* const ost_id = "018f4e2a-0000-7000-8000-0000000000a1";

// A real rawstor-mds on its own thread. Its store is the test's to look at.
class Mds {
private:
    rawstor::tests::TmpDir _dir;
    std::unique_ptr<ObjectStore> _store;
    int _listen_fd;
    int _wake_write_fd = -1;
    std::thread _thread;
    unsigned int _port;

public:
    Mds(unsigned int port, const rawstor::mdsserver::Opts& opts) :
        _store(
            std::make_unique<ObjectStore>(
                "sqlite://" + (_dir.path() / "mds.db").string(), opts
            )
        ),
        _listen_fd(
            rawstor::mdsserver::Server::bind_listen(
                "127.0.0.1", rawstor::tests::port(port)
            )
        ),
        _port(rawstor::tests::port(port)) {
        rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
        _wake_write_fd = wake.release_write();
        _thread = std::thread([this, wake_fd = wake.release_read()]() {
            rawstor::mdsserver::Server s(64, _listen_fd, *_store, wake_fd);
            s.loop();
            close(wake_fd);
        });
    }

    Mds(const Mds&) = delete;
    Mds& operator=(const Mds&) = delete;

    ~Mds() {
        char byte = 0;
        ssize_t ignored = write(_wake_write_fd, &byte, 1);
        (void)ignored;
        _thread.join();
        close(_wake_write_fd);
        close(_listen_fd);
    }

    ObjectStore& store() { return *_store; }

    std::string location() const {
        return "mds://127.0.0.1:" + std::to_string(_port);
    }
};

// A Registrar on its own thread, stopped and joined when it goes.
class Ost {
private:
    Registrar _registrar;
    std::thread _thread;

public:
    Ost(Registrar::Config config, const std::string& store) :
        _registrar(std::move(config), rawstd::URI(store), nullptr),
        _thread([this]() { _registrar.loop(); }) {}

    Ost(const Ost&) = delete;
    Ost& operator=(const Ost&) = delete;

    ~Ost() { stop(); }

    Registrar& registrar() { return _registrar; }

    void stop() {
        if (_thread.joinable()) {
            _registrar.stop();
            _thread.join();
        }
    }
};

rawstor::mdsserver::Opts fast_opts() {
    rawstor::mdsserver::Opts opts;
    opts.heartbeat_interval = 100;
    opts.info_refresh_delay = 0;
    return opts;
}

Registrar::Config config_of(const Mds& mds) {
    Registrar::Config config;
    EXPECT_EQ(rawstd_uuid_from_string(&config.id, ost_id), 0);
    config.mds = mds.location();
    config.location = "ost://127.0.0.1:1";
    config.weight = 7;
    config.domain = "dc1/rack1/host1";
    return config;
}

// Waits, up to a generous limit, for what a background thread is to bring
// about.
bool eventually(const std::function<bool()>& condition) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!condition()) {
        if (std::chrono::steady_clock::now() > deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return true;
}

RawstdUUID id_of(const char* text) {
    RawstdUUID id{};
    EXPECT_EQ(rawstd_uuid_from_string(&id, text), 0);
    return id;
}

} // namespace

TEST(RegistrationTest, an_ost_registers_itself_and_leaves) {
    Mds mds(8950, fast_opts());
    rawstor::tests::TmpDir store;
    RawstdUUID id = id_of(ost_id);
    {
        Ost ost(config_of(mds), store.uri());
        ASSERT_TRUE(eventually([&] {
            return mds.store().backend_available(id);
        }));
        auto topology = mds.store().topology();
        ASSERT_EQ(topology->osts().size(), 1u);
        const TopologyOST& entry = topology->osts()[0];
        EXPECT_EQ(rawstd_uuid_cmp(&entry.id, &id), 0);
        EXPECT_EQ(entry.location, "ost://127.0.0.1:1");
        EXPECT_EQ(entry.weight, 7u);
        EXPECT_EQ(entry.path[0], "");
        EXPECT_EQ(entry.path[1], "dc1");
        EXPECT_EQ(entry.path[2], "rack1");
        EXPECT_EQ(entry.path[3], "host1");
        EXPECT_TRUE(entry.supports(rawstor::mdsserver::Role::Data));
        EXPECT_TRUE(entry.supports(rawstor::mdsserver::Role::Witness));
    }
    // Stopped: it said it leaves, and with nothing on it it is gone.
    EXPECT_FALSE(mds.store().backend_available(id));
    EXPECT_TRUE(mds.store().topology()->osts().empty());
}

// The store is sampled again once a member is created on it: the MDS sees
// the space it takes well before the next regular sample.
TEST(RegistrationTest, a_change_of_members_is_sampled) {
    Mds mds(8951, fast_opts());
    rawstor::tests::TmpDir store;
    Ost ost(config_of(mds), store.uri());
    ASSERT_TRUE(eventually([&] {
        return mds.store().backend_available(id_of(ost_id));
    }));
    uint64_t before = mds.store().info().used;

    auto queue = rawio::Queue::create(64);
    std::string target =
        rawstd::URI(
            rawstd::URI(store.uri()), "018f4e2a-3000-7000-8000-0000000000a1"
        )
            .str();
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 1;
    spec.chunk_size = spec.size;
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_create(
                    queue.get(), target.c_str(), &spec, cb, data
                );
            }
        ),
        0
    );
    ost.registrar().members_changed();

    EXPECT_TRUE(eventually([&] { return mds.store().info().used > before; }));
}

// The client resolves one chunk's membership record by its exact revision:
// its slots with their roles, voters and addresses; a revision the chunk does
// not have is stale.
TEST(RegistrationTest, a_membership_is_resolved_by_its_revision) {
    Mds mds(8952, fast_opts());
    rawstor::OstRegistration registration;
    registration.id = id_of(ost_id);
    registration.location = "ost://127.0.0.1:1";
    registration.weight = 1;
    registration.domain = "host1";
    mds.store().register_ost(registration);

    RawstdUUID id = id_of("018f4e2a-0000-7000-8000-0000000000b1");
    const uint64_t chunk_size = 1ull << 20;
    mds.store().create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        rawstor::mdsserver::PlacementPolicy{
            1, rawstor::mdsserver::Level::OST, 1
        }
    );
    auto layout = mds.store().open(id, RawstdUUID{});
    ASSERT_EQ(layout.memberships.size(), 2u);

    auto queue = rawio::Queue::create(64);
    auto run = [&](auto task) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
        return task.get();
    };
    auto backend =
        run(rawstor::Backend::create(
            *queue, rawstd::URI((rawstor::tests::loc("mds", 8952)))
        ));
    auto mds_backend =
        std::dynamic_pointer_cast<rawstor::mds::Backend>(backend);
    ASSERT_NE(mds_backend, nullptr);

    const std::string location = "ost://127.0.0.1:1";
    auto record = run(mds_backend->resolve_membership(
        id, chunk_size, layout.memberships[1].revision
    ));
    EXPECT_EQ(
        rawstd_uuid_cmp(
            &record.membership.revision, &layout.memberships[1].revision
        ),
        0
    );
    EXPECT_EQ(record.membership.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_TRUE(rawstd_uuid_is_nil(&record.membership.plan_id));
    ASSERT_EQ(record.slots.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&record.slots[0].ost_id, &registration.id), 0);
    EXPECT_EQ(record.slots[0].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_TRUE(record.slots[0].voter);
    EXPECT_FALSE(record.slots[0].prev_voter);
    EXPECT_EQ(record.slots[0].location, location);

    auto code = [&](const RawstdUUID& object, uint64_t offset,
                    const RawstdUUID& revision) {
        try {
            run(mds_backend->resolve_membership(object, offset, revision));
        } catch (const std::system_error& e) {
            return e.code().value();
        }
        return 0;
    };
    // The members of an object are named with the revision each chunk has
    // published, as the `rev` of their URIs.
    auto targets = run(mds_backend->resolve_targets(id));
    ASSERT_EQ(targets.size(), 2u);
    for (size_t i = 0; i < targets.size(); ++i) {
        SCOPED_TRACE(i);
        RawstdUUIDString revision;
        rawstd_uuid_to_string(&layout.memberships[i].revision, &revision);
        EXPECT_EQ(targets[i].query().find("rev"), std::string(revision));
        EXPECT_EQ(targets[i].query().params().size(), 1u);
    }

    // The revision of the other chunk is not this chunk's.
    EXPECT_EQ(code(id, chunk_size, layout.memberships[0].revision), ESTALE);
    // Nor is there a chunk past the end of the object.
    EXPECT_EQ(code(id, 2 * chunk_size, layout.memberships[1].revision), ENOENT);
}

// The copy a closed plan left in the store is released by the OST itself.
TEST(RegistrationTest, an_ost_releases_what_an_ended_plan_left_on_it) {
    Mds mds(8953, fast_opts());
    rawstor::tests::TmpDir store;
    Ost ost(config_of(mds), store.uri());
    const RawstdUUID from = id_of(ost_id);
    ASSERT_TRUE(eventually([&] {
        return mds.store().backend_available(from);
    }));

    const char* object_name = "018f4e2a-3000-7000-8000-0000000000a2";
    const RawstdUUID id = id_of(object_name);
    const uint64_t chunk_size = 1ull << 20;
    mds.store().create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size,
        rawstor::mdsserver::PlacementPolicy{
            1, rawstor::mdsserver::Level::OST, 1
        }
    );
    auto queue = rawio::Queue::create(64);
    const std::string target =
        rawstd::URI(rawstd::URI(store.uri()), object_name).str();
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 1;
    spec.chunk_size = chunk_size;
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_create(
                    queue.get(), target.c_str(), &spec, cb, data
                );
            }
        ),
        0
    );
    auto run = [&](auto task) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
        return task.get();
    };
    auto slot = run(rawstor::Slot::create(*queue, rawstd::URI(store.uri())));
    ASSERT_EQ(run(slot->meta(id, 0)).size(), 1u);

    // Another OST to move to, then a move off this one with no executor left
    // to release what it leaves.
    rawstor::OstRegistration other;
    other.id = id_of("00000000-0000-7000-8000-0000000000b2");
    other.location = "ost://127.0.0.1:2";
    other.weight = 1;
    other.domain = "host2";
    mds.store().register_ost(other);
    rawstor::mdsserver::Operation ask;
    ask.id = id_of("018f4e2a-4000-7000-8000-0000000000a2");
    ask.object = id;
    ask.type = rawstor::mdsserver::OperationType::migrate;
    ask.from = from;
    mds.store().operation_start(RawstdUUID{}, ask);
    const auto plan = mds.store().plan_create(
        RawstdUUID{}, id, 0, ask.id,
        id_of("018f4e2a-5000-7000-8000-0000000000a2")
    );
    // Kept while the plan is in flight.
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    ASSERT_EQ(run(slot->meta(id, 0)).size(), 1u);
    mds.store().plan_publish(RawstdUUID{}, plan.plan_id, 1);
    mds.store().plan_close(RawstdUUID{}, plan.plan_id, 1);

    EXPECT_TRUE(eventually([&] {
        return mds.store().pending_releases(id).empty();
    }));
    EXPECT_THROW(run(slot->meta(id, 0)), std::system_error);
    run(slot->close());
}
