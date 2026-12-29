#include "config.h"

#include "tmp_dir.hpp"
#include <rawstor/pki.h>

#include <mds/placement.hpp>
#include <mds/store.hpp>
#include <mds/topology.hpp>

#include "../src/database.hpp"
#ifdef RAWSTOR_WITH_LIBPQ
#include "../src/postgres_database.hpp"
#endif
#include "ost_registration.hpp"

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <rawtls/spiffe.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/uuid.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <gtest/gtest.h>
#include <sqlite3.h>

#include <functional>

namespace {

using rawstor::mdsserver::ChunkMembership;
using rawstor::mdsserver::Level;
using rawstor::mdsserver::MembershipRecord;
using rawstor::mdsserver::MembershipSlot;
using rawstor::mdsserver::ObjectDescriptor;
using rawstor::mdsserver::ObjectLayout;
using rawstor::mdsserver::ObjectStore;
using rawstor::mdsserver::Operation;
using rawstor::mdsserver::OperationState;
using rawstor::mdsserver::OperationType;
using rawstor::mdsserver::Opts;
using rawstor::mdsserver::PendingRelease;
using rawstor::mdsserver::PlacementPolicy;
using rawstor::mdsserver::Plan;
using rawstor::mdsserver::PlanState;
using rawstor::mdsserver::ScanFailure;
using rawstor::mdsserver::ScanRecord;
using rawstor::mdsserver::STRIPE_ALL;
using rawstor::mdsserver::Topology;
using rawstor::mdsserver::TopologyOST;
using rawstor::mdsserver::VersionMember;

constexpr uint64_t chunk_size = 1ull << 16;

TopologyOST make_ost(const char* id, const char* host) {
    TopologyOST ost{};
    if (rawstd_uuid_from_string(&ost.id, id) < 0) {
        RAWSTD_THROW_ERRNO();
    }
    ost.location = std::string("ost://") + host + ":7777";
    ost.weight = 100;
    ost.path[0] = "dc1";
    ost.path[1] = "row1";
    ost.path[2] = "rack1";
    ost.path[3] = host;
    return ost;
}

// A three-OST topology, one per host, OST-level failure domains -- enough
// to satisfy any policy this file's own tests use (width <= 3).
Topology make_topology() {
    Topology topology;
    topology.add(make_ost("00000000-0000-7000-8000-000000000001", "host1"));
    topology.add(make_ost("00000000-0000-7000-8000-000000000002", "host2"));
    topology.add(make_ost("00000000-0000-7000-8000-000000000003", "host3"));
    return topology;
}

RawstdUUID make_id() {
    RawstdUUID id{};
    if (rawstd_uuid7_init(&id) < 0) {
        RAWSTD_THROW_ERRNO();
    }
    return id;
}

PlacementPolicy make_policy(unsigned width) {
    return PlacementPolicy{width, Level::OST, 1};
}

// What `ost` sends when it registers, with `info` as its sample if given.
rawstor::OstRegistration registration_of(
    const TopologyOST& ost, const RawstorLocationInfo* info = nullptr,
    bool leaving = false
) {
    rawstor::OstRegistration ret;
    ret.id = ost.id;
    ret.location = ost.location;
    ret.weight = ost.weight;
    for (const std::string& part : ost.path) {
        if (!part.empty()) {
            ret.domain += (ret.domain.empty() ? "" : "/") + part;
        }
    }
    if (info != nullptr) {
        ret.sampled = true;
        ret.info = *info;
    }
    ret.leaving = leaving;
    return ret;
}

void register_all(
    ObjectStore& store, const Topology& topology,
    const RawstorLocationInfo* info = nullptr
) {
    for (const TopologyOST& ost : topology.osts()) {
        store.register_ost(registration_of(ost, info));
    }
}

void leave(ObjectStore& store, const TopologyOST& ost) {
    store.register_ost(registration_of(ost, nullptr, true));
}

// The id of the object's operation, nil when it has none.
RawstdUUID op_of(ObjectStore& store, const RawstdUUID& object) {
    const auto operation = store.operation(object);
    return operation ? operation->id : RawstdUUID{};
}

int errno_of(const std::function<void()>& call) {
    try {
        call();
    } catch (const std::system_error& e) {
        return e.code().value();
    }
    return 0;
}

Operation resize_of(const RawstdUUID& object, uint64_t size) {
    Operation ask;
    ask.id = make_id();
    ask.object = object;
    ask.type = OperationType::resize;
    ask.size = size;
    return ask;
}

// Grows the object as a client does, the copies of its new chunks aside.
void resize(ObjectStore& store, const RawstdUUID& id, uint64_t size) {
    const Operation operation =
        store.operation_start(make_id(), resize_of(id, size));
    store.operation_finish(make_id(), id, operation.id);
}

// The copy of chunk `index` on `ost`, under the membership published now.
VersionMember copy_of(
    ObjectStore& store, const RawstdUUID& id, uint64_t index,
    const RawstdUUID& ost
) {
    return VersionMember{
        index, ost, store.open(id, RawstdUUID{}).memberships.at(index).revision
    };
}

// A creation of a version from its start: the id taken, then registered.
uint64_t create_version(
    ObjectStore& store, const RawstdUUID& id, const RawstdUUID& version_id,
    const std::vector<VersionMember>& members
) {
    const RawstdUUID creation_key = make_id();
    store.begin_version(creation_key, id, version_id);
    return store.commit_version(creation_key, id, version_id, members);
}

class ObjectStoreTest : public testing::Test {
protected:
    rawstor::mdsserver::tests::TmpDir dir;
    std::unique_ptr<ObjectStore> _store;

    // A store with make_topology()'s three OSTs registered.
    ObjectStore& make_store() {
        _store.reset();
        _store = std::make_unique<ObjectStore>(dir.db_uri());
        register_all(*_store, make_topology());
        return *_store;
    }
};

TEST_F(ObjectStoreTest, an_sqlite_connection_string_opens_the_file) {
    std::string path = (dir.path() / "mds.db").string();
    {
        ObjectStore store("sqlite://" + path);
    }
    EXPECT_TRUE(std::filesystem::exists(path));
}

TEST_F(ObjectStoreTest, rejects_unsupported_schema_version) {
    if (dir.is_postgres()) {
        dir.exec_sql(
            "CREATE TABLE mds_meta (key TEXT PRIMARY KEY, value BIGINT NOT "
            "NULL);"
            "INSERT INTO mds_meta (key, value) VALUES ('schema_version', 2);"
        );
        EXPECT_EQ(errno_of([&] { ObjectStore store(dir.db_uri()); }), EPROTO);
        return;
    }
    std::string path = (dir.path() / "mds.db").string();
    sqlite3* db = nullptr;
    int rc = sqlite3_open(path.c_str(), &db);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> connection(
        db, sqlite3_close
    );
    ASSERT_EQ(rc, SQLITE_OK);
    ASSERT_EQ(
        sqlite3_exec(db, "PRAGMA user_version=2;", nullptr, nullptr, nullptr),
        SQLITE_OK
    );
    EXPECT_EQ(errno_of([&] { ObjectStore store(dir.db_uri()); }), EPROTO);
}

TEST_F(ObjectStoreTest, a_connection_string_it_does_not_take_is_refused) {
    std::string path = (dir.path() / "mds.db").string();
    const std::vector<std::string> uris = {
        path,                                    // no scheme
        "mysql://localhost/mds",                 // not supported
        "sqlite://localhost" + path,             // an authority
        "sqlite://" + dir.path().string() + "/", // no file
        "sqlite://" + path + "?mode=ro",         // a query
        "sqlite://" + path + "#main",            // a fragment
    };
    for (const std::string& uri : uris) {
        SCOPED_TRACE(uri);
        EXPECT_EQ(errno_of([&] { ObjectStore store(uri); }), EINVAL);
    }
    EXPECT_TRUE(std::filesystem::is_empty(dir.path()));
}

TEST_F(ObjectStoreTest, create_populates_slots) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();

    ObjectDescriptor descriptor = store.create(
        RawstdUUID{}, RawstdUUID{}, id, 3 * chunk_size, chunk_size,
        make_policy(1)
    );

    EXPECT_EQ(descriptor.logical_size, 3 * chunk_size);
    EXPECT_EQ(descriptor.chunk_size, chunk_size);
    EXPECT_EQ(descriptor.revision, 1u);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    ASSERT_EQ(layout.chunks.size(), 3u);
    for (const auto& slots : layout.chunks) {
        EXPECT_EQ(slots.size(), 1u);
    }
}

TEST_F(ObjectStoreTest, create_rejects_duplicate_id) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();

    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_THROW(
        store.create(
            RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size,
            make_policy(1)
        ),
        std::system_error
    );
}

TEST_F(ObjectStoreTest, create_rejects_zero_size) {
    ObjectStore& store = make_store();

    EXPECT_THROW(
        store.create(
            RawstdUUID{}, RawstdUUID{}, make_id(), 0, chunk_size, make_policy(1)
        ),
        std::system_error
    );
}

TEST_F(ObjectStoreTest, create_rejects_non_power_of_two_chunk_size) {
    ObjectStore& store = make_store();

    EXPECT_THROW(
        store.create(
            RawstdUUID{}, RawstdUUID{}, make_id(), chunk_size, 3, make_policy(1)
        ),
        std::system_error
    );
}

TEST_F(ObjectStoreTest, create_rejects_size_not_chunk_multiple) {
    ObjectStore& store = make_store();

    EXPECT_THROW(
        store.create(
            RawstdUUID{}, RawstdUUID{}, make_id(), chunk_size + 4096,
            chunk_size, make_policy(1)
        ),
        std::system_error
    );
}

TEST_F(ObjectStoreTest, create_rejects_unsatisfiable_placement) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();

    // Only 3 OST-level domains exist; width 4 can never be satisfied.
    EXPECT_THROW(
        store.create(
            RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size,
            make_policy(4)
        ),
        std::system_error
    );

    // Nothing landed -- the unsatisfiable check runs before any write
    // (own doc comment, store.cpp: "Hard-fails on an unsatisfiable
    // topology before anything lands").
    EXPECT_THROW(store.open(id, RawstdUUID{}), std::system_error);
}

TEST_F(ObjectStoreTest, registering_adds_an_ost) {
    ObjectStore& store = make_store();
    store.create(
        RawstdUUID{}, RawstdUUID{}, make_id(), chunk_size, chunk_size,
        make_policy(3)
    );

    TopologyOST fourth =
        make_ost("00000000-0000-7000-8000-000000000004", "host4");
    store.register_ost(registration_of(fourth));

    auto topology = store.topology();
    EXPECT_EQ(topology->osts().size(), 4u);
    EXPECT_TRUE(store.backend_available(fourth.id));
    // Every OST is a DATA and witness candidate.
    for (const TopologyOST& ost : topology->osts()) {
        EXPECT_TRUE(ost.supports(rawstor::mdsserver::Role::Data));
        EXPECT_TRUE(ost.supports(rawstor::mdsserver::Role::Witness));
    }
}

TEST_F(ObjectStoreTest, topology_reads_commits_from_another_connection) {
    if (dir.is_postgres()) {
        GTEST_SKIP()
            << "PostgreSQL ObjectStore enforces exclusive session ownership";
    }
    ObjectStore reader(dir.db_uri());
    ObjectStore writer(dir.db_uri());
    auto original = reader.topology();
    TopologyOST ost = make_topology().osts()[0];
    writer.register_ost(registration_of(ost));

    EXPECT_TRUE(original->osts().empty());
    ASSERT_EQ(reader.topology()->osts().size(), 1u);
    RawstdUUID token{};
    auto locations = reader.list_locations(token, 1);
    ASSERT_EQ(locations.size(), 1u);
    EXPECT_EQ(locations[0].location, ost.location);

    leave(writer, ost);
    EXPECT_TRUE(reader.topology()->osts().empty());
    EXPECT_TRUE(reader.list_locations(token, 1).empty());
}

TEST_F(ObjectStoreTest, unchanged_heartbeats_succeed_during_a_database_write) {
    ObjectStore& store = make_store();
    TopologyOST ost = make_topology().osts()[0];
    RawstorLocationInfo info{};
    info.total = 100;
    auto registration = registration_of(ost, &info);
    store.register_ost(registration);

    if (dir.is_postgres()) {
        GTEST_SKIP() << "SQLite-specific BEGIN IMMEDIATE lock contention test";
    }
    sqlite3* db = nullptr;
    const std::string path = (dir.path() / "mds.db").string();
    int rc = sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> writer(
        db, sqlite3_close
    );
    ASSERT_EQ(rc, SQLITE_OK);
    ASSERT_EQ(
        sqlite3_exec(db, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr),
        SQLITE_OK
    );

    EXPECT_NO_THROW(store.register_ost(registration_of(ost)));
    EXPECT_NO_THROW(store.register_ost(registration));

    registration.info.used = 10;
    EXPECT_EQ(errno_of([&] { store.register_ost(registration); }), EAGAIN);
    EXPECT_EQ(store.info().used, 0u);

    ASSERT_EQ(
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr), SQLITE_OK
    );
    EXPECT_NO_THROW(store.register_ost(registration));
    EXPECT_EQ(store.info().used, 10u);
}

// Three heartbeats: an OST that has not registered since is unavailable, and
// registering again makes it available.
TEST_F(ObjectStoreTest, a_registration_lasts_three_heartbeats) {
    rawstor::mdsserver::Opts opts;
    opts.heartbeat_interval = 1;
    ObjectStore store(dir.db_uri(), opts);
    TopologyOST ost = make_ost("00000000-0000-7000-8000-000000000001", "host1");
    store.register_ost(registration_of(ost));
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(store.backend_available(ost.id));
    EXPECT_EQ(
        errno_of([&] {
            store.create(
                RawstdUUID{}, {}, make_id(), chunk_size, chunk_size,
                make_policy(1)
            );
        }),
        EINVAL
    );
    store.register_ost(registration_of(ost));
    EXPECT_TRUE(store.backend_available(ost.id));
}

TEST_F(ObjectStoreTest, an_unavailable_ost_holding_chunks_stays) {
    ObjectStore& store = make_store();
    // Width 3 of 3 OSTs: every OST holds a copy.
    store.create(
        RawstdUUID{}, RawstdUUID{}, make_id(), chunk_size, chunk_size,
        make_policy(3)
    );

    Topology topology = make_topology();
    for (const TopologyOST& ost : topology.osts()) {
        leave(store, ost);
        EXPECT_FALSE(store.backend_available(ost.id));
    }
    EXPECT_EQ(store.topology()->osts().size(), 3u);
}

TEST_F(ObjectStoreTest, an_unavailable_ost_holding_nothing_leaves) {
    ObjectStore& store = make_store();
    TopologyOST first = make_topology().osts()[0];

    leave(store, first);

    auto topology = store.topology();
    ASSERT_EQ(topology->osts().size(), 2u);
    for (const TopologyOST& ost : topology->osts()) {
        EXPECT_NE(rawstd_uuid_cmp(&ost.id, &first.id), 0);
    }
    // It comes back by registering again.
    store.register_ost(registration_of(first));
    EXPECT_EQ(store.topology()->osts().size(), 3u);
}

// One id is one OST: while it is available, another process registering the
// same id elsewhere is refused; once it is gone, the id may move.
TEST_F(ObjectStoreTest, an_ost_moves_only_while_unavailable) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(RawstdUUID{}, {}, id, chunk_size, chunk_size, make_policy(3));
    TopologyOST moved = make_topology().osts()[0];
    moved.location = "ost://127.0.0.1:7778";

    EXPECT_EQ(
        errno_of([&] { store.register_ost(registration_of(moved)); }), EEXIST
    );
    leave(store, make_topology().osts()[0]);
    store.register_ost(registration_of(moved));

    EXPECT_TRUE(store.backend_available(moved.id));
    bool found = false;
    auto topology = store.topology();
    for (const TopologyOST& ost : topology->osts()) {
        if (rawstd_uuid_cmp(&ost.id, &moved.id) == 0) {
            EXPECT_EQ(ost.location, moved.location);
            found = true;
        }
    }
    EXPECT_TRUE(found);
}

// A domain or weight is the OST's to set: a new one is taken, and the chunks
// already placed stay where they are.
TEST_F(ObjectStoreTest, a_new_domain_or_weight_is_taken) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(RawstdUUID{}, {}, id, chunk_size, chunk_size, make_policy(3));
    ObjectLayout before = store.open(id, {});

    TopologyOST changed = make_topology().osts()[0];
    changed.path[2] = "rack2";
    changed.weight = 7;
    store.register_ost(registration_of(changed));

    const TopologyOST entry = store.topology()->osts()[0];
    EXPECT_EQ(entry.path[2], "rack2");
    EXPECT_EQ(entry.weight, 7u);
    ObjectLayout after = store.open(id, {});
    ASSERT_EQ(after.chunks[0].size(), before.chunks[0].size());
    for (size_t i = 0; i < after.chunks[0].size(); ++i) {
        EXPECT_EQ(
            rawstd_uuid_cmp(
                &after.chunks[0][i].ost_id, &before.chunks[0][i].ost_id
            ),
            0
        );
    }
}

TEST_F(ObjectStoreTest, a_malformed_registration_is_refused) {
    ObjectStore store(dir.db_uri());
    TopologyOST ost = make_ost("00000000-0000-7000-8000-000000000001", "host1");
    for (const char* location :
         {"mds://host1:7776", "ost://host1:7777,ost://host2:7777", "",
          "ost://user:secret@host1:7777"}) {
        rawstor::OstRegistration registration = registration_of(ost);
        registration.location = location;
        EXPECT_EQ(errno_of([&] { store.register_ost(registration); }), EINVAL)
            << location;
    }
    for (const char* domain : {"", "a//b", "a/b/c/d/e"}) {
        rawstor::OstRegistration registration = registration_of(ost);
        registration.domain = domain;
        EXPECT_EQ(errno_of([&] { store.register_ost(registration); }), EINVAL)
            << domain;
    }
    rawstor::OstRegistration nil = registration_of(ost);
    nil.id = RawstdUUID{};
    EXPECT_EQ(errno_of([&] { store.register_ost(nil); }), EINVAL);
    EXPECT_TRUE(store.topology()->osts().empty());
}

TEST_F(ObjectStoreTest, only_an_ost_registers_and_only_as_itself) {
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000001"), 0
    );
    rawtls::SpiffeId self(
        "spiffe://cluster.example/ost/00000000-0000-7000-8000-000000000001"
    );
    rawtls::SpiffeId other(
        "spiffe://cluster.example/ost/00000000-0000-7000-8000-000000000002"
    );
    rawtls::SpiffeId mds(
        "spiffe://cluster.example/mds/00000000-0000-7000-8000-000000000001"
    );
    rawtls::SpiffeId admin("spiffe://cluster.example/admin/ops");

    EXPECT_EQ(
        errno_of([&] { ObjectStore::authorize_registration(nullptr, id); }), 0
    );
    EXPECT_EQ(
        errno_of([&] { ObjectStore::authorize_registration(&self, id); }), 0
    );
    EXPECT_EQ(
        errno_of([&] { ObjectStore::authorize_registration(&other, id); }),
        EPERM
    );
    EXPECT_EQ(
        errno_of([&] { ObjectStore::authorize_registration(&mds, id); }), EACCES
    );
    EXPECT_EQ(
        errno_of([&] { ObjectStore::authorize_registration(&admin, id); }),
        EACCES
    );
}

// While the layout is rebuilt, only the OSTs it is rebuilt from get through:
// they connect and register, everything else is answered later.
TEST_F(ObjectStoreTest, a_reconstruct_holds_back_everything_but_registration) {
    ObjectStore& store = make_store();
    rawtls::SpiffeId admin("spiffe://cluster.example/admin/ops");
    store.set_reconstructing(true);

    EXPECT_EQ(
        errno_of([&] { store.authorize(&admin, RAWSTOR_CMD_LIST); }), EAGAIN
    );
    EXPECT_EQ(
        errno_of([&] { store.authorize(nullptr, RAWSTOR_CMD_OBJ_CREATE); }),
        EAGAIN
    );
    EXPECT_EQ(
        errno_of([&] { store.authorize(&admin, RAWSTOR_CMD_SET_OBJECT); }), 0
    );
    TopologyOST fourth =
        make_ost("00000000-0000-7000-8000-000000000004", "host4");
    store.register_ost(registration_of(fourth));
    EXPECT_EQ(store.available_osts().size(), 4u);

    store.set_reconstructing(false);
    EXPECT_EQ(errno_of([&] { store.authorize(&admin, RAWSTOR_CMD_LIST); }), 0);
}

// The OSTs a reconstruct scans: the available ones, not the MDS's own
// witness.
TEST_F(ObjectStoreTest, the_available_osts_leave_out_the_local_witness) {
    ObjectStore& store = make_store();
    TopologyOST mds = make_ost("00000000-0000-7000-8000-000000000004", "host4");
    mds.roles = {rawstor::mdsserver::Role::Witness};
    store.set_local_witness(mds);
    leave(store, make_topology().osts()[2]);

    std::vector<TopologyOST> available = store.available_osts();
    ASSERT_EQ(available.size(), 2u);
    for (const TopologyOST& ost : available) {
        EXPECT_FALSE(ost.witness_only());
    }
}

TEST_F(ObjectStoreTest, the_members_on_an_ost_are_its_slots_at_their_offsets) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, {}, id, 2 * chunk_size, chunk_size, make_policy(3)
    );
    Topology topology = make_topology();
    for (const TopologyOST& ost : topology.osts()) {
        std::vector<rawstor::mdsserver::Member> members =
            store.members_on(ost.id);
        ASSERT_EQ(members.size(), 2u);
        std::vector<uint64_t> offsets{members[0].offset, members[1].offset};
        std::sort(offsets.begin(), offsets.end());
        EXPECT_EQ(offsets[0], 0u);
        EXPECT_EQ(offsets[1], chunk_size);
        EXPECT_EQ(rawstd_uuid_cmp(&members[0].id, &id), 0);
    }
}

TEST(MemberDigestTest, the_order_of_the_members_does_not_matter) {
    RawstdUUID a = make_id(), b = make_id();
    rawstor::MemberDigest forward, backward, other;
    forward.add(a, 0);
    forward.add(b, chunk_size);
    backward.add(b, chunk_size);
    backward.add(a, 0);
    other.add(a, chunk_size);
    other.add(b, 0);
    EXPECT_EQ(forward, backward);
    EXPECT_EQ(forward.count, 2u);
    EXPECT_NE(forward, other);
}

// A member digest that disagrees with the layout is reported once it has done
// so for a lease, and once only; agreeing again clears it.
TEST_F(ObjectStoreTest, a_lasting_disagreement_is_reported_once) {
    rawstor::mdsserver::Opts opts;
    opts.heartbeat_interval = 20;
    ObjectStore store(dir.db_uri(), opts);
    std::vector<RawstdUUID> reported;
    store.set_disagreement_listener([&](const TopologyOST& ost) {
        reported.push_back(ost.id);
    });
    TopologyOST ost = make_ost("00000000-0000-7000-8000-000000000001", "host1");
    RawstorLocationInfo info{};
    rawstor::OstRegistration registration = registration_of(ost, &info);
    store.register_ost(registration);
    RawstdUUID id = make_id();
    store.create(RawstdUUID{}, {}, id, chunk_size, chunk_size, make_policy(1));

    // The client has not created the chunk yet: not a disagreement to report.
    store.register_ost(registration);
    EXPECT_TRUE(reported.empty());
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    store.register_ost(registration);
    ASSERT_EQ(reported.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&reported[0], &ost.id), 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    store.register_ost(registration);
    EXPECT_EQ(reported.size(), 1u);

    registration.members.add(id, 0);
    store.register_ost(registration);
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    store.register_ost(registration);
    EXPECT_EQ(reported.size(), 1u);
}

// Idempotent mutations (docs/mds.md): a repeated idempotency_key replays the
// first call's result instead of applying anything again.
TEST_F(ObjectStoreTest, create_replays_repeated_idempotency_key) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID idempotency_key = make_id();

    ObjectDescriptor first = store.create(
        RawstdUUID{}, idempotency_key, id, chunk_size, chunk_size,
        make_policy(1)
    );
    ObjectDescriptor again = store.create(
        RawstdUUID{}, idempotency_key, id, chunk_size, chunk_size,
        make_policy(1)
    );
    EXPECT_EQ(again.revision, first.revision);

    // A different op for the same id is a genuine second create.
    EXPECT_THROW(
        store.create(
            RawstdUUID{}, make_id(), id, chunk_size, chunk_size, make_policy(1)
        ),
        std::system_error
    );
}

TEST_F(ObjectStoreTest, create_replayed_after_rollback_creates_afresh) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID idempotency_key = make_id();

    store.create(
        RawstdUUID{}, idempotency_key, id, chunk_size, chunk_size,
        make_policy(1)
    );
    store.remove(make_id(), id);

    store.create(
        RawstdUUID{}, idempotency_key, id, chunk_size, chunk_size,
        make_policy(1)
    );
    EXPECT_NO_THROW(store.open(id, RawstdUUID{}));
}

// The new chunks are placed by the start and seen once the finish publishes
// the size; a repeat of either, or the same ask of another caller, places
// nothing again.
TEST_F(ObjectStoreTest, a_resize_is_published_by_its_finish) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    const Operation ask = resize_of(id, 3 * chunk_size);
    const RawstdUUID key = make_id();
    const Operation started = store.operation_start(key, ask);
    EXPECT_EQ(started.state, OperationState::running);
    EXPECT_EQ(store.open(id, RawstdUUID{}).chunks.size(), 1u);
    const ObjectLayout reserved = store.open(id, RawstdUUID{}, true);
    EXPECT_EQ(reserved.descriptor.logical_size, 3 * chunk_size);
    ASSERT_EQ(reserved.chunks.size(), 3u);

    for (const Operation& again :
         {store.operation_start(key, ask),
          store.operation_start(make_id(), resize_of(id, 3 * chunk_size))}) {
        EXPECT_EQ(rawstd_uuid_cmp(&again.id, &started.id), 0);
    }
    EXPECT_EQ(
        errno_of([&] {
            store.operation_start(make_id(), resize_of(id, 4 * chunk_size));
        }),
        EBUSY
    );

    const RawstdUUID finish = make_id();
    store.operation_finish(finish, id, started.id);
    store.operation_finish(finish, id, started.id);
    const ObjectLayout grown = store.open(id, RawstdUUID{});
    EXPECT_EQ(grown.descriptor.logical_size, 3 * chunk_size);
    EXPECT_EQ(grown.descriptor.revision, 2u);
    ASSERT_EQ(grown.memberships.size(), 3u);
    EXPECT_EQ(
        rawstd_uuid_cmp(
            &grown.memberships[2].revision, &reserved.memberships[2].revision
        ),
        0
    );
}

// A resize that adds nothing leaves no operation behind for the next to wait
// on.
TEST_F(ObjectStoreTest, a_resize_to_the_same_size_starts_nothing) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_EQ(
        store.operation_start(make_id(), resize_of(id, chunk_size)).state,
        OperationState::done
    );
    EXPECT_EQ(
        store.operation_start(make_id(), resize_of(id, 2 * chunk_size)).state,
        OperationState::running
    );
    // Nor does it disturb, or wait for, the one that runs.
    EXPECT_EQ(
        store.operation_start(make_id(), resize_of(id, chunk_size)).state,
        OperationState::done
    );
}

TEST_F(ObjectStoreTest, an_aborted_resize_leaves_the_size) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const Operation operation =
        store.operation_start(make_id(), resize_of(id, 3 * chunk_size));
    store.operation_abort(make_id(), id, operation.id);
    // What is to be released is still told.
    EXPECT_EQ(store.open(id, RawstdUUID{}, true).chunks.size(), 3u);
    store.operation_finish(make_id(), id, operation.id);

    const ObjectLayout layout = store.open(id, RawstdUUID{}, true);
    EXPECT_EQ(layout.descriptor.logical_size, chunk_size);
    EXPECT_EQ(layout.chunks.size(), 1u);
    resize(store, id, 2 * chunk_size);
    EXPECT_EQ(store.open(id, RawstdUUID{}).chunks.size(), 2u);
}

// The chunks a resize has placed may have their copies: they go with the
// object.
TEST_F(ObjectStoreTest, the_removal_of_a_resizing_object_names_every_chunk) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    store.operation_start(make_id(), resize_of(id, 3 * chunk_size));

    EXPECT_EQ(store.remove(make_id(), id).chunks.size(), 3u);
}

TEST_F(ObjectStoreTest, remove_replays_the_removed_layout) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID idempotency_key = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        make_policy(1)
    );

    ObjectLayout first = store.remove(idempotency_key, id);
    ObjectLayout again = store.remove(idempotency_key, id);

    ASSERT_EQ(first.chunks.size(), 2u);
    ASSERT_EQ(again.chunks.size(), 2u);
    for (size_t i = 0; i < 2; ++i) {
        ASSERT_EQ(again.chunks[i].size(), first.chunks[i].size());
        EXPECT_EQ(
            rawstd_uuid_cmp(
                &again.chunks[i][0].ost_id, &first.chunks[i][0].ost_id
            ),
            0
        );
    }
    EXPECT_EQ(again.descriptor.logical_size, 2 * chunk_size);
    ASSERT_EQ(again.memberships.size(), 2u);
    for (size_t i = 0; i < 2; ++i) {
        EXPECT_EQ(
            rawstd_uuid_cmp(
                &again.memberships[i].revision, &first.memberships[i].revision
            ),
            0
        );
        ASSERT_EQ(again.memberships[i].slots.size(), 1u);
        EXPECT_TRUE(again.memberships[i].slots[0].voter);
    }

    // Without the idempotency_key it's a plain remove of a missing object.
    EXPECT_THROW(store.remove(make_id(), id), std::system_error);
}

TEST_F(ObjectStoreTest, versions_replay_repeated_idempotency_key) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID version_id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    ObjectLayout layout = store.open(id, RawstdUUID{});
    std::vector<VersionMember> members{
        copy_of(store, id, 0, layout.chunks[0][0].ost_id)
    };

    RawstdUUID commit_op = make_id();
    store.begin_version(commit_op, id, version_id);
    uint64_t first = store.commit_version(commit_op, id, version_id, members);
    EXPECT_EQ(store.commit_version(commit_op, id, version_id, members), first);

    RawstdUUID remove_op = make_id();
    std::vector<VersionMember> removed =
        store.remove_version(remove_op, id, version_id);
    std::vector<VersionMember> again =
        store.remove_version(remove_op, id, version_id);
    ASSERT_EQ(removed.size(), 1u);
    ASSERT_EQ(again.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&again[0].ost_id, &removed[0].ost_id), 0);
}

TEST_F(ObjectStoreTest, idempotency_key_reused_for_another_call_is_einval) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID idempotency_key = make_id();
    store.create(
        RawstdUUID{}, idempotency_key, id, chunk_size, chunk_size,
        make_policy(1)
    );

    try {
        store.operation_start(idempotency_key, resize_of(id, 2 * chunk_size));
        FAIL() << "expected EINVAL";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
}

TEST_F(ObjectStoreTest, open_rejects_unknown_id) {
    ObjectStore& store = make_store();

    EXPECT_THROW(store.open(make_id(), RawstdUUID{}), std::system_error);
}

TEST_F(ObjectStoreTest, resize_grows_chunk_count_and_bumps_epoch) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    resize(store, id, 3 * chunk_size);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.logical_size, 3 * chunk_size);
    EXPECT_EQ(layout.descriptor.revision, 2u);
    ASSERT_EQ(layout.chunks.size(), 3u);
    for (const auto& slots : layout.chunks) {
        EXPECT_EQ(slots.size(), 1u);
    }
}

TEST_F(ObjectStoreTest, resize_rejects_shrink) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 3 * chunk_size, chunk_size,
        make_policy(1)
    );

    EXPECT_THROW(resize(store, id, chunk_size), std::system_error);
}

TEST_F(ObjectStoreTest, resize_rejects_size_not_chunk_multiple) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_THROW(resize(store, id, 2 * chunk_size + 4096), std::system_error);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.logical_size, chunk_size);
    EXPECT_EQ(layout.descriptor.revision, 1u);
}

TEST_F(ObjectStoreTest, resize_rejects_zero_size) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_THROW(resize(store, id, 0), std::system_error);
}

TEST_F(ObjectStoreTest, a_chunk_size_of_zero_is_one_chunk_of_any_size) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    const uint64_t size = 3 * chunk_size + 4096;
    store.create(RawstdUUID{}, RawstdUUID{}, id, size, 0, make_policy(1));

    ObjectLayout live = store.open(id, RawstdUUID{});
    EXPECT_EQ(live.descriptor.logical_size, size);
    EXPECT_EQ(live.descriptor.chunk_size, 0u);
    ASSERT_EQ(live.chunks.size(), 1u);

    const RawstdUUID version_id = make_id();
    create_version(
        store, id, version_id, {copy_of(store, id, 0, live.chunks[0][0].ost_id)}
    );
    EXPECT_EQ(store.open(id, version_id).chunks.size(), 1u);

    EXPECT_EQ(errno_of([&] { resize(store, id, 2 * size); }), EINVAL);
    EXPECT_EQ(errno_of([&] { resize(store, id, size); }), EINVAL);
    EXPECT_EQ(store.open(id, RawstdUUID{}).descriptor.logical_size, size);
}

TEST_F(ObjectStoreTest, a_chunk_size_of_one_is_refused) {
    ObjectStore& store = make_store();
    EXPECT_EQ(
        errno_of([&] {
            store.create(
                RawstdUUID{}, RawstdUUID{}, make_id(), chunk_size, 1,
                make_policy(1)
            );
        }),
        EINVAL
    );
}

TEST_F(ObjectStoreTest, remove_deletes_object) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    store.remove(RawstdUUID{}, id);

    EXPECT_THROW(store.open(id, RawstdUUID{}), std::system_error);
}

TEST_F(ObjectStoreTest, remove_rejects_unknown_id) {
    ObjectStore& store = make_store();

    EXPECT_THROW(store.remove(RawstdUUID{}, make_id()), std::system_error);
}

TEST_F(ObjectStoreTest, remove_rejects_while_version_exists) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    RawstdUUID version_id = make_id();
    ObjectLayout layout = store.open(id, RawstdUUID{});
    std::vector<VersionMember> members;
    for (size_t index = 0; index < layout.chunks.size(); ++index) {
        for (const auto& slot : layout.chunks[index]) {
            members.push_back(copy_of(store, id, index, slot.ost_id));
        }
    }
    create_version(store, id, version_id, members);

    EXPECT_THROW(store.remove(RawstdUUID{}, id), std::system_error);

    // Removing the version first clears the way.
    store.remove_version(RawstdUUID{}, id, version_id);
    store.remove(RawstdUUID{}, id);
}

TEST_F(ObjectStoreTest, commit_version_and_open_round_trip) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        make_policy(1)
    );
    ObjectLayout live = store.open(id, RawstdUUID{});
    RawstdUUID version_id = make_id();

    std::vector<VersionMember> members;
    for (size_t index = 0; index < live.chunks.size(); ++index) {
        for (const auto& slot : live.chunks[index]) {
            members.push_back(copy_of(store, id, index, slot.ost_id));
        }
    }
    uint64_t revision = create_version(store, id, version_id, members);
    EXPECT_EQ(revision, 2u);

    ObjectLayout version_layout = store.open(id, version_id);
    EXPECT_EQ(version_layout.descriptor.logical_size, 2 * chunk_size);
    ASSERT_EQ(version_layout.chunks.size(), 2u);
    for (size_t index = 0; index < version_layout.chunks.size(); ++index) {
        ASSERT_EQ(version_layout.chunks[index].size(), 1u);
        EXPECT_EQ(
            rawstd_uuid_cmp(
                &version_layout.chunks[index][0].ost_id,
                &live.chunks[index][0].ost_id
            ),
            0
        );
    }
}

// A version's layout has no membership record and no votes.
TEST_F(ObjectStoreTest, a_version_layout_has_no_membership) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        make_policy(1)
    );
    ObjectLayout live = store.open(id, RawstdUUID{});
    RawstdUUID version_id = make_id();
    std::vector<VersionMember> members;
    for (size_t index = 0; index < live.chunks.size(); ++index) {
        members.push_back(
            copy_of(store, id, index, live.chunks[index][0].ost_id)
        );
    }
    create_version(store, id, version_id, members);

    ObjectLayout version_layout = store.open(id, version_id);
    ASSERT_EQ(version_layout.memberships.size(), 2u);
    for (const ChunkMembership& m : version_layout.memberships) {
        EXPECT_TRUE(rawstd_uuid_is_nil(&m.revision));
        ASSERT_EQ(m.slots.size(), 1u);
        EXPECT_FALSE(m.slots[0].voter);
    }
}

TEST_F(ObjectStoreTest, list_objects_pages_by_id) {
    ObjectStore& store = make_store();
    std::vector<RawstdUUID> ids = {make_id(), make_id(), make_id()};
    for (const RawstdUUID& id : ids) {
        store.create(
            RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size,
            make_policy(1)
        );
    }

    RawstdUUID token{};
    auto page = store.list_chunks(std::nullopt, token, 2);
    ASSERT_EQ(page.size(), 2u);
    EXPECT_FALSE(rawstd_uuid_is_nil(&token));
    EXPECT_EQ(rawstd_uuid_cmp(&page[0].id, &ids[0]), 0);
    EXPECT_EQ(rawstd_uuid_cmp(&page[1].id, &ids[1]), 0);
    EXPECT_EQ(page[0].type, RAWSTOR_LIST_ENTRY_OBJECT);

    page = store.list_chunks(std::nullopt, token, 2);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));
    EXPECT_EQ(rawstd_uuid_cmp(&page[0].id, &ids[2]), 0);
}

// The location URI of the topology entry `id`.
std::string location_of(ObjectStore& store, const RawstdUUID& id) {
    auto topology = store.topology();
    for (const auto& ost : topology->osts()) {
        if (rawstd_uuid_cmp(&ost.id, &id) == 0) {
            return ost.location;
        }
    }
    ADD_FAILURE() << "no such entry";
    return {};
}

// The ids of the objects `store` lists on `location`, a page of `limit` at a
// time.
std::vector<RawstdUUID>
list_on(ObjectStore& store, const std::string& location, unsigned int limit) {
    std::vector<RawstdUUID> ret;
    RawstdUUID token{};
    do {
        auto page = store.list_chunks(std::nullopt, token, limit, location);
        for (const auto& entry : page) {
            EXPECT_EQ(entry.type, RAWSTOR_LIST_ENTRY_OBJECT);
            EXPECT_EQ(entry.offset, 0u);
            ret.push_back(entry.id);
        }
    } while (!rawstd_uuid_is_nil(&token));
    return ret;
}

TEST_F(ObjectStoreTest, list_objects_on_a_location) {
    ObjectStore& store = make_store();
    std::vector<RawstdUUID> ids;
    for (int i = 0; i < 8; ++i) {
        ids.push_back(make_id());
        store.create(
            RawstdUUID{}, RawstdUUID{}, ids.back(), chunk_size, chunk_size,
            make_policy(1)
        );
    }
    std::sort(ids.begin(), ids.end(), [](const auto& a, const auto& b) {
        return rawstd_uuid_cmp(&a, &b) < 0;
    });

    // Every object lists on the one location its slot is on, and only there.
    size_t listed = 0;
    auto topology = store.topology();
    for (const auto& ost : topology->osts()) {
        std::vector<RawstdUUID> expected;
        for (const auto& id : ids) {
            if (rawstd_uuid_cmp(
                    &store.open(id, RawstdUUID{}).chunks[0][0].ost_id, &ost.id
                ) == 0) {
                expected.push_back(id);
            }
        }
        for (unsigned int limit : {0u, 1u, 2u}) {
            std::vector<RawstdUUID> got = list_on(store, ost.location, limit);
            ASSERT_EQ(got.size(), expected.size()) << "limit " << limit;
            for (size_t i = 0; i < got.size(); ++i) {
                EXPECT_EQ(rawstd_uuid_cmp(&got[i], &expected[i]), 0);
            }
        }
        listed += expected.size();
    }
    EXPECT_EQ(listed, ids.size());
}

TEST_F(ObjectStoreTest, an_object_with_a_version_is_listed_once_on_a_location) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const RawstdUUID ost = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const std::string location = location_of(store, ost);

    create_version(
        store, id, make_id(),
        std::vector<VersionMember>{copy_of(store, id, 0, ost)}
    );
    ASSERT_EQ(list_on(store, location, 0).size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&list_on(store, location, 0)[0], &id), 0);
    // A trailing '/' does not make another location.
    EXPECT_EQ(list_on(store, location + "/", 0).size(), 1u);
}

TEST_F(ObjectStoreTest, list_objects_on_an_unknown_location_is_enoent) {
    ObjectStore& store = make_store();
    RawstdUUID token{};
    try {
        store.list_chunks(std::nullopt, token, 0, "ost://nowhere:7777");
        FAIL() << "expected ENOENT";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOENT);
    }
}

TEST_F(ObjectStoreTest, list_versions_oldest_first) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    ObjectLayout live = store.open(id, RawstdUUID{});
    std::vector<VersionMember> members;
    for (const auto& slot : live.chunks[0]) {
        members.push_back(copy_of(store, id, 0, slot.ost_id));
    }

    EXPECT_TRUE(store.list_versions(id).empty());

    RawstdUUID first = make_id();
    RawstdUUID second = make_id();
    // Committed newest first: the listing still comes back oldest first.
    create_version(store, id, second, members);
    create_version(store, id, first, members);

    std::vector<RawstdUUID> versions = store.list_versions(id);
    ASSERT_EQ(versions.size(), 2u);
    EXPECT_EQ(rawstd_uuid_cmp(&versions[0], &first), 0);
    EXPECT_EQ(rawstd_uuid_cmp(&versions[1], &second), 0);

    try {
        store.list_versions(make_id());
        ADD_FAILURE() << "list_versions() of an unknown object succeeded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOENT);
    }
}

TEST_F(ObjectStoreTest, objects_and_versions_share_global_ids) {
    ObjectStore& store = make_store();
    RawstdUUID first = make_id();
    RawstdUUID second = make_id();
    RawstdUUID version = make_id();
    for (const RawstdUUID& id : {first, second}) {
        store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));
    }
    const auto first_ost = store.open(first, {}).chunks[0][0].ost_id;
    const auto second_ost = store.open(second, {}).chunks[0][0].ost_id;
    create_version(
        store, first, version, {copy_of(store, first, 0, first_ost)}
    );

    EXPECT_EQ(
        errno_of([&] {
            create_version(
                store, second, version, {copy_of(store, second, 0, second_ost)}
            );
        }),
        EEXIST
    );
    EXPECT_EQ(
        errno_of([&] {
            create_version(
                store, first, second, {copy_of(store, first, 0, first_ost)}
            );
        }),
        EEXIST
    );
    EXPECT_EQ(
        errno_of([&] {
            store.create(
                {}, {}, version, chunk_size, chunk_size, make_policy(1)
            );
        }),
        EEXIST
    );

    EXPECT_EQ(errno_of([&] { store.open(second, version); }), ENOENT);
    EXPECT_EQ(errno_of([&] { store.open(version, {}); }), ENOENT);
    EXPECT_EQ(errno_of([&] { store.open(first, first); }), ENOENT);
    EXPECT_EQ(
        errno_of([&] { store.remove_version({}, second, version); }), ENOENT
    );
    EXPECT_EQ(
        errno_of([&] {
            create_version(store, version, make_id(), {{0, first_ost}});
        }),
        ENOENT
    );
    EXPECT_NO_THROW(store.open(first, version));
}

TEST_F(ObjectStoreTest, commit_version_rejects_nil_version_id) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_THROW(
        create_version(store, id, RawstdUUID{}, {}), std::system_error
    );
}

TEST_F(ObjectStoreTest, commit_version_rejects_uncovered_chunk) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        make_policy(1)
    );
    ObjectLayout live = store.open(id, RawstdUUID{});

    // Only chunk 0's own member -- chunk 1 is left uncovered.
    std::vector<VersionMember> members{
        copy_of(store, id, 0, live.chunks[0][0].ost_id),
    };

    EXPECT_THROW(
        create_version(store, id, make_id(), members), std::system_error
    );
}

TEST_F(ObjectStoreTest, commit_version_freezes_size_across_a_later_resize) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    ObjectLayout live = store.open(id, RawstdUUID{});
    RawstdUUID version_id = make_id();
    uint64_t revision = create_version(
        store, id, version_id, {copy_of(store, id, 0, live.chunks[0][0].ost_id)}
    );

    resize(store, id, 3 * chunk_size);

    ObjectLayout version_layout = store.open(id, version_id);
    EXPECT_EQ(rawstd_uuid_cmp(&version_layout.descriptor.id, &id), 0);
    EXPECT_EQ(version_layout.descriptor.logical_size, chunk_size);
    EXPECT_EQ(version_layout.descriptor.chunk_size, chunk_size);
    EXPECT_EQ(version_layout.descriptor.revision, revision);
    EXPECT_EQ(version_layout.chunks.size(), 1u);
}

// The id is taken before the first copy, by one creation only.
TEST_F(ObjectStoreTest, a_begun_version_id_belongs_to_its_creation) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const std::vector<VersionMember> members = {
        copy_of(store, id, 0, store.open(id, RawstdUUID{}).chunks[0][0].ost_id)
    };
    const RawstdUUID owner = make_id();
    const RawstdUUID other = make_id();
    const RawstdUUID version_id = make_id();

    store.begin_version(owner, id, version_id);
    // A repeat of the request.
    store.begin_version(owner, id, version_id);
    EXPECT_EQ(
        errno_of([&] { store.begin_version(other, id, version_id); }), ECANCELED
    );
    EXPECT_EQ(
        errno_of([&] { store.commit_version(other, id, version_id, members); }),
        ECANCELED
    );
    // Not a version yet.
    EXPECT_TRUE(store.list_versions(id).empty());
    EXPECT_EQ(errno_of([&] { store.open(id, version_id); }), ENOENT);

    store.commit_version(owner, id, version_id, members);
    ASSERT_EQ(store.list_versions(id).size(), 1u);
    EXPECT_EQ(
        errno_of([&] { store.begin_version(other, id, version_id); }), EEXIST
    );
}

// A reserved id stays used, whatever became of its creation.
TEST_F(ObjectStoreTest, a_used_version_id_is_not_reserved_again) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const std::vector<VersionMember> members = {
        copy_of(store, id, 0, store.open(id, RawstdUUID{}).chunks[0][0].ost_id)
    };
    const auto begin = [&](const RawstdUUID& version_id) {
        return errno_of([&] {
            store.begin_version(make_id(), id, version_id);
        });
    };

    const RawstdUUID abandoned = make_id();
    store.begin_version(make_id(), id, abandoned);
    EXPECT_EQ(begin(abandoned), ECANCELED);

    const RawstdUUID removed = make_id();
    create_version(store, id, removed, members);
    store.remove_version(RawstdUUID{}, id, removed);
    EXPECT_EQ(begin(removed), ECANCELED);
    EXPECT_TRUE(store.list_versions(id).empty());

    // They all go with the object.
    store.remove(RawstdUUID{}, id);
}

TEST_F(ObjectStoreTest, remove_version_returns_members_and_unregisters) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    ObjectLayout live = store.open(id, RawstdUUID{});
    RawstdUUID version_id = make_id();
    RawstdUUID ost_id = live.chunks[0][0].ost_id;
    create_version(store, id, version_id, {copy_of(store, id, 0, ost_id)});

    std::vector<VersionMember> removed =
        store.remove_version(RawstdUUID{}, id, version_id);

    ASSERT_EQ(removed.size(), 1u);
    EXPECT_EQ(removed[0].logical_index, 0u);
    EXPECT_EQ(rawstd_uuid_cmp(&removed[0].ost_id, &ost_id), 0);
    EXPECT_THROW(store.open(id, version_id), std::system_error);
}

TEST_F(ObjectStoreTest, remove_version_rejects_unknown_version) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_THROW(
        store.remove_version(RawstdUUID{}, id, make_id()), std::system_error
    );
}

RawstorObjectMeta make_meta(uint64_t size, unsigned width) {
    RawstorObjectMeta meta{};
    meta.spec.size = size;
    meta.spec.width = width;
    meta.spec.chunk_size = chunk_size;
    meta.member_role = RAWSTOR_MEMBER_DATA;
    return meta;
}

struct RecoveryScan {
    RawstdUUID id = make_id();
    RawstdUUID revision = make_id();
    RawstdUUID target = make_id();
    std::vector<ScanRecord> copies;
    RawstdUUID plan = make_id();

    void
    add(bool source, bool destination,
        RawstorObjectMembershipPhase phase = RAWSTOR_OBJECT_PHASE_JOINT) {
        auto m = make_meta(chunk_size, 1);
        auto& c = m.config;
        c.epoch = phase == RAWSTOR_OBJECT_PHASE_JOINT ? 5 : 4;
        c.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        c.phase = phase;
        memcpy(c.plan_id, plan.bytes, 16);
        memcpy(c.revision, revision.bytes, 16);
        memcpy(c.source.revision, id.bytes, 16);
        c.source.data = 1;
        c.source.member = source;
        if (phase != RAWSTOR_OBJECT_PHASE_SETTLED) {
            memcpy(c.target.revision, target.bytes, 16);
            c.target.data = 1;
            c.target.member = destination;
        }
        m.accepted = {c.epoch, 1};
        m.promised = {8, 1};
        copies.push_back({make_id(), id, 0, m});
    }
};

TEST_F(ObjectStoreTest, reconstruct_preserves_add_without_claiming_the_plan) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(false, true, RAWSTOR_OBJECT_PHASE_ADD);
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_ADD);
    store.reconstruct(scan.copies);
    auto layout = store.open(scan.id, {});
    const auto& membership = layout.memberships.at(0);
    EXPECT_EQ(membership.phase, RAWSTOR_OBJECT_PHASE_ADD);
    EXPECT_EQ(rawstd_uuid_cmp(&membership.revision, &scan.revision), 0);
    EXPECT_EQ(rawstd_uuid_cmp(&membership.plan_id, &scan.plan), 0);
    ASSERT_EQ(membership.slots.size(), 2u);
    EXPECT_FALSE(membership.slots[0].voter);
    EXPECT_TRUE(membership.slots[1].voter);
    EXPECT_FALSE(membership.slots[1].prev_voter);
    EXPECT_TRUE(store.pending_releases(scan.id).empty());
    EXPECT_EQ(errno_of([&] { store.plan_renew(scan.plan, 1); }), ENOENT);
    EXPECT_EQ(errno_of([&] { store.remove({}, scan.id); }), EBUSY);
}

TEST_F(ObjectStoreTest, reconstruct_counts_a_staying_member_in_both_sets) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(false, true);
    scan.add(true, true, RAWSTOR_OBJECT_PHASE_ADD);
    auto& older = scan.copies.back().meta;
    older.spec.width = 2;
    older.promised.counter = 99;
    auto add = make_id();
    memcpy(older.config.revision, add.bytes, 16);
    for (auto& copy : scan.copies)
        copy.meta.config.target.data = 2;
    store.reconstruct(scan.copies);
    auto record = store.membership(scan.id, 0, scan.revision);
    ASSERT_EQ(record.slots.size(), 2u);
    EXPECT_EQ(record.membership.phase, RAWSTOR_OBJECT_PHASE_JOINT);
    EXPECT_TRUE(record.membership.slots[1].prev_voter);
    EXPECT_TRUE(record.membership.slots[1].voter);
}

TEST_F(ObjectStoreTest, reconstruct_keeps_joint_without_a_target_majority) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(true, false);
    store.reconstruct(scan.copies);
    auto record = store.membership(scan.id, 0, scan.revision);
    ASSERT_EQ(record.slots.size(), 2u);
    EXPECT_EQ(record.membership.phase, RAWSTOR_OBJECT_PHASE_JOINT);
    EXPECT_TRUE(record.membership.slots[0].prev_voter);
    EXPECT_FALSE(record.membership.slots[0].voter);
    EXPECT_TRUE(record.membership.slots[1].voter);
    EXPECT_TRUE(rawstd_uuid_is_nil(&record.slots[1].ost_id));
    EXPECT_TRUE(store.pending_releases(scan.id).empty());
}

TEST_F(ObjectStoreTest, reconstruct_excludes_former_members_without_release) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(false, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    store.reconstruct(scan.copies);
    store.reconstruct(scan.copies);
    auto layout = store.open(scan.id, {});
    ASSERT_EQ(layout.chunks[0].size(), 1u);
    EXPECT_EQ(
        rawstd_uuid_cmp(&layout.chunks[0][0].ost_id, &scan.copies[1].ost_id), 0
    );
    EXPECT_EQ(
        rawstd_uuid_cmp(&layout.memberships[0].revision, &scan.revision), 0
    );
    EXPECT_TRUE(store.pending_releases(scan.id).empty());
}

TEST_F(ObjectStoreTest, reconstruct_keeps_absent_votes_and_counts_the_witness) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    auto& c = scan.copies.front().meta.config;
    c.source.data = 2;
    c.source.witnesses = 1;
    store.reconstruct(scan.copies);
    EXPECT_EQ(store.open(scan.id, {}).chunks.at(0).size(), 3u);
    auto witness = scan.copies.front();
    witness.meta.member_role = RAWSTOR_MEMBER_WITNESS;
    witness.ost_id = make_id();
    scan.copies.insert(scan.copies.begin(), witness);
    store.reconstruct(scan.copies);
    auto layout = store.open(scan.id, {});
    ASSERT_EQ(layout.chunks[0].size(), 3u);
    EXPECT_EQ(layout.descriptor.policy.width, 2u);
    EXPECT_TRUE(rawstd_uuid_is_nil(&layout.chunks[0][1].ost_id));
    EXPECT_EQ(
        layout.memberships[0].slots[2].member_role, RAWSTOR_MEMBER_WITNESS
    );
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[0][2].ost_id, &witness.ost_id), 0);
}

TEST_F(ObjectStoreTest, reconstruct_fills_a_missing_member_from_the_database) {
    auto& store = make_store();
    const RawstdUUID ost0 = make_id(), ost1 = make_id(), id = make_id();
    store.reconstruct(
        {ScanRecord{ost0, id, 0, make_meta(chunk_size, 2)},
         ScanRecord{ost1, id, 0, make_meta(chunk_size, 2)}}
    );
    store.reconstruct({ScanRecord{ost0, id, 0, make_meta(chunk_size, 2)}});
    auto layout = store.open(id, {});
    ASSERT_EQ(layout.chunks[0].size(), 2u);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[0][1].ost_id, &ost1), 0);
    // With no copy found, the object stays.
    store.reconstruct({});
    EXPECT_EQ(store.open(id, {}).chunks[0].size(), 2u);
}

// The database is all there is for a chunk the scan finds no copy of, a member
// without an address included.
TEST_F(ObjectStoreTest, reconstruct_keeps_a_record_with_a_missing_member) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    scan.copies.front().meta.config.source.data = 2;
    store.reconstruct(scan.copies);
    store.reconstruct({});
    auto layout = store.open(scan.id, {});
    ASSERT_EQ(layout.chunks[0].size(), 2u);
    EXPECT_TRUE(rawstd_uuid_is_nil(&layout.chunks[0][1].ost_id));
}

TEST_F(ObjectStoreTest, reconstruct_takes_the_local_witness_from_the_database) {
    auto& store = make_store();
    TopologyOST mds = make_ost("00000000-0000-7000-8000-000000000004", "host4");
    mds.roles = {rawstor::mdsserver::Role::Witness};
    store.set_local_witness(mds);
    RecoveryScan scan;
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    auto& m = scan.copies.front().meta;
    m.config.source.data = 2;
    m.config.source.witnesses = 1;
    auto other = scan.copies.front();
    other.ost_id = make_id();
    scan.copies.push_back(other);

    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.chunk_size = chunk_size;
    spec.width = 2;
    store.create_witness({}, scan.id, 0, spec);
    bool ok = false;
    store.sync_accept(
        scan.id, 0, scan.copies.front().meta.accepted, {9, 1},
        scan.copies.front().meta.config, ok
    );
    ASSERT_TRUE(ok);

    store.reconstruct(scan.copies);
    auto layout = store.open(scan.id, {});
    ASSERT_EQ(layout.chunks[0].size(), 3u);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[0][2].ost_id, &mds.id), 0);
}

TEST_F(
    ObjectStoreTest, bad_memberships_leave_only_their_own_objects_unavailable
) {
    auto& store = make_store();
    RecoveryScan conflict, witness_only, overflow, healthy;
    conflict.add(true, false);
    conflict.add(false, true);
    conflict.copies[1].meta.config.source.data = 3;
    witness_only.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    auto& m = witness_only.copies[0].meta;
    m.member_role = RAWSTOR_MEMBER_WITNESS;
    m.config.source.data = 0;
    m.config.source.witnesses = 1;
    ASSERT_TRUE(rawstor_object_membership_valid(&m.config));
    // Both sets have a majority, but the missing votes may overlap.
    for (unsigned i = 0; i < 86; ++i) {
        overflow.add(true, true);
        auto& c = overflow.copies.back().meta.config;
        c.source.data = c.target.data = 171;
    }
    healthy.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    std::vector<ScanRecord> records;
    for (const auto* scan : {&conflict, &witness_only, &overflow, &healthy}) {
        records.insert(records.end(), scan->copies.begin(), scan->copies.end());
    }
    store.reconstruct(records);
    for (const auto* scan : {&conflict, &witness_only, &overflow}) {
        EXPECT_EQ(errno_of([&] { store.open(scan->id, {}); }), EIO);
    }
    EXPECT_EQ(store.open(healthy.id, {}).chunks.size(), 1u);
}

TEST_F(ObjectStoreTest, reconstruct_ignores_retired_owners_only) {
    auto& store = make_store();
    RecoveryScan scan;
    scan.add(false, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    auto account = make_id();
    memcpy(scan.copies[1].meta.account_id, account.bytes, 16);
    store.reconstruct(scan.copies);
    RawstdUUID token{};
    ASSERT_EQ(store.list_chunks(account, token, 0).size(), 1u);
    scan.copies[0].meta.config.source.member = 1;
    for (auto& copy : scan.copies) {
        copy.meta.config.source.data = 2;
    }
    store.reconstruct(scan.copies);
    EXPECT_EQ(errno_of([&] { store.open(scan.id, {}); }), ENOENT);
}

TEST_F(ObjectStoreTest, reconstruct_keeps_mutation_replies) {
    auto& store = make_store();
    const auto id = make_id(), first = make_id(), last = make_id(),
               key = make_id();
    auto meta = make_meta(chunk_size, 1);
    const auto ost = make_id();
    store.reconstruct({{ost, id, 0, meta}});
    store.transfer(key, id, first);
    store.transfer(make_id(), id, last);
    memcpy(meta.account_id, last.bytes, 16);
    store.reconstruct({{ost, id, 0, meta}});
    auto owner = store.transfer(key, id, first);
    EXPECT_EQ(rawstd_uuid_cmp(&owner, &last), 0);
    const auto remove = make_id();
    store.remove(remove, id);
    store.reconstruct({});
    auto layout = store.remove(remove, id);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks.at(0).at(0).ost_id, &ost), 0);
}

TEST_F(ObjectStoreTest, scanned_ost_is_pinned_until_publication) {
    auto& store = make_store();
    const auto ost = make_topology().osts()[0];
    store.set_reconstructing(true);
    leave(store, ost);
    EXPECT_FALSE(store.backend_available(ost.id));
    EXPECT_EQ(store.topology()->osts().size(), 3u);
    RecoveryScan scan;
    scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    scan.copies[0].ost_id = ost.id;
    store.reconstruct(scan.copies);
    store.set_reconstructing(false);
    leave(store, ost);
    EXPECT_EQ(store.topology()->osts().size(), 3u);
}

TEST_F(ObjectStoreTest, reconstruct_rebuilds_single_chunk_object) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID ost_id = make_id();

    std::vector<ScanRecord> records{
        ScanRecord{ost_id, id, 0, make_meta(chunk_size, 1)},
    };
    store.reconstruct(records);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.logical_size, chunk_size);
    EXPECT_EQ(layout.descriptor.chunk_size, chunk_size);
    EXPECT_EQ(layout.descriptor.policy.width, 1u);
    ASSERT_EQ(layout.chunks.size(), 1u);
    ASSERT_EQ(layout.chunks[0].size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[0][0].ost_id, &ost_id), 0);
}

// Without the database the policy is the one most copies were allocated
// under.
TEST_F(ObjectStoreTest, reconstruct_takes_the_policy_from_the_copies) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();

    RawstorObjectMeta rack = make_meta(chunk_size, 1);
    rack.spec.failure_domain = RAWSTOR_OBJ_DOMAIN_RACK;
    rack.spec.stripe_width = 4;
    RawstorObjectMeta other = make_meta(chunk_size, 1);
    other.spec.failure_domain = RAWSTOR_OBJ_DOMAIN_DC;

    store.reconstruct(
        {ScanRecord{make_id(), id, 0, other},
         ScanRecord{make_id(), id, chunk_size, rack},
         ScanRecord{make_id(), id, 2 * chunk_size, rack}}
    );

    const ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.policy.failure_domain, Level::Rack);
    EXPECT_EQ(layout.descriptor.policy.stripe_width, 4u);
}

TEST_F(ObjectStoreTest, reconstruct_keeps_the_policy_of_the_database) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));

    RawstorObjectMeta meta = make_meta(chunk_size, 1);
    meta.spec.failure_domain = RAWSTOR_OBJ_DOMAIN_RACK;
    meta.spec.stripe_width = 4;
    store.reconstruct({ScanRecord{make_id(), id, 0, meta}});

    const ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.policy.failure_domain, Level::OST);
    EXPECT_EQ(layout.descriptor.policy.stripe_width, 1u);
}

// Copies allocated without a policy leave the weakest one.
TEST_F(ObjectStoreTest, reconstruct_defaults_the_policy_no_copy_has) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.reconstruct({ScanRecord{make_id(), id, 0, make_meta(chunk_size, 1)}});

    const ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.policy.failure_domain, Level::OST);
    EXPECT_EQ(
        layout.descriptor.policy.stripe_width, rawstor::mdsserver::STRIPE_ALL
    );
}

TEST_F(ObjectStoreTest, reconstruct_takes_the_size_of_a_one_chunk_object) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const uint64_t size = chunk_size + 4096;
    RawstorObjectMeta meta = make_meta(size, 1);
    meta.spec.chunk_size = 0;
    store.reconstruct({ScanRecord{make_id(), id, 0, meta}});

    const ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.logical_size, size);
    EXPECT_EQ(layout.descriptor.chunk_size, 0u);
    EXPECT_EQ(layout.chunks.size(), 1u);
}

TEST_F(ObjectStoreTest, reconstruct_rejects_one_chunk_copies_of_two_sizes) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    RawstorObjectMeta first = make_meta(chunk_size, 1);
    first.spec.chunk_size = 0;
    RawstorObjectMeta second = first;
    second.spec.size += 4096;
    std::vector<ScanRecord> records{
        ScanRecord{make_id(), id, 0, first},
        ScanRecord{make_id(), id, 0, second},
    };

    EXPECT_EQ(errno_of([&] { store.reconstruct(records); }), EINVAL);
}

TEST_F(ObjectStoreTest, reconstruct_rebuilds_multi_chunk_object) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstdUUID ost0 = make_id();
    RawstdUUID ost1 = make_id();

    // Chunk 1's own copy is rounded up by its backend past a full
    // chunk_size -- the object's size comes from the chunk count alone,
    // not from any copy's own size.
    std::vector<ScanRecord> records{
        ScanRecord{ost0, id, 0, make_meta(chunk_size, 1)},
        ScanRecord{ost1, id, chunk_size, make_meta(chunk_size + 4096, 1)},
    };
    store.reconstruct(records);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.logical_size, 2 * chunk_size);
    ASSERT_EQ(layout.chunks.size(), 2u);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[0][0].ost_id, &ost0), 0);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[1][0].ost_id, &ost1), 0);
}

TEST_F(ObjectStoreTest, reconstruct_skips_witness_records) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    RawstorObjectMeta meta = make_meta(chunk_size, 1);
    meta.member_role = RAWSTOR_MEMBER_WITNESS;

    std::vector<ScanRecord> records{
        ScanRecord{make_id(), id, 0, meta},
    };
    store.reconstruct(records);

    // A witness-only record contributes no data slot -- the object never
    // gets rebuilt at all.
    EXPECT_THROW(store.open(id, RawstdUUID{}), std::system_error);
}

TEST_F(ObjectStoreTest, reconstruct_rejects_unaligned_chunk_offsets) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    std::vector<ScanRecord> records{
        ScanRecord{make_id(), id, chunk_size - 1, make_meta(chunk_size, 1)},
    };

    EXPECT_EQ(errno_of([&] { store.reconstruct(records); }), EINVAL);
}

TEST_F(ObjectStoreTest, reconstruct_keeps_a_hole_without_losing_other_objects) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();

    // Chunk 1 (offset chunk_size) never shows up in any record.
    std::vector<ScanRecord> records{
        ScanRecord{make_id(), id, 0, make_meta(chunk_size, 1)},
        ScanRecord{make_id(), id, 2 * chunk_size, make_meta(chunk_size, 1)},
    };

    auto other = make_id();
    records.push_back({make_id(), other, 0, make_meta(chunk_size, 1)});
    store.reconstruct(records);
    EXPECT_EQ(errno_of([&] { store.open(id, {}); }), EIO);
    EXPECT_EQ(store.open(other, {}).chunks.size(), 1u);
}

TEST_F(ObjectStoreTest, reconstruct_fails_on_conflicting_identity) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();

    std::vector<ScanRecord> records{
        ScanRecord{make_id(), id, 0, make_meta(chunk_size, 1)},
        ScanRecord{make_id(), id, 0, make_meta(chunk_size, 2)},
    };

    EXPECT_THROW(store.reconstruct(records), std::system_error);
}

TEST_F(ObjectStoreTest, reconstruct_keeps_an_object_no_copy_of_which_is_found) {
    ObjectStore& store = make_store();
    RawstdUUID stale_id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, stale_id, chunk_size, chunk_size,
        make_policy(1)
    );

    RawstdUUID stale_version = make_id();
    auto stale_ost = store.open(stale_id, {}).chunks[0][0].ost_id;
    create_version(
        store, stale_id, stale_version, {copy_of(store, stale_id, 0, stale_ost)}
    );

    RawstdUUID rebuilt_id = make_id();
    std::vector<ScanRecord> records{
        ScanRecord{make_id(), rebuilt_id, 0, make_meta(chunk_size, 1)},
    };
    store.reconstruct(records);

    // The object and its version stay as the database has them.
    EXPECT_NO_THROW(store.open(stale_id, RawstdUUID{}));
    EXPECT_NO_THROW(store.open(stale_id, stale_version));
    EXPECT_NO_THROW(store.open(rebuilt_id, RawstdUUID{}));
}

TEST_F(ObjectStoreTest, reconstruct_keeps_the_version_ids_in_use) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));
    const auto ost = store.open(id, {}).chunks[0][0].ost_id;
    const RawstdUUID registered = make_id();
    create_version(store, id, registered, {copy_of(store, id, 0, ost)});
    const RawstdUUID held = make_id();
    store.begin_version(make_id(), id, held);

    store.reconstruct({ScanRecord{make_id(), id, 0, make_meta(chunk_size, 1)}});

    EXPECT_EQ(
        errno_of([&] { store.begin_version(make_id(), id, registered); }),
        EEXIST
    );
    EXPECT_EQ(
        errno_of([&] { store.begin_version(make_id(), id, held); }), ECANCELED
    );
    const auto versions = store.list_versions(id);
    ASSERT_EQ(versions.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&versions[0], &registered), 0);
    const ObjectLayout layout = store.open(id, registered);
    ASSERT_EQ(layout.chunks.size(), 1u);
    ASSERT_EQ(layout.chunks[0].size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.chunks[0][0].ost_id, &ost), 0);
}

// The OSTs of a version's chunk, in the order of the layout.
std::vector<std::string> version_osts(
    ObjectStore& store, const RawstdUUID& id, const RawstdUUID& version_id,
    size_t index
) {
    std::vector<std::string> ret;
    const ObjectLayout layout = store.open(id, version_id);
    for (const auto& slot : layout.chunks.at(index)) {
        RawstdUUIDString text;
        rawstd_uuid_to_string(&slot.ost_id, &text);
        ret.push_back(text);
    }
    std::sort(ret.begin(), ret.end());
    return ret;
}

std::vector<std::string> names_of(const std::vector<RawstdUUID>& ids) {
    std::vector<std::string> ret;
    for (const RawstdUUID& id : ids) {
        RawstdUUIDString text;
        rawstd_uuid_to_string(&id, &text);
        ret.push_back(text);
    }
    std::sort(ret.begin(), ret.end());
    return ret;
}

ScanRecord copy_with_versions(
    const RawstdUUID& ost, const RawstdUUID& id, uint64_t offset,
    std::vector<ScanRecord::Version> versions
) {
    return ScanRecord{
        ost, id, offset, make_meta(chunk_size, 2), std::move(versions)
    };
}

TEST_F(ObjectStoreTest, reconstruct_registers_the_marked_versions) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID ost0 = make_id();
    const RawstdUUID ost1 = make_id();
    const RawstdUUID marked = make_id();
    const RawstdUUID abandoned = make_id();

    // Each chunk of `marked` has one copy marked and one not.
    store.reconstruct(
        {copy_with_versions(
             ost0, id, 0, {{marked, 2 * chunk_size}, {abandoned, 0}}
         ),
         copy_with_versions(ost1, id, 0, {{marked, 0}}),
         copy_with_versions(ost0, id, chunk_size, {{marked, 0}}),
         copy_with_versions(ost1, id, chunk_size, {{marked, 2 * chunk_size}})}
    );

    EXPECT_EQ(names_of(store.list_versions(id)), names_of({marked}));
    EXPECT_EQ(version_osts(store, id, marked, 0), names_of({ost0}));
    EXPECT_EQ(version_osts(store, id, marked, 1), names_of({ost1}));
    EXPECT_EQ(
        errno_of([&] { store.begin_version(make_id(), id, abandoned); }),
        ECANCELED
    );
    EXPECT_EQ(
        errno_of([&] { store.commit_version({}, id, abandoned, {}); }),
        ECANCELED
    );
}

// The mark tells how large the version is, whatever chunks are found and
// whatever the object has grown to since.
TEST_F(ObjectStoreTest, reconstruct_takes_the_size_of_a_version_from_a_mark) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID ost = make_id();
    const RawstdUUID shorter = make_id();
    const RawstdUUID cut = make_id();

    store.reconstruct(
        {copy_with_versions(
             ost, id, 0, {{shorter, chunk_size}, {cut, 3 * chunk_size}}
         ),
         copy_with_versions(ost, id, chunk_size, {}),
         copy_with_versions(ost, id, 2 * chunk_size, {})}
    );

    EXPECT_EQ(store.open(id, shorter).descriptor.logical_size, chunk_size);
    // Its chunks past the first are lost: it does not open as a shorter one.
    EXPECT_EQ(errno_of([&] { store.open(id, cut); }), EIO);
}

// The size of a mark is not taken past the object's own.
TEST_F(ObjectStoreTest, reconstruct_refuses_a_version_larger_than_its_object) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID ost = make_id();
    const RawstdUUID version_id = make_id();
    const ScanRecord first =
        copy_with_versions(ost, id, 0, {{version_id, uint64_t{1} << 62}});

    store.reconstruct({first});
    EXPECT_TRUE(store.list_versions(id).empty());
    EXPECT_EQ(
        errno_of([&] { store.begin_version(make_id(), id, version_id); }),
        ECANCELED
    );

    // A chunk of the object the scan missed makes room for the version.
    const ScanRecord honest =
        copy_with_versions(ost, id, 0, {{version_id, 2 * chunk_size}});
    store.reconstruct({honest});
    EXPECT_TRUE(store.list_versions(id).empty());
    store.reconstruct({honest, copy_with_versions(ost, id, chunk_size, {})});
    EXPECT_EQ(names_of(store.list_versions(id)), names_of({version_id}));
}

// A copy may bear any id: an unmarked one takes no version from the object
// the database or a mark gives the id to, whichever object sorts first.
TEST_F(ObjectStoreTest, reconstruct_keeps_a_version_id_from_unmarked_copies) {
    ObjectStore& store = make_store();
    const RawstdUUID low = make_id();
    const RawstdUUID high = make_id();
    store.create({}, {}, high, chunk_size, chunk_size, make_policy(1));
    const auto ost = store.open(high, {}).chunks[0][0].ost_id;
    const RawstdUUID saved = make_id();
    create_version(store, high, saved, {copy_of(store, high, 0, ost)});
    const RawstdUUID scanned = make_id();

    const ScanRecord stray =
        copy_with_versions(make_id(), low, 0, {{saved, 0}, {scanned, 0}});
    store.reconstruct(
        {stray, copy_with_versions(
                    ost, high, 0, {{saved, chunk_size}, {scanned, chunk_size}}
                )}
    );

    EXPECT_EQ(names_of(store.list_versions(high)), names_of({saved, scanned}));
    EXPECT_TRUE(store.list_versions(low).empty());
}

// A copy whose mark could not be read joins the version at the next scan.
TEST_F(ObjectStoreTest, reconstruct_takes_back_a_copy_whose_mark_it_read_late) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID first = make_id();
    const RawstdUUID second = make_id();
    const RawstdUUID version_id = make_id();
    const ScanRecord read =
        copy_with_versions(first, id, 0, {{version_id, chunk_size}});

    store.reconstruct(
        {read, copy_with_versions(second, id, 0, {{version_id, 0}})}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0).size(), 1u);
    store.reconstruct(
        {read, copy_with_versions(second, id, 0, {{version_id, chunk_size}})}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0).size(), 2u);
}

// An id marked under two objects is registered once one of the marks is gone,
// whichever of them sorts first.
TEST_F(ObjectStoreTest, reconstruct_registers_an_id_once_one_mark_is_left) {
    for (const bool first_stays : {true, false}) {
        ObjectStore& store = make_store();
        const RawstdUUID low = make_id();
        const RawstdUUID high = make_id();
        const RawstdUUID ost = make_id();
        const RawstdUUID version_id = make_id();
        const auto copy = [&](const RawstdUUID& id, uint64_t size) {
            return copy_with_versions(ost, id, 0, {{version_id, size}});
        };

        store.reconstruct({copy(low, chunk_size), copy(high, chunk_size)});
        EXPECT_TRUE(store.list_versions(low).empty());
        EXPECT_TRUE(store.list_versions(high).empty());

        const RawstdUUID owner = first_stays ? low : high;
        const RawstdUUID other = first_stays ? high : low;
        store.reconstruct({copy(owner, chunk_size), copy(other, 0)});
        EXPECT_EQ(names_of(store.list_versions(owner)), names_of({version_id}))
            << first_stays;
        EXPECT_TRUE(store.list_versions(other).empty()) << first_stays;
    }
}

// Nothing tells an unmarked copy from one a failed move left.
TEST_F(
    ObjectStoreTest, reconstruct_takes_no_unmarked_copy_of_a_marked_version
) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID ost = make_id();
    const RawstdUUID version_id = make_id();

    const std::vector<ScanRecord> scan = {
        copy_with_versions(ost, id, 0, {{version_id, 2 * chunk_size}}),
        copy_with_versions(ost, id, chunk_size, {{version_id, 0}})
    };
    // The second scan finds the version in the database, with the hole.
    for (int i = 0; i < 2; ++i) {
        store.reconstruct(scan);
        EXPECT_EQ(errno_of([&] { store.open(id, version_id); }), EIO) << i;
    }
}

// A mark the first scan did not reach counts for the next one.
TEST_F(ObjectStoreTest, reconstruct_registers_a_version_marked_on_a_late_copy) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID ost0 = make_id();
    const RawstdUUID ost1 = make_id();
    const RawstdUUID version_id = make_id();
    const ScanRecord unmarked =
        copy_with_versions(ost0, id, 0, {{version_id, 0}});

    store.reconstruct({unmarked});
    EXPECT_TRUE(store.list_versions(id).empty());

    store.reconstruct(
        {unmarked, copy_with_versions(ost1, id, 0, {{version_id, chunk_size}})}
    );
    EXPECT_EQ(names_of(store.list_versions(id)), names_of({version_id}));
}

TEST_F(ObjectStoreTest, reconstruct_does_not_bring_back_a_removed_version) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));
    const auto ost = store.open(id, {}).chunks[0][0].ost_id;
    const RawstdUUID version_id = make_id();
    create_version(store, id, version_id, {copy_of(store, id, 0, ost)});
    store.remove_version(make_id(), id, version_id);

    store.reconstruct(
        {copy_with_versions(ost, id, 0, {{version_id, chunk_size}})}
    );

    EXPECT_TRUE(store.list_versions(id).empty());
}

// The database names the members of a version, unless a marked copy shows
// that it is behind.
TEST_F(ObjectStoreTest, reconstruct_follows_a_version_past_the_database) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));
    const auto ost = store.open(id, {}).chunks[0][0].ost_id;
    const RawstdUUID version_id = make_id();
    create_version(store, id, version_id, {copy_of(store, id, 0, ost)});
    const RawstdUUID moved = make_id();

    store.reconstruct(
        {copy_with_versions(moved, id, 0, {{version_id, chunk_size}})}
    );
    // `ost` did not answer, so it may still hold its copy.
    EXPECT_EQ(version_osts(store, id, version_id, 0), names_of({ost, moved}));

    store.reconstruct(
        {copy_with_versions(ost, id, 0, {}),
         copy_with_versions(make_id(), id, 0, {{version_id, chunk_size}})}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0).size(), 2u);
}

// A member of the database stays unless the scan shows it has no copy: it has
// one, marked or not, or what it has could not be read.
TEST_F(ObjectStoreTest, reconstruct_keeps_a_version_member_it_could_not_read) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));
    const auto ost = store.open(id, {}).chunks[0][0].ost_id;
    const RawstdUUID version_id = make_id();
    create_version(store, id, version_id, {copy_of(store, id, 0, ost)});
    const RawstdUUID moved = make_id();
    const ScanRecord marked =
        copy_with_versions(moved, id, 0, {{version_id, chunk_size}});

    store.reconstruct(
        {marked, copy_with_versions(ost, id, 0, {{version_id, 0}})}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0), names_of({ost, moved}));

    // Its list of versions failed.
    store.reconstruct(
        {marked, copy_with_versions(ost, id, 0, {})}, {ScanFailure{ost, id, 0}}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0), names_of({ost, moved}));

    // Its META failed, and it has another chunk that could be read.
    store.reconstruct(
        {marked, copy_with_versions(ost, id, chunk_size, {})},
        {ScanFailure{ost, id, 0}}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0), names_of({ost, moved}));

    // Its chunks of the object could not be listed, and it answered for
    // another object.
    store.reconstruct(
        {marked, copy_with_versions(ost, make_id(), 0, {})},
        {ScanFailure{ost, id, std::nullopt}}
    );
    EXPECT_EQ(version_osts(store, id, version_id, 0), names_of({ost, moved}));
}

// A live copy left of a removed object may bear an id that a version took
// since: the object comes back, and the reconstruction goes through.
TEST_F(ObjectStoreTest, reconstruct_rebuilds_an_object_bearing_a_used_id) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID reused = make_id();
    store.create({}, {}, id, chunk_size, chunk_size, make_policy(1));
    store.begin_version(make_id(), id, reused);

    store.reconstruct(
        {ScanRecord{make_id(), id, 0, make_meta(chunk_size, 1)},
         ScanRecord{make_id(), reused, 0, make_meta(chunk_size, 1)}}
    );

    EXPECT_NO_THROW(store.open(reused, RawstdUUID{}));
    EXPECT_EQ(
        errno_of([&] { store.begin_version(make_id(), id, reused); }), EEXIST
    );
}

// Samples are kept in the store; availability is not: after a restart every
// OST is unavailable until it registers again.
TEST_F(ObjectStoreTest, samples_survive_a_restart_and_availability_does_not) {
    Topology topology = make_topology();
    const TopologyOST& first = topology.osts()[0];
    const TopologyOST& second = topology.osts()[1];
    {
        ObjectStore store(dir.db_uri());
        RawstorLocationInfo a{10, 100}, b{20, 200};
        store.register_ost(registration_of(first, &a));
        store.register_ost(registration_of(second, &b));
        // A registration without a sample keeps the one there is.
        store.register_ost(registration_of(first));
        EXPECT_EQ(store.info().used, 30u);
        EXPECT_EQ(store.info().total, 300u);
    }
    ObjectStore reopened(dir.db_uri());
    EXPECT_FALSE(reopened.backend_available(first.id));
    EXPECT_FALSE(reopened.backend_available(second.id));
    EXPECT_EQ(reopened.info().used, 30u);
    EXPECT_EQ(reopened.info().total, 300u);
}

TEST_F(ObjectStoreTest, unavailable_osts_are_excluded_from_create_and_resize) {
    ObjectStore& store = make_store();
    Topology topology = make_topology();
    for (const auto& ost : topology.osts()) {
        leave(store, ost);
    }
    EXPECT_THROW(
        store.create(
            RawstdUUID{}, {}, make_id(), chunk_size, chunk_size, make_policy(1)
        ),
        std::system_error
    );
    const auto& first = topology.osts()[0];
    const auto& second = topology.osts()[1];
    store.register_ost(registration_of(first));
    RawstdUUID id = make_id();
    store.create(RawstdUUID{}, {}, id, chunk_size, chunk_size, make_policy(1));
    auto before = store.open(id, {});
    EXPECT_EQ(rawstd_uuid_cmp(&before.chunks[0][0].ost_id, &first.id), 0);
    leave(store, first);
    EXPECT_THROW(resize(store, id, 2 * chunk_size), std::system_error);
    EXPECT_EQ(store.open(id, {}).descriptor.logical_size, chunk_size);
    store.register_ost(registration_of(second));
    resize(store, id, 2 * chunk_size);
    auto after = store.open(id, {});
    EXPECT_EQ(rawstd_uuid_cmp(&after.chunks[0][0].ost_id, &first.id), 0);
    EXPECT_EQ(rawstd_uuid_cmp(&after.chunks[1][0].ost_id, &second.id), 0);
    EXPECT_THROW(
        store.create(
            RawstdUUID{}, {}, make_id(), chunk_size, chunk_size, make_policy(2)
        ),
        std::system_error
    );
}

TEST_F(
    ObjectStoreTest, info_preserves_unsigned_counts_and_rejects_sum_overflow
) {
    ObjectStore& store = make_store();
    Topology topology = make_topology();
    RawstorLocationInfo sample{UINT64_MAX - 1, UINT64_MAX};
    store.register_ost(registration_of(topology.osts()[0], &sample));
    EXPECT_EQ(store.info().total, UINT64_MAX);
    RawstorLocationInfo more{2, 2};
    store.register_ost(registration_of(topology.osts()[1], &more));
    EXPECT_THROW(store.info(), std::system_error);
}

} // namespace

TEST_F(
    ObjectStoreTest,
    witness_records_are_durable_and_independent_of_object_layout
) {
    RawstdUUID id = make_id();
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 2;
    spec.chunk_size = chunk_size;
    RawstorObjectConfig config{};
    config.epoch = 7;
    config.sync_history[0] = 123;
    config.resync_owner = 456;
    config.sync_history[1] = 42;
    config.role = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    {
        ObjectStore& store = make_store();
        store.create_witness(RawstdUUID{}, id, chunk_size, spec);
        bool ok = false;
        store.sync_accept(id, chunk_size, {1, 1}, {}, config, ok);
        EXPECT_TRUE(ok);
        EXPECT_THROW(
            store.create_witness(RawstdUUID{}, id, chunk_size, spec),
            std::system_error
        );
        EXPECT_THROW(store.witness_meta(id, 0), std::system_error);
        EXPECT_THROW(store.open(id, RawstdUUID{}), std::system_error);
    }
    ObjectStore& store = make_store();
    store.reconstruct({});
    auto meta = store.witness_meta(id, chunk_size);
    EXPECT_EQ(meta.member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(meta.spec.size, spec.size);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(meta.config.sync_history[0], config.sync_history[0]);
    EXPECT_EQ(meta.config.resync_owner, config.resync_owner);
    EXPECT_EQ(meta.config.sync_history[1], 42u);

    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    // The record names no plan.
    EXPECT_EQ(
        errno_of([&] { store.remove_witness(id, chunk_size, make_id()); }),
        ESTALE
    );
    store.remove_witness(id, chunk_size);
    EXPECT_THROW(store.witness_meta(id, chunk_size), std::system_error);

    // A record with no decision yet goes with any plan.
    store.create_witness(RawstdUUID{}, id, chunk_size, spec);
    store.remove_witness(id, chunk_size, make_id());
    EXPECT_THROW(store.witness_meta(id, chunk_size), std::system_error);
}

TEST_F(
    ObjectStoreTest, witness_listing_pages_objects_without_splitting_chunks
) {
    ObjectStore& store = make_store();
    auto first = make_id();
    auto second = make_id();
    if (rawstd_uuid_cmp(&first, &second) > 0) {
        std::swap(first, second);
    }
    RawstorObjectSpec spec{};
    spec.width = 2;
    spec.chunk_size = chunk_size;
    store.create_witness(RawstdUUID{}, first, 0, spec);
    store.create_witness(RawstdUUID{}, first, chunk_size, spec);
    store.create_witness(RawstdUUID{}, second, 0, spec);
    RawstdUUID token{};
    auto entries = store.list_chunks(std::nullopt, token, 1);
    ASSERT_EQ(entries.size(), 2u);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].id, &first), 0);
    EXPECT_EQ(entries[0].offset, 0u);
    EXPECT_EQ(entries[0].type, RAWSTOR_LIST_ENTRY_CHUNK);
    EXPECT_EQ(entries[1].offset, chunk_size);
    EXPECT_EQ(entries[1].type, RAWSTOR_LIST_ENTRY_CHUNK);
    EXPECT_EQ(rawstd_uuid_cmp(&token, &first), 0);
    entries = store.list_chunks(std::nullopt, token, 1);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].id, &second), 0);
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));
}

TEST_F(ObjectStoreTest, list_chunks_merges_objects_and_native_members) {
    ObjectStore& store = make_store();
    auto object = make_id();
    auto witness = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, object, chunk_size, chunk_size,
        make_policy(1)
    );
    // A reconstructed object layout can also index a native member's id.
    store.create(
        RawstdUUID{}, RawstdUUID{}, witness, chunk_size, chunk_size,
        make_policy(1)
    );
    RawstorObjectSpec spec{};
    spec.width = 2;
    spec.chunk_size = chunk_size;
    store.create_witness(RawstdUUID{}, witness, 0, spec);
    store.create_witness(RawstdUUID{}, witness, chunk_size, spec);
    RawstdUUID token{};
    auto entries = store.list_chunks(std::nullopt, token, 1);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].id, &object), 0);
    EXPECT_EQ(entries[0].offset, 0u);
    EXPECT_EQ(entries[0].type, RAWSTOR_LIST_ENTRY_OBJECT);
    EXPECT_EQ(rawstd_uuid_cmp(&token, &object), 0);
    entries = store.list_chunks(std::nullopt, token, 1);
    ASSERT_EQ(entries.size(), 3u);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].id, &witness), 0);
    EXPECT_EQ(entries[0].type, RAWSTOR_LIST_ENTRY_OBJECT);
    EXPECT_EQ(entries[1].offset, 0u);
    EXPECT_EQ(entries[1].type, RAWSTOR_LIST_ENTRY_CHUNK);
    EXPECT_EQ(entries[2].offset, chunk_size);
    EXPECT_EQ(entries[2].type, RAWSTOR_LIST_ENTRY_CHUNK);
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));
}

TEST_F(ObjectStoreTest, witness_refuses_a_ballot_beyond_its_reach) {
    RawstdUUID id = make_id();
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 2;
    spec.chunk_size = chunk_size;
    ObjectStore& store = make_store();
    store.create_witness(RawstdUUID{}, id, 0, spec);

    // A request moves the counters forward by a bounded amount only, so that
    // a peer cannot exhaust the counter space.
    const uint64_t jump = uint64_t(1) << 28;
    bool ok = false;
    RawstorObjectConfig config{};
    EXPECT_THROW(
        store.sync_prepare(id, 0, {jump + 1, 1}, ok), std::system_error
    );
    EXPECT_THROW(
        store.sync_accept(id, 0, {jump + 1, 1}, {}, config, ok),
        std::system_error
    );
    EXPECT_THROW(
        store.sync_accept(id, 0, {1, 1}, {jump + 1, 1}, config, ok),
        std::system_error
    );
    EXPECT_EQ(store.witness_meta(id, 0).promised.counter, 0u);

    store.sync_prepare(id, 0, {jump, 1}, ok);
    EXPECT_TRUE(ok);
    EXPECT_EQ(store.witness_meta(id, 0).promised.counter, jump);
}

TEST_F(ObjectStoreTest, witness_votes_in_the_configuration_register) {
    RawstdUUID id = make_id();
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 2;
    spec.chunk_size = chunk_size;
    RawstorObjectConfig config{};
    config.epoch = 8;
    config.sync_history[0] = 9;
    config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    RawstorObjectBallot low{1, 5};
    RawstorObjectBallot high{4, 5};
    bool ok = false;
    {
        ObjectStore& store = make_store();
        EXPECT_THROW(store.sync_prepare(id, 0, low, ok), std::system_error);
        store.create_witness(RawstdUUID{}, id, 0, spec);

        auto meta = store.sync_prepare(id, 0, high, ok);
        EXPECT_TRUE(ok);
        EXPECT_EQ(meta.promised.counter, 4u);

        // A ballot below the promise is refused and the record shows why.
        meta = store.sync_accept(id, 0, low, {}, config, ok);
        EXPECT_FALSE(ok);
        EXPECT_EQ(meta.promised.counter, 4u);
        EXPECT_EQ(meta.config.epoch, 0u);

        meta = store.sync_accept(id, 0, high, {5, 5}, config, ok);
        EXPECT_TRUE(ok);
        EXPECT_EQ(meta.accepted.counter, 4u);
        EXPECT_EQ(meta.promised.counter, 5u);

        // Already accepted: a prepare at the same ballot is refused.
        store.sync_prepare(id, 0, high, ok);
        EXPECT_FALSE(ok);
    }
    // Promises and the accepted value survive a restart.
    ObjectStore& store = make_store();
    store.reconstruct({});
    auto meta = store.witness_meta(id, 0);
    EXPECT_EQ(meta.promised.counter, 5u);
    EXPECT_EQ(meta.accepted.counter, 4u);
    EXPECT_EQ(meta.config.epoch, 8u);

    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
}

// The witness takes a new membership, its own bits included, only with a
// higher epoch, as it takes a new role.
TEST_F(ObjectStoreTest, witness_takes_a_new_membership_with_a_higher_epoch) {
    RawstdUUID id = make_id();
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 2;
    spec.chunk_size = chunk_size;
    ObjectStore& store = make_store();
    store.create_witness(RawstdUUID{}, id, 0, spec);

    RawstorObjectConfig config{};
    config.epoch = 2;
    bool ok = false;
    store.sync_accept(id, 0, {1, 1}, {}, config, ok);
    ASSERT_TRUE(ok);

    config.revision[15] = 4;
    config.source.revision[15] = 4;
    config.source.data = 2;
    config.source.witnesses = 1;
    config.source.member = 1;
    store.sync_accept(id, 0, {2, 1}, {}, config, ok);
    EXPECT_FALSE(ok);
    EXPECT_TRUE(
        rawstor_object_uuid_nil(store.witness_meta(id, 0).config.revision)
    );

    ++config.epoch;
    store.sync_accept(id, 0, {3, 1}, {}, config, ok);
    EXPECT_TRUE(ok);
    RawstorObjectConfig recorded = store.witness_meta(id, 0).config;
    EXPECT_TRUE(rawstor_object_same_membership(&recorded, &config, 1));

    RawstorObjectConfig not_a_member = config;
    not_a_member.source.member = 0;
    store.sync_accept(id, 0, {4, 1}, {}, not_a_member, ok);
    EXPECT_FALSE(ok);
    EXPECT_EQ(store.witness_meta(id, 0).config.source.member, 1u);
}

// The witness the MDS hosts itself is a witness candidate, always available,
// and holds no storage.
TEST_F(
    ObjectStoreTest,
    the_local_witness_is_a_witness_candidate_and_counts_no_capacity
) {
    Topology topology = make_topology();
    auto mds = make_ost("00000000-0000-7000-8000-000000000004", "host4");
    mds.location = "ost://127.0.0.1:7776";
    mds.roles = {rawstor::mdsserver::Role::Witness};
    ObjectStore store(dir.db_uri());
    RawstorLocationInfo info{.used = 10, .total = 100};
    register_all(store, topology, &info);
    leave(store, topology.osts()[2]);
    EXPECT_EQ(store.info().total, 200u);
    // Two DATA copies and their witness need three domains.
    EXPECT_THROW(
        store.create(
            RawstdUUID{}, {}, make_id(), chunk_size, chunk_size, make_policy(2)
        ),
        std::system_error
    );

    store.set_local_witness(mds);
    EXPECT_TRUE(store.backend_available(mds.id));
    EXPECT_EQ(store.info().total, 200u);
    EXPECT_EQ(store.info().used, 20u);
    auto id = make_id();
    store.create(RawstdUUID{}, {}, id, chunk_size, chunk_size, make_policy(2));
    ASSERT_EQ(store.open(id, {}).chunks.front().size(), 3u);
    EXPECT_EQ(
        rawstd_uuid_cmp(
            &store.open(id, {}).chunks.front().back().ost_id, &mds.id
        ),
        0
    );
    // Nobody registers under its id.
    EXPECT_EQ(
        errno_of([&] { store.register_ost(registration_of(mds)); }), EEXIST
    );
}

// ---- accounts (docs/accounts.md) ----

TEST_F(ObjectStoreTest, an_object_is_owned_by_the_account_that_created_it) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID owned = make_id();
    RawstdUUID unowned = make_id();

    store.create(
        acme, RawstdUUID{}, owned, chunk_size, chunk_size, make_policy(1)
    );
    store.create(
        RawstdUUID{}, RawstdUUID{}, unowned, chunk_size, chunk_size,
        make_policy(1)
    );

    // Owned or not, an object is addressed by its id alone.
    store.open(owned, RawstdUUID{});
    store.open(unowned, RawstdUUID{});
    // And an id is unique: the same id for another owner is a duplicate.
    EXPECT_EQ(
        errno_of([&] {
            store.create(
                RawstdUUID{}, RawstdUUID{}, owned, chunk_size, chunk_size,
                make_policy(1)
            );
        }),
        EEXIST
    );
}

TEST_F(ObjectStoreTest, listing_shows_the_objects_a_account_owns) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID other = make_id();
    RawstdUUID in_acme = make_id();
    RawstdUUID in_other = make_id();
    RawstdUUID in_none = make_id();
    store.create(
        acme, RawstdUUID{}, in_acme, chunk_size, chunk_size, make_policy(1)
    );
    store.create(
        other, RawstdUUID{}, in_other, chunk_size, chunk_size, make_policy(1)
    );
    store.create(
        RawstdUUID{}, RawstdUUID{}, in_none, chunk_size, chunk_size,
        make_policy(1)
    );

    RawstdUUID token{};
    auto entries = store.list_chunks(acme, token, 0);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].id, &in_acme), 0);

    // An administrator names no account and sees every object.
    token = {};
    auto all = store.list_chunks(std::nullopt, token, 0);
    ASSERT_EQ(all.size(), 3u);

    // Every entry names the owner of its object, whoever asked.
    for (const auto& entry : all) {
        const RawstdUUID& owner =
            rawstd_uuid_cmp(&entry.id, &in_acme) == 0    ? acme
            : rawstd_uuid_cmp(&entry.id, &in_other) == 0 ? other
                                                         : RawstdUUID{};
        EXPECT_EQ(rawstd_uuid_cmp(&entry.account, &owner), 0);
    }

    // An account that owns nothing sees nothing.
    token = {};
    EXPECT_TRUE(store.list_chunks(make_id(), token, 0).empty());

    // The nil UUID is an account like another: it lists what it owns, not
    // every object.
    token = {};
    auto nil_owned = store.list_chunks(RawstdUUID{}, token, 0);
    ASSERT_EQ(nil_owned.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&nil_owned[0].id, &in_none), 0);
}

TEST_F(ObjectStoreTest, an_object_is_transferred_to_another_account) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID other = make_id();
    RawstdUUID id = make_id();
    store.create(
        acme, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    EXPECT_EQ(
        errno_of([&] { store.transfer(RawstdUUID{}, make_id(), other); }),
        ENOENT
    );

    auto ost = store.open(id, {}).chunks[0][0].ost_id;
    auto version_id = make_id();
    create_version(store, id, version_id, {copy_of(store, id, 0, ost)});

    store.transfer(RawstdUUID{}, id, other);
    // Idempotent.
    store.transfer(RawstdUUID{}, id, other);

    RawstdUUID token{};
    EXPECT_EQ(store.list_chunks(other, token, 0).size(), 1u);
    token = {};
    EXPECT_TRUE(store.list_chunks(acme, token, 0).empty());
}

// The nil UUID is an account like any other: an object is transferred to it,
// owned by it and transferred away again.
TEST_F(ObjectStoreTest, an_object_is_transferred_to_the_nil_account) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID id = make_id();
    store.create(
        acme, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    RawstdUUID owner = store.transfer(RawstdUUID{}, id, RawstdUUID{});
    EXPECT_TRUE(rawstd_uuid_is_nil(&owner));

    RawstdUUID token{};
    EXPECT_EQ(store.list_chunks(RawstdUUID{}, token, 0).size(), 1u);
    token = {};
    EXPECT_TRUE(store.list_chunks(acme, token, 0).empty());

    owner = store.transfer(RawstdUUID{}, id, acme);
    EXPECT_EQ(rawstd_uuid_cmp(&owner, &acme), 0);
}

// A repeat of a transfer for an object that is gone is ENOENT, not a nil owner
// that could be mistaken for the nil account.
TEST_F(ObjectStoreTest, a_replayed_transfer_of_a_removed_object_is_refused) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID other = make_id();
    RawstdUUID id = make_id();
    store.create(
        acme, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    RawstdUUID key = make_id();
    store.transfer(key, id, other);
    store.remove(make_id(), id);

    EXPECT_EQ(errno_of([&] { store.transfer(key, id, other); }), ENOENT);
}

// A transfer resent after a lost reply is answered, not applied again: it
// does not undo what was transferred since.
TEST_F(ObjectStoreTest, a_replayed_transfer_does_not_undo_a_later_one) {
    ObjectStore& store = make_store();
    RawstdUUID first = make_id();
    RawstdUUID second = make_id();
    RawstdUUID id = make_id();
    store.create(
        first, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    RawstdUUID key = make_id();

    RawstdUUID applied = store.transfer(key, id, second);
    EXPECT_EQ(rawstd_uuid_cmp(&applied, &second), 0);
    store.transfer(make_id(), id, first);

    // The repeat applies nothing and reports who owns the object now.
    RawstdUUID now = store.transfer(key, id, second);
    EXPECT_EQ(rawstd_uuid_cmp(&now, &first), 0);

    RawstdUUID token{};
    EXPECT_EQ(store.list_chunks(first, token, 0).size(), 1u);
    token = {};
    EXPECT_TRUE(store.list_chunks(second, token, 0).empty());

    // The key belongs to that request: another object with it is refused.
    EXPECT_EQ(
        errno_of([&] { store.transfer(key, make_id(), second); }), EINVAL
    );
}

// The copies of the new chunks are made for the owner the operation names, so
// the owner does not change until it is done.
TEST_F(ObjectStoreTest, a_transfer_waits_for_a_resize) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID other = make_id();
    RawstdUUID id = make_id();
    store.create(
        acme, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    const Operation operation =
        store.operation_start(make_id(), resize_of(id, 2 * chunk_size));
    EXPECT_EQ(rawstd_uuid_cmp(&operation.account, &acme), 0);
    EXPECT_EQ(errno_of([&] { store.transfer(make_id(), id, other); }), EBUSY);
    store.operation_finish(make_id(), id, operation.id);
    store.transfer(make_id(), id, other);

    const Operation next =
        store.operation_start(make_id(), resize_of(id, 3 * chunk_size));
    EXPECT_EQ(rawstd_uuid_cmp(&next.account, &other), 0);
}

// The owner is part of the chunk's own metadata, so a rebuilt layout has it.
TEST_F(ObjectStoreTest, reconstruct_restores_the_owner) {
    ObjectStore& store = make_store();
    RawstdUUID acme = make_id();
    RawstdUUID id = make_id();
    RawstdUUID ost_id = make_id();

    RawstorObjectMeta meta = make_meta(chunk_size, 1);
    memcpy(meta.account_id, acme.bytes, sizeof(meta.account_id));
    std::vector<ScanRecord> records{ScanRecord{ost_id, id, 0, meta}};
    store.reconstruct(records);

    // Listing the recovered object uses the owner in chunk metadata.
    RawstdUUID token{};
    auto entries = store.list_chunks(acme, token, 0);
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].id, &id), 0);
    EXPECT_EQ(rawstd_uuid_cmp(&entries[0].account, &acme), 0);
}

TEST_F(
    ObjectStoreTest,
    authorization_uses_certificate_roles_and_object_restrictions
) {
    ObjectStore& store = make_store();
    RawstdUUID account = make_id(), other = make_id(), object = make_id();
    store.create(
        account, make_id(), object, chunk_size, chunk_size, make_policy(1)
    );
    RawstdUUIDString account_text;
    rawstd_uuid_to_string(&account, &account_text);
    std::string identity = std::string("spiffe://cluster.example/account/") +
                           account_text + "/client/user";
    rawtls::SpiffeId peer(identity);
    auto error = [&](int expected, auto call) {
        try {
            call();
            FAIL() << "expected error " << expected;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), expected);
        }
    };
    error(EACCES, [&] {
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, object);
    });
    peer.permissions({RAWSTOR_ROLE_READER, {}});
    EXPECT_EQ(
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, object).permissions,
        RAWSTOR_PERM_READ
    );
    error(EACCES, [&] {
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object);
    });
    error(ENOENT, [&] {
        store.authorize(&peer, RAWSTOR_CMD_OBJ_CREATE, {}, other);
    });
    peer.permissions({RAWSTOR_ROLE_MANAGER, {}});
    error(EACCES, [&] { store.authorize(&peer, RAWSTOR_CMD_OBJ_TRANSFER); });
    // The commands of operations and plans take what a resize takes; an account
    // starts any operation but a drain.
    for (RawstorCommandType command :
         {RAWSTOR_CMD_OBJ_OPERATION_ABORT, RAWSTOR_CMD_OBJ_OPERATION_FINISH,
          RAWSTOR_CMD_OBJ_PLAN_CREATE, RAWSTOR_CMD_OBJ_PLAN_RENEW,
          RAWSTOR_CMD_OBJ_PLAN_PUBLISH, RAWSTOR_CMD_OBJ_PLAN_CLOSE,
          RAWSTOR_CMD_OBJ_PLAN_ABORT, RAWSTOR_CMD_OBJ_PLAN_RELEASES,
          RAWSTOR_CMD_OBJ_PLAN_RELEASED}) {
        SCOPED_TRACE(command);
        EXPECT_EQ(
            store.authorize(&peer, command, object).permissions,
            RAWSTOR_PERM_ALL
        );
        error(ENOENT, [&] { store.authorize(&peer, command); });
        peer.permissions({RAWSTOR_ROLE_READER, {}});
        error(EACCES, [&] { store.authorize(&peer, command, object); });
        peer.permissions({RAWSTOR_ROLE_MANAGER, {}});
    }
    auto start = [&](std::optional<OperationType> type) {
        store.authorize(
            &peer, RAWSTOR_CMD_OBJ_OPERATION_START, object, std::nullopt, {},
            type
        );
    };
    start(OperationType::mirrors);
    start(OperationType::migrate);
    error(EACCES, [&] { start(OperationType::drain); });
    error(EACCES, [&] { start(std::nullopt); });
    // The drain an administrator started is not the owner's to abort or
    // finish.
    const RawstdUUID slot_ost =
        store.open(object, RawstdUUID{}).chunks[0][0].ost_id;
    Operation move;
    move.id = make_id();
    move.object = object;
    move.type = OperationType::drain;
    move.from = slot_ost;
    const Operation migration = store.operation_start(RawstdUUID{}, move);
    for (RawstorCommandType command :
         {RAWSTOR_CMD_OBJ_OPERATION_ABORT, RAWSTOR_CMD_OBJ_OPERATION_FINISH}) {
        SCOPED_TRACE(command);
        error(EACCES, [&] { store.authorize(&peer, command, object); });
    }
    EXPECT_EQ(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_PLAN_CREATE, object).permissions,
        RAWSTOR_PERM_ALL
    );
    EXPECT_EQ(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object).permissions,
        RAWSTOR_PERM_ALL
    );
    RawstdUUID foreign = make_id(), unowned = make_id();
    store.create(
        other, make_id(), foreign, chunk_size, chunk_size, make_policy(1)
    );
    store.create(
        {}, make_id(), unowned, chunk_size, chunk_size, make_policy(1)
    );
    error(ENOENT, [&] {
        store.authorize(&peer, RAWSTOR_CMD_OBJ_CREATE, foreign, account);
    });
    error(ENOENT, [&] {
        store.authorize(&peer, RAWSTOR_CMD_OBJ_CREATE, unowned, account);
    });
    error(ENOENT, [&] { store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE); });
    RawstdUUIDString object_text;
    rawstd_uuid_to_string(&object, &object_text);
    peer.permissions(
        {RAWSTOR_ROLE_MANAGER, {{object_text, RAWSTOR_PERM_READ}}}
    );
    error(EACCES, [&] {
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object);
    });
    EXPECT_EQ(
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, object).permissions,
        RAWSTOR_PERM_READ
    );
    store.operation_abort(make_id(), object, migration.id);
    store.operation_finish(make_id(), object, migration.id);
    store.transfer(make_id(), object, other);
    error(ENOENT, [&] {
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, object);
    });
    peer.permissions({});
    error(EACCES, [&] { store.authorize(&peer, RAWSTOR_CMD_LIST); });
}

TEST_F(
    ObjectStoreTest, a_account_can_authorize_only_its_own_recorded_remove_retry
) {
    ObjectStore& store = make_store();
    RawstdUUID account = make_id(), object = make_id(), mutation = make_id();
    RawstdUUIDString text;
    rawstd_uuid_to_string(&account, &text);
    std::string identity = std::string("spiffe://cluster.example/account/") +
                           text + "/client/manager";
    rawtls::SpiffeId peer(identity);
    peer.permissions({RAWSTOR_ROLE_MANAGER, {}});
    store.create(
        account, make_id(), object, chunk_size, chunk_size, make_policy(1)
    );
    store.remove(mutation, object);
    EXPECT_NO_THROW(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object, {}, mutation)
    );
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object, {}, make_id()),
        std::system_error
    );
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, object),
        std::system_error
    );
    peer.permissions({});
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object, {}, mutation),
        std::system_error
    );
}

TEST_F(
    ObjectStoreTest, witness_authorization_uses_certificate_policy_and_owner
) {
    ObjectStore& store = make_store();
    RawstdUUID account = make_id(), foreign = make_id(), object = make_id();
    RawstdUUIDString text;
    rawstd_uuid_to_string(&account, &text);
    rawtls::SpiffeId peer(
        std::string("spiffe://cluster.example/account/") + text +
        "/client/writer"
    );
    peer.permissions({RAWSTOR_ROLE_MANAGER, {}});
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.chunk_size = chunk_size;
    spec.width = 2;
    store.create_witness(foreign, object, 0, spec);
    EXPECT_THROW(
        store.authorize_witness(&peer, RAWSTOR_CMD_META, object, 0),
        std::system_error
    );
    EXPECT_THROW(
        store.authorize_witness(
            &peer, RAWSTOR_CMD_ALLOCATE, object, 0, account
        ),
        std::system_error
    );
    store.remove_witness(object, 0);
    EXPECT_NO_THROW(
        store.authorize_witness(&peer, RAWSTOR_CMD_ALLOCATE, object, 0, account)
    );
    EXPECT_THROW(
        store.authorize_witness(
            &peer, RAWSTOR_CMD_ALLOCATE, object, 0, foreign
        ),
        std::system_error
    );
    store.create_witness(account, object, 0, spec);
    EXPECT_NO_THROW(
        store.authorize_witness(&peer, RAWSTOR_CMD_META, object, 0)
    );
    peer.permissions({RAWSTOR_ROLE_READER, {}});
    EXPECT_THROW(
        store.authorize_witness(&peer, RAWSTOR_CMD_SYNC_ACCEPT, object, 0),
        std::system_error
    );
    EXPECT_THROW(
        store.authorize_witness(&peer, RAWSTOR_CMD_RELEASE, object, 0),
        std::system_error
    );
}

// A client of the nil account is an account's client like any other: it is
// refused the objects and the accounts of others, and it never passes for a
// peer that names no account.
TEST_F(ObjectStoreTest, a_client_of_the_nil_account_is_an_account_client) {
    ObjectStore& store = make_store();
    RawstdUUID mine{}, other = make_id();
    RawstdUUID own_object = make_id(), foreign = make_id();
    store.create(
        mine, make_id(), own_object, chunk_size, chunk_size, make_policy(1)
    );
    store.create(
        other, make_id(), foreign, chunk_size, chunk_size, make_policy(1)
    );
    rawtls::SpiffeId peer(
        "spiffe://cluster.example/account/"
        "00000000-0000-0000-0000-000000000000/client/user"
    );
    peer.permissions({RAWSTOR_ROLE_MANAGER, {}});

    auto access = store.authorize(&peer, RAWSTOR_CMD_LIST);
    ASSERT_TRUE(access.account.has_value());
    EXPECT_TRUE(rawstd_uuid_is_nil(&*access.account));

    EXPECT_NO_THROW(store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, own_object));
    EXPECT_EQ(
        errno_of([&] {
            store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, foreign);
        }),
        ENOENT
    );
    EXPECT_EQ(
        errno_of([&] {
            store.authorize(&peer, RAWSTOR_CMD_OBJ_CREATE, make_id(), other);
        }),
        ENOENT
    );
    EXPECT_NO_THROW(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_CREATE, make_id(), RawstdUUID{})
    );
    // A peer that is not an account's names none.
    rawtls::SpiffeId admin("spiffe://cluster.example/admin/ops");
    EXPECT_FALSE(store.authorize(&admin, RAWSTOR_CMD_LIST).account.has_value());
}

TEST_F(
    ObjectStoreTest,
    none_can_resolve_only_granted_objects_without_listing_account
) {
    ObjectStore& store = make_store();
    RawstdUUID account = make_id(), object = make_id(), other = make_id();
    for (const auto& id : {object, other}) {
        store.create(
            account, make_id(), id, chunk_size, chunk_size, make_policy(1)
        );
    }
    RawstdUUIDString account_text, object_text;
    rawstd_uuid_to_string(&account, &account_text);
    rawstd_uuid_to_string(&object, &object_text);
    rawtls::SpiffeId peer(
        std::string("spiffe://cluster.example/account/") + account_text +
        "/client/vhost"
    );
    peer.permissions({RAWSTOR_ROLE_NONE, {{object_text, 3}}});
    EXPECT_NO_THROW(store.authorize(&peer, RAWSTOR_CMD_SET_OBJECT));
    EXPECT_EQ(
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, object).permissions,
        3u
    );
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_RESOLVE_OBJECT, other),
        std::system_error
    );
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_REMOVE, object),
        std::system_error
    );
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_OBJ_CREATE, make_id(), account),
        std::system_error
    );
    EXPECT_THROW(store.authorize(&peer, RAWSTOR_CMD_LIST), std::system_error);
    peer.permissions({RAWSTOR_ROLE_NONE, {}});
    EXPECT_THROW(
        store.authorize(&peer, RAWSTOR_CMD_SET_OBJECT), std::system_error
    );
}

// The ids of the topology's entries `store` lists, a page at a time.
std::vector<RawstdUUID>
list_locations_of(ObjectStore& store, unsigned int limit) {
    std::vector<RawstdUUID> ret;
    RawstdUUID token{};
    do {
        for (const auto& ost : store.list_locations(token, limit)) {
            ret.push_back(ost.id);
        }
    } while (!rawstd_uuid_is_nil(&token));
    return ret;
}

TEST_F(ObjectStoreTest, list_locations_pages_by_id) {
    ObjectStore& store = make_store();
    auto topology = store.topology();
    const auto& osts = topology->osts();
    std::vector<RawstdUUID> expected;
    for (const auto& ost : osts) {
        expected.push_back(ost.id);
    }
    std::sort(
        expected.begin(), expected.end(),
        [](const auto& a, const auto& b) { return rawstd_uuid_cmp(&a, &b) < 0; }
    );

    for (unsigned int limit : {0u, 1u, 2u, 3u, 10u}) {
        std::vector<RawstdUUID> got = list_locations_of(store, limit);
        ASSERT_EQ(got.size(), expected.size()) << "limit " << limit;
        for (size_t i = 0; i < got.size(); ++i) {
            EXPECT_EQ(rawstd_uuid_cmp(&got[i], &expected[i]), 0);
        }
    }

    // A page that ends before the last entry reports where it ended.
    RawstdUUID token{};
    auto page = store.list_locations(token, 2);
    ASSERT_EQ(page.size(), 2u);
    EXPECT_EQ(rawstd_uuid_cmp(&token, &page.back().id), 0);
    // A page that reaches the last entry does not.
    page = store.list_locations(token, 2);
    EXPECT_EQ(page.size(), 1u);
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));
}

// The topology is the operator's: an admin lists it, an account's client does
// not.
TEST_F(ObjectStoreTest, only_an_admin_lists_the_locations) {
    ObjectStore& store = make_store();
    rawtls::SpiffeId admin("spiffe://cluster.example/admin/operator");
    EXPECT_NO_THROW(store.authorize(&admin, RAWSTOR_CMD_LIST_LOCATIONS));

    RawstdUUID account = make_id();
    RawstdUUIDString account_text;
    rawstd_uuid_to_string(&account, &account_text);
    rawtls::SpiffeId client(
        std::string("spiffe://cluster.example/account/") + account_text +
        "/client/user"
    );
    client.permissions({RAWSTOR_ROLE_MANAGER, {}});
    try {
        store.authorize(&client, RAWSTOR_CMD_LIST_LOCATIONS);
        FAIL() << "expected EACCES";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EACCES);
    }
}

// Every chunk of a created object has a settled record of its own revision
// whose voters are all its slots, data members first, then the witness.
TEST_F(ObjectStoreTest, created_chunks_have_settled_membership_records) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        make_policy(2)
    );

    ObjectLayout layout = store.open(id, RawstdUUID{});
    ASSERT_EQ(layout.memberships.size(), 2u);
    EXPECT_NE(
        rawstd_uuid_cmp(
            &layout.memberships[0].revision, &layout.memberships[1].revision
        ),
        0
    );
    for (size_t i = 0; i < 2; ++i) {
        const ChunkMembership& m = layout.memberships[i];
        EXPECT_FALSE(rawstd_uuid_is_nil(&m.revision));
        EXPECT_EQ(m.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
        EXPECT_TRUE(rawstd_uuid_is_nil(&m.plan_id));
        ASSERT_EQ(m.slots.size(), 3u);
        ASSERT_EQ(layout.chunks[i].size(), 3u);
        for (size_t j = 0; j < 3; ++j) {
            EXPECT_TRUE(m.slots[j].voter) << i << "/" << j;
            EXPECT_FALSE(m.slots[j].prev_voter) << i << "/" << j;
            EXPECT_EQ(
                m.slots[j].member_role,
                j < 2 ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS
            ) << i
              << "/" << j;
        }
    }
}

// A resize records new revisions for the chunks it adds; the ones it keeps
// keep theirs.
TEST_F(ObjectStoreTest, resize_records_the_added_chunks_only) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const RawstdUUID kept =
        store.open(id, RawstdUUID{}).memberships[0].revision;

    resize(store, id, 3 * chunk_size);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    ASSERT_EQ(layout.memberships.size(), 3u);
    EXPECT_EQ(rawstd_uuid_cmp(&layout.memberships[0].revision, &kept), 0);
    for (size_t i = 1; i < 3; ++i) {
        EXPECT_FALSE(rawstd_uuid_is_nil(&layout.memberships[i].revision));
        EXPECT_NE(rawstd_uuid_cmp(&layout.memberships[i].revision, &kept), 0);
    }
    EXPECT_NE(
        rawstd_uuid_cmp(
            &layout.memberships[1].revision, &layout.memberships[2].revision
        ),
        0
    );
}

// A record is found by its exact revision; a revision the chunk does not have
// is stale, an unknown object or chunk is not found.
TEST_F(ObjectStoreTest, a_membership_is_found_by_its_exact_revision) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, 2 * chunk_size, chunk_size,
        make_policy(2)
    );
    ObjectLayout layout = store.open(id, RawstdUUID{});
    const RawstdUUID revision = layout.memberships[1].revision;

    MembershipRecord record = store.membership(id, chunk_size, revision);
    EXPECT_EQ(rawstd_uuid_cmp(&record.membership.revision, &revision), 0);
    EXPECT_EQ(record.membership.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    ASSERT_EQ(record.slots.size(), layout.chunks[1].size());
    ASSERT_EQ(record.membership.slots.size(), layout.chunks[1].size());
    for (size_t j = 0; j < record.slots.size(); ++j) {
        EXPECT_EQ(
            rawstd_uuid_cmp(
                &record.slots[j].ost_id, &layout.chunks[1][j].ost_id
            ),
            0
        );
        EXPECT_EQ(
            record.membership.slots[j].member_role,
            layout.memberships[1].slots[j].member_role
        );
    }

    // A revision nothing has.
    EXPECT_EQ(
        errno_of([&] { store.membership(id, chunk_size, make_id()); }), ESTALE
    );
    // The revision of the other chunk is not this chunk's.
    EXPECT_EQ(
        errno_of([&] {
            store.membership(id, chunk_size, layout.memberships[0].revision);
        }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] { store.membership(id, 2 * chunk_size, revision); }),
        ENOENT
    );
    EXPECT_EQ(
        errno_of([&] { store.membership(id, chunk_size / 2, revision); }),
        ENOENT
    );
    EXPECT_EQ(
        errno_of([&] { store.membership(make_id(), 0, revision); }), ENOENT
    );
}

// Reconstruct replaces the database's records: every chunk it rebuilds gets a
// settled record of a new revision whose voters are the copies it found, and
// the revisions of the replaced database are unknown.
TEST_F(ObjectStoreTest, reconstruct_publishes_new_revisions) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(2)
    );
    const RawstdUUID before =
        store.open(id, RawstdUUID{}).memberships[0].revision;

    RawstdUUID ost0 = make_id();
    RawstdUUID ost1 = make_id();
    std::vector<ScanRecord> records{
        ScanRecord{ost0, id, 0, make_meta(chunk_size, 2)},
        ScanRecord{ost1, id, 0, make_meta(chunk_size, 2)},
    };
    store.reconstruct(records);

    ObjectLayout layout = store.open(id, RawstdUUID{});
    ASSERT_EQ(layout.memberships.size(), 1u);
    const ChunkMembership& m = layout.memberships[0];
    EXPECT_FALSE(rawstd_uuid_is_nil(&m.revision));
    EXPECT_NE(rawstd_uuid_cmp(&m.revision, &before), 0);
    EXPECT_EQ(m.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    ASSERT_EQ(m.slots.size(), 2u);
    for (const MembershipSlot& slot : m.slots) {
        EXPECT_TRUE(slot.voter);
        EXPECT_EQ(slot.member_role, RAWSTOR_MEMBER_DATA);
    }
    EXPECT_EQ(errno_of([&] { store.membership(id, 0, before); }), ESTALE);
}

namespace {

Operation mirrors_of(const RawstdUUID& object, unsigned width) {
    Operation ask;
    ask.id = make_id();
    ask.object = object;
    ask.type = OperationType::mirrors;
    ask.width = width;
    return ask;
}

TEST_F(
    ObjectStoreTest,
    recovered_transition_blocks_new_work_before_reserving_chunks
) {
    auto& store = make_store();
    for (auto phase : {RAWSTOR_OBJECT_PHASE_ADD, RAWSTOR_OBJECT_PHASE_JOINT}) {
        RecoveryScan scan;
        scan.add(true, false, phase);
        scan.add(false, true, phase);
        store.reconstruct(scan.copies);
        EXPECT_EQ(
            store.operation_start(make_id(), resize_of(scan.id, chunk_size))
                .state,
            OperationState::done
        );
        for (auto ask :
             {resize_of(scan.id, 2 * chunk_size), mirrors_of(scan.id, 2)}) {
            EXPECT_EQ(
                errno_of([&] { store.operation_start(make_id(), ask); }), EBUSY
            );
        }
        auto op = op_of(store, scan.id);
        EXPECT_TRUE(rawstd_uuid_is_nil(&op));
    }
}

TEST_F(ObjectStoreTest, shrink_releases_only_physical_copies) {
    auto& store = make_store();
    RecoveryScan scan;
    const auto topology = make_topology();
    for (const auto& ost : topology.osts()) {
        scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
        scan.copies.back().ost_id = ost.id;
        scan.copies.back().meta.config.source.data = 5;
    }
    store.reconstruct(scan.copies);
    auto op = store.operation_start(make_id(), mirrors_of(scan.id, 1));
    auto plan = store.plan_create(make_id(), scan.id, 0, op.id, make_id());
    EXPECT_EQ(store.membership(scan.id, 0, plan.source).slots.size(), 5u);
    store.plan_publish(make_id(), plan.plan_id, 1);
    store.plan_close(make_id(), plan.plan_id, 1);
    auto pending = store.pending_releases(scan.id);
    ASSERT_EQ(pending.size(), 2u);
    for (const auto& release : pending) {
        EXPECT_FALSE(rawstd_uuid_is_nil(&release.ost));
    }
}

Operation migrate_of(
    const RawstdUUID& object, const char* from, const char* to = nullptr
) {
    Operation ask;
    ask.id = make_id();
    ask.object = object;
    ask.type = OperationType::migrate;
    if (rawstd_uuid_from_string(&ask.from, from) < 0) {
        RAWSTD_THROW_ERRNO();
    }
    if (to != nullptr && rawstd_uuid_from_string(&ask.to, to) < 0) {
        RAWSTD_THROW_ERRNO();
    }
    return ask;
}

const char* const ost1 = "00000000-0000-7000-8000-000000000001";
const char* const ost2 = "00000000-0000-7000-8000-000000000002";

} // namespace

TEST_F(ObjectStoreTest, an_object_has_no_operation_until_one_starts) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    EXPECT_FALSE(store.operation(id));

    Operation ask = mirrors_of(id, 2);
    Operation started = store.operation_start(RawstdUUID{}, ask);
    EXPECT_EQ(started.state, OperationState::running);
    EXPECT_EQ(rawstd_uuid_cmp(&started.id, &ask.id), 0);
    EXPECT_EQ(started.type, OperationType::mirrors);
    EXPECT_EQ(started.width, 2u);

    std::optional<Operation> stored = store.operation(id);
    ASSERT_TRUE(stored);
    EXPECT_EQ(rawstd_uuid_cmp(&stored->id, &ask.id), 0);
    EXPECT_EQ(stored->state, OperationState::running);
}

// The run that holds an operation is the only one it answers: the same ask
// under another id waits for its lease, and another ask is refused until the
// operation is aborted and has finished.
TEST_F(ObjectStoreTest, an_operation_is_held_by_the_run_that_started_it) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const Operation ask = mirrors_of(id, 2);
    Operation first = store.operation_start(RawstdUUID{}, ask);

    Operation again = store.operation_start(RawstdUUID{}, ask);
    EXPECT_EQ(rawstd_uuid_cmp(&again.id, &first.id), 0);

    EXPECT_EQ(
        errno_of([&] {
            store.operation_start(RawstdUUID{}, mirrors_of(id, 2));
        }),
        EAGAIN
    );

    EXPECT_EQ(
        errno_of([&] {
            store.operation_start(RawstdUUID{}, mirrors_of(id, 3));
        }),
        EBUSY
    );
    EXPECT_EQ(
        errno_of([&] {
            store.operation_start(RawstdUUID{}, migrate_of(id, ost1));
        }),
        EBUSY
    );

    // Still the first one, also while it is being aborted.
    EXPECT_EQ(
        store.operation_abort(RawstdUUID{}, id, op_of(store, id)).state,
        OperationState::aborting
    );
    EXPECT_EQ(
        errno_of([&] {
            store.operation_start(RawstdUUID{}, mirrors_of(id, 3));
        }),
        EBUSY
    );
    EXPECT_EQ(store.operation(id)->state, OperationState::aborting);
}

TEST_F(ObjectStoreTest, an_operation_start_is_idempotent_by_its_key) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    RawstdUUID key = make_id();
    Operation first = store.operation_start(key, mirrors_of(id, 2));
    Operation repeat = store.operation_start(key, mirrors_of(id, 2));
    EXPECT_EQ(rawstd_uuid_cmp(&first.id, &repeat.id), 0);

    // The key of one call is not the key of another.
    EXPECT_EQ(
        errno_of([&] { store.operation_abort(key, id, op_of(store, id)); }),
        EINVAL
    );
    RawstdUUID abort_key = make_id();
    EXPECT_EQ(
        store.operation_abort(abort_key, id, op_of(store, id)).state,
        OperationState::aborting
    );
    EXPECT_EQ(
        store.operation_abort(abort_key, id, op_of(store, id)).state,
        OperationState::aborting
    );
}

TEST_F(ObjectStoreTest, an_operation_ask_has_to_fit_its_kind) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    auto code = [&](const Operation& ask) {
        return errno_of([&] { store.operation_start(RawstdUUID{}, ask); });
    };
    EXPECT_EQ(code(mirrors_of(id, 256)), EINVAL);
    Operation drain = migrate_of(id, ost1);
    drain.type = OperationType::drain;
    drain.to = migrate_of(id, ost2).from;
    EXPECT_EQ(code(drain), EINVAL);
    Operation nothing = migrate_of(id, ost1);
    nothing.from = RawstdUUID{};
    EXPECT_EQ(code(nothing), EINVAL);
    EXPECT_EQ(code(migrate_of(id, ost1, ost1)), EINVAL);
    Operation wide = migrate_of(id, ost1);
    wide.width = 2;
    EXPECT_EQ(code(wide), EINVAL);
    // An entry the topology does not have, an object it does not have.
    EXPECT_EQ(
        code(migrate_of(id, "00000000-0000-7000-8000-0000000000ff")), ENOENT
    );
    EXPECT_EQ(code(mirrors_of(make_id(), 2)), ENOENT);
    EXPECT_FALSE(store.operation(id));
    EXPECT_EQ(
        errno_of([&] {
            store.operation_abort(RawstdUUID{}, id, op_of(store, id));
        }),
        ENOENT
    );

    // A well-formed migrate and a drain are taken.
    EXPECT_EQ(code(migrate_of(id, ost1, ost2)), 0);
}

// The operation goes with its object.
TEST_F(ObjectStoreTest, an_operation_goes_with_its_object) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    store.operation_start(RawstdUUID{}, mirrors_of(id, 2));
    store.remove(RawstdUUID{}, id);
    EXPECT_FALSE(store.operation(id));
}

namespace {

Topology make_hosts(unsigned count) {
    Topology topology;
    for (unsigned i = 1; i <= count; ++i) {
        char id[40];
        snprintf(id, sizeof(id), "00000000-0000-7000-8000-%012u", i);
        topology.add(make_ost(id, ("host" + std::to_string(i)).c_str()));
    }
    return topology;
}

// An OST of make_hosts(count) other than `ost`.
RawstdUUID other_than(unsigned count, const RawstdUUID& ost) {
    const Topology topology = make_hosts(count);
    for (const TopologyOST& entry : topology.osts()) {
        if (rawstd_uuid_cmp(&entry.id, &ost) != 0) {
            return entry.id;
        }
    }
    return {};
}

Operation operation_on(
    const RawstdUUID& object, OperationType type, unsigned width = 0,
    const RawstdUUID& from = {}, const RawstdUUID& to = {}
) {
    Operation ask;
    ask.id = make_id();
    ask.object = object;
    ask.type = type;
    ask.width = width;
    ask.from = from;
    ask.to = to;
    return ask;
}

class PlanTest : public ObjectStoreTest {
protected:
    ObjectStore& make_hosts_store(unsigned count, const Opts& opts = Opts()) {
        _store = std::make_unique<ObjectStore>(dir.db_uri(), opts);
        register_all(*_store, make_hosts(count));
        return *_store;
    }

    // A one-chunk object of `width` mirrors.
    RawstdUUID
    make_object(ObjectStore& store, unsigned width, unsigned chunks = 1) {
        RawstdUUID id = make_id();
        store.create(
            RawstdUUID{}, RawstdUUID{}, id, chunks * chunk_size, chunk_size,
            make_policy(width)
        );
        return id;
    }

    static std::vector<RawstdUUID> osts_of(const MembershipRecord& record) {
        std::vector<RawstdUUID> ret;
        for (const auto& slot : record.slots) {
            ret.push_back(slot.ost_id);
        }
        return ret;
    }

    void execute(const char* sql) { dir.exec_sql(sql); }

    void age_ended_plans() {
        execute(
            "UPDATE plans SET ended_at = ended_at - 86401"
            " WHERE ended_at != 0;"
        );
    }

    // What expiry does to the idempotency records.
    void forget_requests() { execute("DELETE FROM applied_mutations;"); }

    static bool same(const RawstdUUID& a, const RawstdUUID& b) {
        return rawstd_uuid_cmp(&a, &b) == 0;
    }

    // The OSTs `plan` still leaves a copy on to be released.
    static std::vector<RawstdUUID>
    releases_of(ObjectStore& store, const Plan& plan) {
        std::vector<RawstdUUID> ret;
        for (const PendingRelease& release :
             store.pending_releases(plan.object)) {
            if (same(release.plan_id, plan.plan_id)) {
                EXPECT_EQ(release.offset, plan.offset);
                ret.push_back(release.ost);
            }
        }
        return ret;
    }
};

} // namespace

TEST_F(PlanTest, reconstruct_leaves_out_the_chunks_of_an_unfinished_resize) {
    ObjectStore& store = make_hosts_store(3);
    const RawstdUUID id = make_object(store, 1);
    Operation ask = operation_on(id, OperationType::resize);
    ask.size = 2 * chunk_size;
    store.operation_start(RawstdUUID{}, ask);
    store.reconstruct({});
    EXPECT_EQ(store.open(id, {}).chunks.size(), 1u);
    ask.id = make_id();
    EXPECT_NO_THROW(store.operation_start(RawstdUUID{}, ask));
}

// The resize has made a copy of its new chunk and has not ended.
TEST_F(PlanTest, reconstruct_does_not_grow_an_object_for_an_unfinished_resize) {
    ObjectStore& store = make_hosts_store(3);
    const RawstdUUID id = make_object(store, 1);
    Operation ask = operation_on(id, OperationType::resize);
    ask.size = 2 * chunk_size;
    store.operation_start(RawstdUUID{}, ask);
    const std::vector<ScanRecord> copies{
        {make_id(), id, 0, make_meta(chunk_size, 1)},
        {make_id(), id, chunk_size, make_meta(chunk_size, 1)}
    };
    store.reconstruct(copies);
    EXPECT_EQ(store.open(id, {}).descriptor.logical_size, chunk_size);
    ask.id = make_id();
    EXPECT_EQ(
        store.operation_start(RawstdUUID{}, ask).state, OperationState::running
    );

    // A copy past the size that a writer has opened: the database is behind.
    RecoveryScan opened;
    opened.id = id;
    opened.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    opened.copies.front().offset = chunk_size;
    store.reconstruct({copies.front(), opened.copies.front()});
    EXPECT_EQ(store.open(id, {}).descriptor.logical_size, 2 * chunk_size);
}

// The first chunk has left a change of the width behind, the second has not.
TEST_F(PlanTest, reconstruct_keeps_the_width_of_an_unfinished_change) {
    ObjectStore& store = make_hosts_store(3);
    const RawstdUUID id = make_object(store, 2, 2);
    RecoveryScan changed;
    changed.id = id;
    changed.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
    changed.copies.front().meta.config.source.data = 3;
    std::vector<ScanRecord> copies = changed.copies;
    copies.push_back({make_id(), id, chunk_size, make_meta(chunk_size, 2)});
    store.reconstruct(copies);
    EXPECT_EQ(store.open(id, {}).descriptor.policy.width, 2u);
    // Every chunk scanned agrees: the database is behind them.
    store.reconstruct(changed.copies);
    EXPECT_EQ(store.open(id, {}).descriptor.policy.width, 3u);
}

TEST_F(PlanTest, a_change_of_width_0_takes_the_width_the_object_has) {
    ObjectStore& store = make_hosts_store(3);
    const RawstdUUID id = make_object(store, 2);
    const Operation started = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 0)
    );
    EXPECT_EQ(started.width, 2u);
    EXPECT_EQ(store.operation(id)->width, 2u);
}

TEST_F(PlanTest, a_change_to_the_same_width_replaces_a_missing_member) {
    ObjectStore& store = make_hosts_store(3);
    const auto hosts = make_hosts(3);
    const RawstdUUID id = make_id();
    store.reconstruct(
        {ScanRecord{hosts.osts()[0].id, id, 0, make_meta(chunk_size, 2)},
         ScanRecord{hosts.osts()[1].id, id, 0, make_meta(chunk_size, 2)}}
    );
    // Leaves the second member without an address.
    execute("UPDATE slots SET ost_id = zeroblob(16) WHERE slot_index = 1;");

    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    const Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    const auto settled = store.membership(id, 0, plan.settled);
    // The witness an even width takes, which the chunk lacks, comes too.
    ASSERT_EQ(settled.slots.size(), 3u);
    for (const auto& slot : settled.slots) {
        EXPECT_FALSE(rawstd_uuid_is_nil(&slot.ost_id));
    }
}

TEST_F(PlanTest, grow_replaces_missing_voters_without_shrinking_the_source) {
    auto& store = make_hosts_store(7);
    RecoveryScan scan;
    auto hosts = make_hosts(7);
    for (size_t i = 0; i < 3; ++i) {
        scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
        scan.copies.back().ost_id = hosts.osts()[i].id;
        scan.copies.back().meta.config.source.data = 5;
    }
    store.reconstruct(scan.copies);
    auto op = store.operation_start(make_id(), mirrors_of(scan.id, 7));
    auto plan = store.plan_create(make_id(), scan.id, 0, op.id, make_id());
    auto joint = store.membership(scan.id, 0, plan.joint);
    ASSERT_EQ(joint.slots.size(), 9u);
    unsigned source = 0, target = 0, missing = 0;
    for (size_t i = 0; i < joint.slots.size(); ++i) {
        const auto& votes = joint.membership.slots[i];
        source += votes.prev_voter;
        target += votes.voter;
        if (rawstd_uuid_is_nil(&joint.slots[i].ost_id)) {
            ++missing;
            EXPECT_TRUE(votes.prev_voter);
            EXPECT_FALSE(votes.voter);
        }
    }
    EXPECT_EQ(source, 5u);
    EXPECT_EQ(target, 7u);
    EXPECT_EQ(missing, 2u);
    auto settled = store.membership(scan.id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 7u);
    for (const auto& host : hosts.osts()) {
        EXPECT_EQ(
            std::count_if(
                settled.slots.begin(), settled.slots.end(),
                [&](const auto& slot) { return same(slot.ost_id, host.id); }
            ),
            1
        );
    }
    store.plan_abort(make_id(), plan.plan_id, 1);
    EXPECT_EQ(releases_of(store, plan).size(), 4u);
}

TEST_F(
    PlanTest,
    explicit_move_reserves_destination_before_replacing_missing_witness
) {
    auto& store = make_hosts_store(4);
    auto hosts = make_hosts(4);
    RecoveryScan scan;
    for (size_t i = 0; i < 2; ++i) {
        scan.add(true, false, RAWSTOR_OBJECT_PHASE_SETTLED);
        auto& copy = scan.copies.back();
        copy.ost_id = hosts.osts()[i].id;
        copy.meta.config.source.data = 2;
        copy.meta.config.source.witnesses = 1;
    }
    store.reconstruct(scan.copies);
    const auto& to = hosts.osts()[2].id;
    auto op = store.operation_start(
        make_id(),
        operation_on(scan.id, OperationType::migrate, 0, hosts.osts()[0].id, to)
    );
    auto plan = store.plan_create(make_id(), scan.id, 0, op.id, make_id());
    auto settled = store.membership(scan.id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 3u);
    EXPECT_TRUE(same(settled.slots[0].ost_id, hosts.osts()[1].id));
    EXPECT_TRUE(same(settled.slots[1].ost_id, to));
    EXPECT_TRUE(same(settled.slots[2].ost_id, hosts.osts()[3].id));
    EXPECT_EQ(settled.membership.slots[2].member_role, RAWSTOR_MEMBER_WITNESS);
}

// Moving the one copy of a chunk to another OST: the plan holds the four
// records of the change, in the order of the register decisions.
TEST_F(PlanTest, migrating_the_one_copy_records_the_change) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const ObjectLayout layout = store.open(id, RawstdUUID{});
    const RawstdUUID a = layout.chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );

    RawstdUUID owner = make_id();
    Plan plan = store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), owner);
    EXPECT_EQ(plan.state, PlanState::created);
    EXPECT_EQ(plan.generation, 1u);
    EXPECT_TRUE(same(plan.owner, owner));
    EXPECT_TRUE(same(plan.source, layout.memberships[0].revision));

    MembershipRecord add = store.membership(id, 0, plan.add);
    EXPECT_EQ(add.membership.phase, RAWSTOR_OBJECT_PHASE_ADD);
    EXPECT_TRUE(same(add.membership.plan_id, plan.plan_id));
    ASSERT_EQ(add.slots.size(), 2u);
    const RawstdUUID b = add.slots[1].ost_id;
    EXPECT_TRUE(same(add.slots[0].ost_id, a));
    EXPECT_FALSE(same(b, a));
    EXPECT_TRUE(add.membership.slots[0].voter);
    EXPECT_FALSE(add.membership.slots[1].voter);

    MembershipRecord joint = store.membership(id, 0, plan.joint);
    EXPECT_EQ(joint.membership.phase, RAWSTOR_OBJECT_PHASE_JOINT);
    ASSERT_EQ(joint.slots.size(), 2u);
    EXPECT_FALSE(joint.membership.slots[0].voter);
    EXPECT_TRUE(joint.membership.slots[0].prev_voter);
    EXPECT_TRUE(joint.membership.slots[1].voter);
    EXPECT_FALSE(joint.membership.slots[1].prev_voter);

    MembershipRecord settled = store.membership(id, 0, plan.settled);
    EXPECT_EQ(settled.membership.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    ASSERT_EQ(settled.slots.size(), 1u);
    EXPECT_TRUE(same(settled.slots[0].ost_id, b));
    EXPECT_TRUE(settled.membership.slots[0].voter);

    MembershipRecord abort = store.membership(id, 0, plan.abort);
    EXPECT_EQ(abort.membership.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    ASSERT_EQ(abort.slots.size(), 1u);
    EXPECT_TRUE(same(abort.slots[0].ost_id, a));

    // Nothing of it is published: ordinary opens see the chunk as it was.
    const ObjectLayout after = store.open(id, RawstdUUID{});
    EXPECT_TRUE(same(after.memberships[0].revision, plan.source));
    EXPECT_TRUE(same(after.chunks[0][0].ost_id, a));

    // The chunk's plan is this one.
    std::optional<Plan> found = store.chunk_plan(id, 0);
    ASSERT_TRUE(found);
    EXPECT_TRUE(same(found->plan_id, plan.plan_id));
}

// A chunk has one plan: asking again gets it back, not a second placement.
// One owner at a time: the run that made the plan gets it again, another is
// told to wait while the lease holds.
TEST_F(PlanTest, a_chunk_with_a_plan_answers_its_owner_with_it) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    RawstdUUID key = make_id();
    const RawstdUUID owner = make_id();
    Plan first = store.plan_create(key, id, 0, op_of(store, id), owner);
    Plan replay = store.plan_create(key, id, 0, op_of(store, id), owner);
    Plan again = store.plan_create(make_id(), id, 0, op_of(store, id), owner);
    EXPECT_TRUE(same(replay.plan_id, first.plan_id));
    EXPECT_TRUE(same(again.plan_id, first.plan_id));
    EXPECT_EQ(again.generation, first.generation);
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
        }),
        EBUSY
    );
}

// An operation whose lease lapsed passes to the run that asks, under its id:
// the earlier one ends nothing any more.
TEST_F(PlanTest, an_operation_whose_lease_lapsed_passes_to_the_caller) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const Operation ask = operation_on(id, OperationType::migrate, 0, a);
    store.operation_start(RawstdUUID{}, ask);

    const Operation next = operation_on(id, OperationType::migrate, 0, a);
    const Operation taken = store.operation_start(RawstdUUID{}, next);
    EXPECT_EQ(rawstd_uuid_cmp(&taken.id, &next.id), 0);
    EXPECT_EQ(
        errno_of([&] { store.operation_abort(RawstdUUID{}, id, ask.id); }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] { store.operation_finish(RawstdUUID{}, id, ask.id); }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(make_id(), id, 0, ask.id, make_id());
        }),
        ESTALE
    );
}

// The plans of an operation go to the run that takes it over: the earlier one
// does nothing with them any more, and holds no lease the new one would wait
// for.
TEST_F(PlanTest, a_takeover_fences_the_plans_of_the_operation) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    const RawstdUUID earlier = make_id();
    const Plan plan =
        store.plan_create(make_id(), id, 0, op_of(store, id), earlier);

    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    EXPECT_EQ(
        errno_of([&] { store.plan_renew(plan.plan_id, plan.generation); }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_publish(make_id(), plan.plan_id, plan.generation);
        }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_abort(make_id(), plan.plan_id, plan.generation);
        }),
        ESTALE
    );
    const Plan taken =
        store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
    EXPECT_EQ(rawstd_uuid_cmp(&taken.plan_id, &plan.plan_id), 0);
    EXPECT_GT(taken.generation, plan.generation);
}

// The lease of a resize holds nothing back: whoever asks for it shares it.
TEST_F(ObjectStoreTest, a_resize_is_shared_by_whoever_asks_for_it) {
    ObjectStore& store = make_store();
    RawstdUUID id = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );
    const Operation first =
        store.operation_start(make_id(), resize_of(id, 2 * chunk_size));
    const Operation second =
        store.operation_start(make_id(), resize_of(id, 2 * chunk_size));
    EXPECT_EQ(rawstd_uuid_cmp(&second.id, &first.id), 0);
}

// A lapsed lease hands the plan to the run that asks, under the next
// generation.
TEST_F(PlanTest, a_plan_whose_lease_lapsed_passes_to_the_caller) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    const Plan first =
        store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
    const RawstdUUID next = make_id();
    const Plan taken =
        store.plan_create(make_id(), id, 0, op_of(store, id), next);
    EXPECT_TRUE(same(taken.plan_id, first.plan_id));
    EXPECT_TRUE(same(taken.owner, next));
    EXPECT_EQ(taken.generation, first.generation + 1);
    EXPECT_EQ(
        errno_of([&] { store.plan_renew(first.plan_id, first.generation); }),
        ESTALE
    );
}

TEST_F(PlanTest, a_destination_the_operation_names_is_taken) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID to = other_than(4, a);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a, to)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    MembershipRecord settled = store.membership(id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 1u);
    EXPECT_TRUE(same(settled.slots[0].ost_id, to));
}

// A destination that is one of the chunk's own members cannot be taken.
TEST_F(PlanTest, a_destination_the_chunk_cannot_take_is_refused) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 2);
    const MembershipRecord source = store.membership(
        id, 0, store.open(id, RawstdUUID{}).memberships[0].revision
    );
    ASSERT_EQ(source.slots.size(), 3u);
    store.operation_start(
        RawstdUUID{}, operation_on(
                          id, OperationType::migrate, 0, source.slots[0].ost_id,
                          source.slots[1].ost_id
                      )
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        EINVAL
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));
}

// 1 -> 2 mirrors adds a copy and a witness; the kept one keeps its slot.
TEST_F(PlanTest, growing_to_an_even_width_adds_a_copy_and_a_witness) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());

    MembershipRecord settled = store.membership(id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 3u);
    EXPECT_TRUE(same(settled.slots[0].ost_id, a));
    EXPECT_EQ(settled.membership.slots[0].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(settled.membership.slots[1].member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(settled.membership.slots[2].member_role, RAWSTOR_MEMBER_WITNESS);

    // The add record names the new members as non-voters, the old voter
    // still the only one.
    MembershipRecord add = store.membership(id, 0, plan.add);
    ASSERT_EQ(add.slots.size(), 3u);
    EXPECT_TRUE(add.membership.slots[0].voter);
    EXPECT_FALSE(add.membership.slots[1].voter);
    EXPECT_FALSE(add.membership.slots[2].voter);

    // Three distinct OSTs.
    std::vector<RawstdUUID> osts = osts_of(settled);
    EXPECT_FALSE(same(osts[0], osts[1]));
    EXPECT_FALSE(same(osts[0], osts[2]));
    EXPECT_FALSE(same(osts[1], osts[2]));
}

// 2 -> 3 mirrors: the witness is replaced by a copy, and an OST that holds a
// member that leaves is not placed on.
TEST_F(PlanTest, growing_to_an_odd_width_replaces_the_witness) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 2);
    const MembershipRecord source = store.membership(
        id, 0, store.open(id, RawstdUUID{}).memberships[0].revision
    );
    ASSERT_EQ(source.slots.size(), 3u);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 3)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());

    MembershipRecord settled = store.membership(id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 3u);
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_EQ(settled.membership.slots[i].member_role, RAWSTOR_MEMBER_DATA);
    }
    EXPECT_TRUE(same(settled.slots[0].ost_id, source.slots[0].ost_id));
    EXPECT_TRUE(same(settled.slots[1].ost_id, source.slots[1].ost_id));
    EXPECT_FALSE(same(settled.slots[2].ost_id, source.slots[2].ost_id));

    // The joint record keeps the witness as a voter of the old set only.
    MembershipRecord joint = store.membership(id, 0, plan.joint);
    ASSERT_EQ(joint.slots.size(), 4u);
    EXPECT_EQ(joint.membership.slots[3].member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_FALSE(joint.membership.slots[3].voter);
    EXPECT_TRUE(joint.membership.slots[3].prev_voter);
}

// 2 -> 1 mirrors: the witness and the last placed copy leave; nothing is
// added.
TEST_F(PlanTest, shrinking_takes_away_the_witness_and_a_copy) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 2);
    const MembershipRecord source = store.membership(
        id, 0, store.open(id, RawstdUUID{}).memberships[0].revision
    );
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 1)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());

    MembershipRecord settled = store.membership(id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 1u);
    EXPECT_TRUE(same(settled.slots[0].ost_id, source.slots[0].ost_id));

    MembershipRecord joint = store.membership(id, 0, plan.joint);
    ASSERT_EQ(joint.slots.size(), 3u);
    EXPECT_TRUE(joint.membership.slots[0].voter);
    EXPECT_TRUE(joint.membership.slots[0].prev_voter);
    EXPECT_FALSE(joint.membership.slots[1].voter);
    EXPECT_TRUE(joint.membership.slots[1].prev_voter);
    EXPECT_FALSE(joint.membership.slots[2].voter);
}

// 3 -> 2 mirrors: a copy leaves and a witness takes its place, away from the
// OST that held it.
TEST_F(PlanTest, shrinking_to_an_even_width_adds_a_witness) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 3);
    const MembershipRecord source = store.membership(
        id, 0, store.open(id, RawstdUUID{}).memberships[0].revision
    );
    ASSERT_EQ(source.slots.size(), 3u);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    MembershipRecord settled = store.membership(id, 0, plan.settled);
    ASSERT_EQ(settled.slots.size(), 3u);
    EXPECT_EQ(settled.membership.slots[2].member_role, RAWSTOR_MEMBER_WITNESS);
    // The copy that left is the last one; the witness is on the OST no
    // member holds.
    EXPECT_TRUE(same(settled.slots[0].ost_id, source.slots[0].ost_id));
    EXPECT_TRUE(same(settled.slots[1].ost_id, source.slots[1].ost_id));
    for (const auto& slot : source.slots) {
        EXPECT_FALSE(same(settled.slots[2].ost_id, slot.ost_id));
    }
}

TEST_F(PlanTest, a_chunk_with_nothing_to_change_gets_no_plan) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 2);
    auto begin = [&] {
        return errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        });
    };
    // No operation, a different one, an object that is not there.
    EXPECT_EQ(begin(), ENOENT);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    EXPECT_EQ(begin(), ENODATA);
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(
                RawstdUUID{}, make_id(), 0, op_of(store, make_id()), make_id()
            );
        }),
        ENOENT
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(
                RawstdUUID{}, id, chunk_size, op_of(store, id), make_id()
            );
        }),
        ENOENT
    );

    // A migrate off an entry the chunk has no slot on.
    store.operation_abort(RawstdUUID{}, id, op_of(store, id));
    EXPECT_EQ(begin(), ECANCELED);
}

TEST_F(PlanTest, a_migrate_off_an_entry_the_chunk_is_not_on_changes_nothing) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID other = other_than(4, a);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, other)
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        ENODATA
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));
}

// A chunk tells its members apart by their location: an entry at the address of
// one of them is no destination, the leaving one's replacement included.
TEST_F(PlanTest, a_migrate_is_not_placed_at_the_address_of_a_member) {
    _store = std::make_unique<ObjectStore>(dir.db_uri(), Opts());
    Topology topology = make_hosts(3);
    Topology shared;
    for (TopologyOST ost : topology.osts()) {
        if (shared.osts().size() == 1) {
            ost.location = shared.osts()[0].location;
        }
        shared.add(ost);
    }
    register_all(*_store, shared);
    ObjectStore& store = *_store;

    // Every object on one of the two entries that share an address.
    for (int i = 0; i < 16; ++i) {
        RawstdUUID id = make_object(store, 1);
        const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
        if (same(a, shared.osts()[2].id)) {
            continue;
        }
        store.operation_start(
            RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
        );
        Plan plan =
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        const MembershipRecord settled = store.membership(id, 0, plan.settled);
        ASSERT_EQ(settled.slots.size(), 1u);
        EXPECT_TRUE(same(settled.slots[0].ost_id, shared.osts()[2].id));
    }
}

// A run that is repeated names the entry again: it stays in the topology,
// unavailable and holding nothing, until the operation that names it is done.
TEST_F(PlanTest, the_entry_of_an_unfinished_operation_stays_in_the_topology) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID other = other_than(4, a);
    const Operation ask = operation_on(id, OperationType::migrate, 0, other);
    store.operation_start(RawstdUUID{}, ask);

    const Topology hosts = make_hosts(4);
    for (const TopologyOST& ost : hosts.osts()) {
        if (same(ost.id, other)) {
            leave(store, ost);
        }
    }
    EXPECT_EQ(store.topology()->osts().size(), 4u);
}

// Two entries at one address: a repeated run means the one its operation has.
TEST_F(PlanTest, a_repeated_run_finds_the_entry_of_its_operation) {
    _store = std::make_unique<ObjectStore>(dir.db_uri(), Opts());
    const Topology hosts = make_hosts(3);
    Topology shared;
    for (TopologyOST ost : hosts.osts()) {
        if (shared.osts().size() == 1) {
            ost.location = shared.osts()[0].location;
        }
        shared.add(ost);
    }
    register_all(*_store, shared);
    ObjectStore& store = *_store;
    const std::string location = shared.osts()[0].location;
    const RawstdUUID second = shared.osts()[1].id;
    RawstdUUID id = make_object(store, 1);

    EXPECT_EQ(errno_of([&] { store.entry_at(location, id, true); }), EINVAL);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, second)
    );
    EXPECT_TRUE(same(store.entry_at(location, id, true), second));
    // Its destination was not named: an ambiguous one is refused all the same.
    EXPECT_EQ(errno_of([&] { store.entry_at(location, id, false); }), EINVAL);
}

// No OST left to place the change on: nothing is recorded.
TEST_F(PlanTest, an_unsatisfiable_placement_records_nothing) {
    ObjectStore& store = make_hosts_store(2);
    RawstdUUID id = make_object(store, 1);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        EINVAL
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));
}

TEST_F(PlanTest, the_chunks_of_an_object_have_plans_of_their_own) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1, 2);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    Plan first =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    EXPECT_FALSE(store.chunk_plan(id, chunk_size));
    Plan second = store.plan_create(
        RawstdUUID{}, id, chunk_size, op_of(store, id), make_id()
    );
    EXPECT_FALSE(same(first.plan_id, second.plan_id));
    EXPECT_EQ(second.offset, chunk_size);
    EXPECT_TRUE(same(store.chunk_plan(id, 0)->plan_id, first.plan_id));
}

// A lease that holds keeps the plan with its owner; one that ran out lets
// another take it over, with the next generation.
TEST_F(PlanTest, a_plan_is_taken_over_once_its_lease_ran_out) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    RawstdUUID first_owner = make_id();
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), first_owner);

    // The owner asking again is its own, at its own generation.
    Plan same_owner =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), first_owner);
    EXPECT_EQ(same_owner.generation, 1u);

    RawstdUUID second_owner = make_id();
    RawstdUUID key = make_id();
    Plan taken = store.plan_create(key, id, 0, op_of(store, id), second_owner);
    EXPECT_EQ(taken.generation, 2u);
    EXPECT_TRUE(same(taken.owner, second_owner));
    // A lost reply is answered again, not applied again.
    EXPECT_EQ(
        store.plan_create(key, id, 0, op_of(store, id), second_owner)
            .generation,
        2u
    );
    EXPECT_TRUE(same(store.chunk_plan(id, 0)->owner, second_owner));

    // The owner that lost it is refused.
    EXPECT_EQ(errno_of([&] { store.plan_renew(plan.plan_id, 1); }), ESTALE);
    EXPECT_EQ(store.plan_renew(plan.plan_id, 2), OperationState::running);
    EXPECT_EQ(errno_of([&] { store.plan_renew(make_id(), 1); }), ENOENT);
}

TEST_F(PlanTest, a_plan_that_has_its_lease_is_not_taken_over) {
    Opts opts;
    opts.plan_lease = 3600 * 1000;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    RawstdUUID owner = make_id();
    Plan plan = store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), owner);
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        EBUSY
    );
    EXPECT_EQ(store.plan_renew(plan.plan_id, 1), OperationState::running);
    store.operation_abort(RawstdUUID{}, id, op_of(store, id));
    // The renewal tells the executor the operation is being aborted.
    EXPECT_EQ(store.plan_renew(plan.plan_id, 1), OperationState::aborting);
    EXPECT_EQ(errno_of([&] { store.plan_renew(plan.plan_id, 2); }), ESTALE);
}

// Publishing a plan publishes its settled record; closing it retires the
// others.
TEST_F(PlanTest, a_plan_that_commits_publishes_its_settled_record) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    const uint64_t revision = store.open(id, RawstdUUID{}).descriptor.revision;
    const RawstdUUID b = store.membership(id, 0, plan.settled).slots[0].ost_id;

    // Nothing is released while the plan is in flight.
    EXPECT_TRUE(releases_of(store, plan).empty());

    RawstdUUID key = make_id();
    EXPECT_EQ(
        store.plan_publish(key, plan.plan_id, 1).state, PlanState::published
    );
    const ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_GT(layout.descriptor.revision, revision);
    EXPECT_TRUE(same(layout.memberships[0].revision, plan.settled));
    EXPECT_TRUE(same(layout.chunks[0][0].ost_id, b));
    // The records a writer on the joint membership follows are still there.
    EXPECT_EQ(
        store.membership(id, 0, plan.joint).membership.phase,
        RAWSTOR_OBJECT_PHASE_JOINT
    );

    // A lost reply, and a repeat, answer the same.
    EXPECT_EQ(
        store.plan_publish(key, plan.plan_id, 1).state, PlanState::published
    );
    EXPECT_EQ(
        store.plan_publish(make_id(), plan.plan_id, 1).state,
        PlanState::published
    );
    EXPECT_EQ(
        errno_of([&] { store.plan_publish(make_id(), plan.plan_id, 2); }),
        ESTALE
    );
    // The commit is decided: the plan cannot be aborted any more, and the
    // chunk is not free for another plan.
    EXPECT_EQ(
        errno_of([&] { store.plan_abort(make_id(), plan.plan_id, 1); }), EINVAL
    );
    EXPECT_TRUE(store.chunk_plan(id, 0));

    EXPECT_EQ(
        store.plan_close(make_id(), plan.plan_id, 1).state, PlanState::closed
    );
    EXPECT_EQ(
        store.plan_close(make_id(), plan.plan_id, 1).state, PlanState::closed
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));
    for (const RawstdUUID& retired :
         {plan.source, plan.add, plan.joint, plan.abort}) {
        EXPECT_EQ(errno_of([&] { store.membership(id, 0, retired); }), ESTALE);
    }
    EXPECT_TRUE(
        same(store.open(id, RawstdUUID{}).memberships[0].revision, plan.settled)
    );

    // The copy that left is what is released, until it is.
    std::vector<RawstdUUID> releases = releases_of(store, plan);
    ASSERT_EQ(releases.size(), 1u);
    EXPECT_TRUE(same(releases[0], a));
    store.plan_released(plan.plan_id, a);
    EXPECT_TRUE(releases_of(store, plan).empty());

    // The chunk has no plan any more: the operation, still running, finds
    // nothing left on the OST it moves from.
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        ENODATA
    );
}

// An abort puts the chunk back on its members, and what was added is what is
// released.
TEST_F(PlanTest, a_plan_that_aborts_keeps_the_members_it_had) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    const RawstdUUID b = store.membership(id, 0, plan.settled).slots[0].ost_id;

    EXPECT_EQ(
        errno_of([&] { store.plan_close(make_id(), plan.plan_id, 1); }), EINVAL
    );
    EXPECT_EQ(
        errno_of([&] { store.plan_abort(make_id(), plan.plan_id, 2); }), ESTALE
    );
    RawstdUUID key = make_id();
    EXPECT_EQ(store.plan_abort(key, plan.plan_id, 1).state, PlanState::aborted);
    EXPECT_EQ(store.plan_abort(key, plan.plan_id, 1).state, PlanState::aborted);
    EXPECT_EQ(
        errno_of([&] { store.plan_publish(make_id(), plan.plan_id, 1); }),
        EINVAL
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));

    const ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_TRUE(same(layout.memberships[0].revision, plan.abort));
    EXPECT_TRUE(same(layout.chunks[0][0].ost_id, a));
    for (const RawstdUUID& retired :
         {plan.source, plan.add, plan.joint, plan.settled}) {
        EXPECT_EQ(errno_of([&] { store.membership(id, 0, retired); }), ESTALE);
    }

    std::vector<RawstdUUID> releases = releases_of(store, plan);
    ASSERT_EQ(releases.size(), 1u);
    EXPECT_TRUE(same(releases[0], b));
}

// While a chunk is being changed no version is committed and the object is
// not removed, and it is not resized while it has an operation at all.
TEST_F(PlanTest, an_object_being_changed_is_kept_as_it_is) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const Operation operation = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    auto grow = [&] {
        return errno_of([&] { resize(store, id, 2 * chunk_size); });
    };
    EXPECT_EQ(grow(), EBUSY);
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    EXPECT_EQ(
        errno_of([&] { create_version(store, id, make_id(), {}); }), EBUSY
    );
    EXPECT_EQ(errno_of([&] { store.remove(RawstdUUID{}, id); }), EBUSY);
    EXPECT_EQ(
        errno_of([&] {
            store.operation_finish(RawstdUUID{}, id, operation.id);
        }),
        EBUSY
    );

    store.operation_abort(RawstdUUID{}, id, op_of(store, id));
    store.plan_abort(make_id(), plan.plan_id, 1);
    EXPECT_EQ(grow(), EBUSY);
    EXPECT_EQ(
        store.operation_finish(RawstdUUID{}, id, operation.id).state,
        OperationState::done
    );
    // What was aborted leaves the width as it was.
    EXPECT_EQ(store.open(id, RawstdUUID{}).descriptor.policy.width, 1u);
    resize(store, id, 2 * chunk_size);
    store.remove(RawstdUUID{}, id);
}

// A change of the number of mirrors gives the object its width once every
// chunk has it.
TEST_F(PlanTest, finishing_a_change_of_mirrors_sets_the_width) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1, 2);
    const Operation operation = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    auto finish = [&](const RawstdUUID& operation_id) {
        return errno_of([&] {
            store.operation_finish(RawstdUUID{}, id, operation_id);
        });
    };
    auto change = [&](uint64_t offset) {
        Plan plan = store.plan_create(
            RawstdUUID{}, id, offset, op_of(store, id), make_id()
        );
        store.plan_publish(make_id(), plan.plan_id, 1);
        store.plan_close(make_id(), plan.plan_id, 1);
    };
    change(0);
    EXPECT_EQ(finish(operation.id), EINVAL);
    change(chunk_size);
    EXPECT_EQ(finish(make_id()), ESTALE);
    EXPECT_EQ(store.open(id, RawstdUUID{}).descriptor.policy.width, 1u);
    const uint64_t revision = store.open(id, RawstdUUID{}).descriptor.revision;

    RawstdUUID key = make_id();
    EXPECT_EQ(
        store.operation_finish(key, id, operation.id).state,
        OperationState::done
    );
    EXPECT_EQ(
        store.operation_finish(key, id, operation.id).state,
        OperationState::done
    );
    ObjectLayout layout = store.open(id, RawstdUUID{});
    EXPECT_EQ(layout.descriptor.policy.width, 2u);
    EXPECT_GT(layout.descriptor.revision, revision);

    resize(store, id, 3 * chunk_size);
    EXPECT_EQ(store.open(id, RawstdUUID{}).chunks[2].size(), 3u);
}

// A version moves with its chunk: its copy is recorded on the added member
// before the change is published, which drops the one that leaves.
TEST_F(PlanTest, a_version_is_published_on_the_member_added) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID version_id = make_id();
    create_version(store, id, version_id, {copy_of(store, id, 0, a)});
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    const Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    const RawstdUUID b = store.membership(id, 0, plan.settled).slots[0].ost_id;

    // Not read from the new member before the plan publishes it.
    EXPECT_EQ(
        rawstd_uuid_cmp(&store.open(id, version_id).chunks[0][0].ost_id, &a), 0
    );

    store.plan_publish(make_id(), plan.plan_id, 1);
    const ObjectLayout version = store.open(id, version_id);
    ASSERT_EQ(version.chunks[0].size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&version.chunks[0][0].ost_id, &b), 0);
    EXPECT_EQ(version.chunks[0][0].slot_index, 0);
}

// With no member added there is nowhere to copy to: the last copy of a
// version does not leave.
TEST_F(PlanTest, the_last_copy_of_a_version_is_not_dropped_by_a_shrink) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 2);
    // Of equal members the one placed last leaves first.
    const RawstdUUID last = store.open(id, RawstdUUID{}).chunks[0][1].ost_id;
    create_version(store, id, make_id(), {copy_of(store, id, 0, last)});
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 1)
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        ETXTBSY
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));
}

// A copy that is still to be released keeps its OST out of the chunk, and
// is known after the object is gone.
TEST_F(PlanTest, a_pending_release_outlives_the_plan_and_object) {
    ObjectStore& store = make_hosts_store(2);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID b = other_than(2, a);
    const Operation move = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    Plan aborted =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    store.plan_abort(make_id(), aborted.plan_id, 1);
    auto begin = [&] {
        return errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        });
    };
    // B still has the aborted plan's copy: there is no place to move to.
    EXPECT_EQ(begin(), EINVAL);
    store.operation_finish(RawstdUUID{}, id, move.id);
    const Operation named = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a, b)
    );
    EXPECT_EQ(begin(), EINVAL);

    // The OST stays in the topology while there is something to release.
    leave(store, make_hosts(2).select({b}).osts().front());
    EXPECT_EQ(store.topology()->osts().size(), 2u);

    store.operation_finish(RawstdUUID{}, id, named.id);
    store.remove(RawstdUUID{}, id);
    std::vector<RawstdUUID> releases = releases_of(store, aborted);
    ASSERT_EQ(releases.size(), 1u);
    EXPECT_TRUE(same(releases[0], b));

    // The id is not taken again while its copy is there.
    auto create = [&] {
        return errno_of([&] {
            store.create(
                RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size,
                make_policy(1)
            );
        });
    };
    EXPECT_EQ(create(), EEXIST);
    store.plan_released(aborted.plan_id, b);
    EXPECT_EQ(create(), 0);
}

// The records of a plan in flight name its new members, so their OSTs stay
// in the topology.
TEST_F(PlanTest, an_ost_a_plan_places_on_stays_in_the_topology) {
    ObjectStore& store = make_hosts_store(2);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID b = other_than(2, a);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    leave(store, make_hosts(2).select({b}).osts().front());
    EXPECT_EQ(store.topology()->osts().size(), 2u);
}

// The run that holds the operation is answered, whatever became of its
// destination.
TEST_F(PlanTest, an_operation_is_answered_after_its_destination_is_gone) {
    ObjectStore& store = make_hosts_store(2);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID b = other_than(2, a);
    const Operation ask = operation_on(id, OperationType::migrate, 0, a, b);
    const Operation move = store.operation_start(RawstdUUID{}, ask);
    leave(store, make_hosts(2).select({b}).osts().front());
    // Unavailable, it stays for as long as the operation names it.
    EXPECT_EQ(store.topology()->osts().size(), 2u);
    EXPECT_TRUE(same(store.operation_start(RawstdUUID{}, ask).id, move.id));
}

// A retry answers for what it asked about, and only while the asker may
// still act on the answer.
TEST_F(PlanTest, a_retry_does_not_answer_with_what_came_after) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    const RawstdUUID first = make_id();
    const RawstdUUID begin_key = make_id();
    Plan plan = store.plan_create(begin_key, id, 0, op_of(store, id), first);

    store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(begin_key, id, 0, op_of(store, id), first);
        }),
        ESTALE
    );

    const RawstdUUID publish_key = make_id();
    store.plan_publish(publish_key, plan.plan_id, 2);
    store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
    EXPECT_EQ(
        errno_of([&] { store.plan_publish(publish_key, plan.plan_id, 2); }),
        ESTALE
    );
    store.plan_close(make_id(), plan.plan_id, 3);

    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(begin_key, id, 0, op_of(store, id), first);
        }),
        ESTALE
    );
}

// The executor that takes over an aborted operation gets the plans to abort,
// and no new one.
TEST_F(PlanTest, an_aborting_operation_answers_with_the_plan_of_a_chunk) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1, 2);
    const Operation grow = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    const RawstdUUID owner = make_id();
    const Plan plan = store.plan_create(RawstdUUID{}, id, 0, grow.id, owner);
    store.operation_abort(make_id(), id, grow.id);

    const Plan found = store.plan_create(make_id(), id, 0, grow.id, owner);
    EXPECT_TRUE(same(found.plan_id, plan.plan_id));
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(make_id(), id, chunk_size, grow.id, make_id());
        }),
        ECANCELED
    );
}

TEST_F(PlanTest, a_resize_takes_no_plan) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const Operation operation =
        store.operation_start(make_id(), resize_of(id, 2 * chunk_size));
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(make_id(), id, 0, operation.id, make_id());
        }),
        EINVAL
    );
}

// A release is of a copy an ended plan leaves: one acknowledged earlier, or for
// the other side of the change, hides nothing.
TEST_F(PlanTest, only_a_copy_an_ended_plan_leaves_is_released) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const Operation move = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    const Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, move.id, make_id());
    const RawstdUUID b = store.membership(id, 0, plan.settled).slots[0].ost_id;
    EXPECT_EQ(errno_of([&] { store.plan_released(plan.plan_id, a); }), EINVAL);
    EXPECT_EQ(errno_of([&] { store.plan_released(plan.plan_id, b); }), EINVAL);

    store.plan_publish(make_id(), plan.plan_id, 1);
    store.plan_close(make_id(), plan.plan_id, 1);
    store.plan_released(plan.plan_id, b);
    const std::vector<RawstdUUID> releases = releases_of(store, plan);
    ASSERT_EQ(releases.size(), 1u);
    EXPECT_TRUE(same(releases[0], a));
}

// An ended plan goes a day after it ended, unless it still has a copy to be
// released; until then a repeated request is answered with it, keys or not.
TEST_F(PlanTest, an_old_ended_plan_with_nothing_left_is_dropped) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const Operation move = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    const RawstdUUID key = make_id();
    const RawstdUUID owner = make_id();
    const Plan plan = store.plan_create(key, id, 0, move.id, owner);
    store.plan_publish(RawstdUUID{}, plan.plan_id, 1);
    store.plan_close(RawstdUUID{}, plan.plan_id, 1);
    // A plan made anew is what drops the old ones.
    auto create_another = [&] {
        RawstdUUID other = make_object(store, 1);
        const Operation grow = store.operation_start(
            RawstdUUID{}, operation_on(other, OperationType::mirrors, 2)
        );
        store.plan_create(RawstdUUID{}, other, 0, grow.id, make_id());
    };

    create_another();
    EXPECT_EQ(
        store.plan_create(key, id, 0, move.id, owner).state, PlanState::closed
    );

    age_ended_plans();
    create_another();
    EXPECT_TRUE(store.find_plan(plan.plan_id));

    store.plan_released(plan.plan_id, a);
    // A repeat reported long after the end is remembered like any request.
    const RawstdUUID late = make_id();
    store.plan_close(late, plan.plan_id, 1);
    create_another();
    EXPECT_EQ(store.plan_close(late, plan.plan_id, 1).state, PlanState::closed);
    forget_requests();
    create_another();
    EXPECT_FALSE(store.find_plan(plan.plan_id));
    EXPECT_EQ(errno_of([&] { store.plan_released(plan.plan_id, a); }), ENOENT);
}

// A copy taken on a member that a plan has taken out since is not registered.
TEST_F(PlanTest, a_version_is_not_registered_on_a_member_that_left) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const Operation move = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    Plan plan = store.plan_create(RawstdUUID{}, id, 0, move.id, make_id());
    const RawstdUUID b = store.membership(id, 0, plan.settled).slots[0].ost_id;
    store.plan_publish(make_id(), plan.plan_id, 1);
    store.plan_close(make_id(), plan.plan_id, 1);

    auto commit = [&](const RawstdUUID& member) {
        return errno_of([&] {
            create_version(
                store, id, make_id(), {copy_of(store, id, 0, member)}
            );
        });
    };
    EXPECT_EQ(commit(a), ESTALE);
    EXPECT_EQ(commit(b), 0);
}

// A copy is of the membership it was taken under, even on a member that has
// not left: one that left and came back would not hold it any more.
TEST_F(PlanTest, a_copy_of_a_replaced_membership_is_not_registered) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const VersionMember before = copy_of(store, id, 0, a);
    const Operation grow = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    const Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, grow.id, make_id());
    store.plan_publish(make_id(), plan.plan_id, 1);
    store.plan_close(make_id(), plan.plan_id, 1);

    EXPECT_EQ(
        errno_of([&] { create_version(store, id, make_id(), {before}); }),
        ESTALE
    );
    create_version(store, id, make_id(), {copy_of(store, id, 0, a)});
}

// The removal of an object takes its versions first: refused at the first one,
// nothing is destroyed.
TEST_F(PlanTest, a_version_is_not_removed_while_a_plan_is_in_flight) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const RawstdUUID version = make_id();
    create_version(store, id, version, {copy_of(store, id, 0, a)});
    const Operation grow = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    Plan plan = store.plan_create(RawstdUUID{}, id, 0, grow.id, make_id());
    EXPECT_EQ(
        errno_of([&] { store.remove_version(RawstdUUID{}, id, version); }),
        EBUSY
    );
    store.plan_abort(make_id(), plan.plan_id, 1);
    store.remove_version(RawstdUUID{}, id, version);
}

// An executor works for one operation: what it asks is refused once the
// object has another.
TEST_F(PlanTest, a_replaced_operation_answers_no_one) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID key = make_id();
    const Operation ask = operation_on(id, OperationType::mirrors, 1);
    const Operation first = store.operation_start(key, ask);
    EXPECT_TRUE(same(store.operation_start(key, ask).id, first.id));
    store.operation_finish(RawstdUUID{}, id, first.id);
    // A begin that joins nothing but was answered for the first operation.
    const Operation move = store.operation_start(
        RawstdUUID{}, operation_on(
                          id, OperationType::migrate, 0,
                          store.open(id, RawstdUUID{}).chunks[0][0].ost_id
                      )
    );
    const RawstdUUID begin_key = make_id();
    Plan plan = store.plan_create(begin_key, id, 0, move.id, make_id());
    store.plan_abort(make_id(), plan.plan_id, 1);
    store.operation_finish(RawstdUUID{}, id, move.id);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );

    EXPECT_EQ(errno_of([&] { store.operation_start(key, ask); }), ESTALE);
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(begin_key, id, 0, move.id, make_id());
        }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] { store.operation_abort(RawstdUUID{}, id, first.id); }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, first.id, make_id());
        }),
        ESTALE
    );
    EXPECT_EQ(store.operation(id)->state, OperationState::running);
}

// A begin answered under one generation does not hand out a later one, neither
// to the one that made the plan nor to the one that took it over.
TEST_F(PlanTest, a_begin_of_an_earlier_generation_is_not_repeated) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    RawstdUUID id = make_object(store, 1);
    const Operation grow = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    const RawstdUUID first = make_id();
    const RawstdUUID second = make_id();
    const RawstdUUID made = make_id();
    const RawstdUUID found = make_id();
    const Plan plan = store.plan_create(made, id, 0, grow.id, first);
    // The lease lapsed at once: the second run takes the plan over.
    EXPECT_EQ(store.plan_create(found, id, 0, grow.id, second).generation, 2u);

    store.plan_create(make_id(), id, 0, grow.id, first);
    EXPECT_EQ(
        errno_of([&] { store.plan_create(made, id, 0, grow.id, first); }),
        ESTALE
    );
    EXPECT_EQ(
        errno_of([&] { store.plan_create(found, id, 0, grow.id, second); }),
        ESTALE
    );

    // Under its own generation the reply is repeated after the plan ended.
    const RawstdUUID again = make_id();
    EXPECT_EQ(store.plan_create(again, id, 0, grow.id, first).generation, 3u);
    store.plan_publish(make_id(), plan.plan_id, 3);
    store.plan_close(make_id(), plan.plan_id, 3);
    const Plan ended = store.plan_create(again, id, 0, grow.id, first);
    EXPECT_TRUE(same(ended.plan_id, plan.plan_id));
    EXPECT_EQ(ended.state, PlanState::closed);
}

// Reconstruct knows nothing of a plan of the database it replaces.
TEST_F(PlanTest, reconstruct_drops_the_plans) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    const Operation grow = store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 2)
    );
    Plan plan = store.plan_create(RawstdUUID{}, id, 0, grow.id, make_id());
    store.reconstruct({ScanRecord{a, id, 0, make_meta(chunk_size, 1)}});

    EXPECT_FALSE(store.chunk_plan(id, 0));
    EXPECT_EQ(
        errno_of([&] { store.plan_abort(make_id(), plan.plan_id, 1); }), ENOENT
    );
    EXPECT_EQ(store.open(id, RawstdUUID{}).chunks[0].size(), 1u);
}

// The add and joint records hold both memberships, and a record has at most
// RAWSTOR_OBJECT_MAX_WIDTH members.
TEST_F(PlanTest, a_change_too_wide_to_record_is_refused) {
    ObjectStore& store = make_hosts_store(256);
    RawstdUUID id = make_object(store, 254);
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::mirrors, 255)
    );
    EXPECT_EQ(
        errno_of([&] {
            store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
        }),
        EINVAL
    );
    EXPECT_FALSE(store.chunk_plan(id, 0));
}

// What a plan keeps for its change does not count as the chunk's members.
TEST_F(PlanTest, the_records_of_a_plan_are_not_members_of_the_object) {
    ObjectStore& store = make_hosts_store(4);
    RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    Plan plan =
        store.plan_create(RawstdUUID{}, id, 0, op_of(store, id), make_id());
    const RawstdUUID b = store.membership(id, 0, plan.settled).slots[0].ost_id;
    EXPECT_EQ(store.members_on(a).size(), 1u);
    EXPECT_TRUE(store.members_on(b).empty());
    store.plan_publish(make_id(), plan.plan_id, 1);
    EXPECT_EQ(store.members_on(b).size(), 1u);
    EXPECT_TRUE(store.members_on(a).empty());
}

// An operation makes chunk copies for the owner the object has, and a transfer
// writes only the published ones.
TEST_F(ObjectStoreTest, an_object_is_not_transferred_while_it_is_changed) {
    ObjectStore& store = make_store();
    const RawstdUUID id = make_id();
    const RawstdUUID other = make_id();
    store.create(
        RawstdUUID{}, RawstdUUID{}, id, chunk_size, chunk_size, make_policy(1)
    );

    const Operation started =
        store.operation_start(make_id(), mirrors_of(id, 2));
    EXPECT_EQ(
        errno_of([&] { store.transfer(RawstdUUID{}, id, other); }), EBUSY
    );
    store.operation_abort(make_id(), id, started.id);
    EXPECT_EQ(
        errno_of([&] { store.transfer(RawstdUUID{}, id, other); }), EBUSY
    );
    store.operation_finish(make_id(), id, started.id);
    const RawstdUUID owner = store.transfer(RawstdUUID{}, id, other);
    EXPECT_EQ(rawstd_uuid_cmp(&owner, &other), 0);
}

// A lease of 0 lapses at once, and the MDS that just started holds nothing
// back.
TEST_F(PlanTest, an_abandoned_operation_is_finished_once_it_has_no_plan) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    const RawstdUUID id = make_object(store, 1);
    const RawstdUUID a = store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
    store.operation_start(
        RawstdUUID{}, operation_on(id, OperationType::migrate, 0, a)
    );
    const Plan plan =
        store.plan_create(make_id(), id, 0, op_of(store, id), make_id());

    // A plan in flight is not the MDS's to end.
    store.clean_up();
    EXPECT_EQ(store.operation(id)->state, OperationState::running);
    EXPECT_TRUE(store.chunk_plan(id, 0));

    store.plan_abort(make_id(), plan.plan_id, 1);
    store.clean_up();
    EXPECT_EQ(store.operation(id)->state, OperationState::done);
}

// Of two plans the MDS takes, one it lets go of and one it ends afterwards: the
// operation is left to a run at once.
TEST_F(PlanTest, an_operation_with_no_plan_worked_on_is_let_go_of) {
    Opts opts;
    opts.plan_lease = 200;
    ObjectStore& store = make_hosts_store(4, opts);
    const RawstdUUID id = make_object(store, 1, 2);
    const Operation started =
        store.operation_start(RawstdUUID{}, mirrors_of(id, 2));
    const Plan left =
        store.plan_create(make_id(), id, 0, started.id, make_id());
    const Plan ended =
        store.plan_create(make_id(), id, chunk_size, started.id, make_id());

    std::this_thread::sleep_for(std::chrono::milliseconds(450));
    const RawstdUUID ender = make_id();
    const std::optional<Plan> first = store.take_plan(left.plan_id, ender);
    const std::optional<Plan> second = store.take_plan(ended.plan_id, ender);
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);

    store.leave_plan(*first, ender);
    EXPECT_EQ(
        errno_of([&] { store.operation_start(make_id(), mirrors_of(id, 2)); }),
        EAGAIN
    );
    store.plan_abort(make_id(), second->plan_id, second->generation);
    store.finish_taken(id, ender);
    EXPECT_EQ(
        store.operation_start(make_id(), mirrors_of(id, 2)).state,
        OperationState::running
    );
}

TEST_F(PlanTest, an_operation_is_abandoned_a_lease_after_its_own_lapsed) {
    Opts opts;
    opts.plan_lease = 200;
    ObjectStore& store = make_hosts_store(4, opts);
    const RawstdUUID id = make_object(store, 1);
    store.operation_start(RawstdUUID{}, mirrors_of(id, 2));

    std::this_thread::sleep_for(std::chrono::milliseconds(250));
    store.clean_up();
    EXPECT_EQ(store.operation(id)->state, OperationState::running);

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    store.clean_up();
    EXPECT_EQ(store.operation(id)->state, OperationState::done);
    // Not every chunk has the width: new ones do not take it.
    resize(store, id, 2 * chunk_size);
    EXPECT_EQ(store.open(id, RawstdUUID{}).chunks[1].size(), 1u);
}

TEST_F(PlanTest, an_abandoned_change_of_mirrors_that_is_complete_keeps_it) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    const RawstdUUID id = make_object(store, 1);
    store.operation_start(RawstdUUID{}, mirrors_of(id, 2));
    const Plan plan =
        store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
    store.plan_publish(make_id(), plan.plan_id, 1);
    store.plan_close(make_id(), plan.plan_id, 1);

    store.clean_up();
    EXPECT_EQ(store.operation(id)->state, OperationState::done);
    // Two copies and the witness.
    resize(store, id, 2 * chunk_size);
    EXPECT_EQ(store.open(id, RawstdUUID{}).chunks[1].size(), 3u);
}

TEST_F(PlanTest, a_resize_is_never_taken_for_abandoned) {
    Opts opts;
    opts.plan_lease = 0;
    ObjectStore& store = make_hosts_store(4, opts);
    const RawstdUUID id = make_object(store, 1);
    store.operation_start(RawstdUUID{}, resize_of(id, 2 * chunk_size));

    store.clean_up();
    EXPECT_EQ(store.operation(id)->state, OperationState::running);
}

TEST_F(PlanTest, an_ost_is_told_of_its_own_releases) {
    ObjectStore& store = make_hosts_store(4);
    std::vector<Plan> plans;
    std::vector<RawstdUUID> added;
    const RawstdUUID first = make_object(store, 1);
    const RawstdUUID a = store.open(first, RawstdUUID{}).chunks[0][0].ost_id;
    // Two chunks move off `a`.
    for (const RawstdUUID& id : {first, make_object(store, 1)}) {
        const RawstdUUID from =
            store.open(id, RawstdUUID{}).chunks[0][0].ost_id;
        store.operation_start(
            RawstdUUID{}, operation_on(id, OperationType::migrate, 0, from)
        );
        const Plan plan =
            store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
        // Nothing is owed while the plan is in flight.
        EXPECT_TRUE(store.ost_releases(from, plan.plan_id, true, 10).empty());
        store.plan_publish(make_id(), plan.plan_id, 1);
        store.plan_close(make_id(), plan.plan_id, 1);
        plans.push_back(plan);
        added.push_back(from);
    }

    size_t owed = 0;
    const Topology hosts = make_hosts(4);
    for (const TopologyOST& ost : hosts.osts()) {
        RawstdUUID after{};
        // A page at a time, in the order of the plans' ids.
        for (;;) {
            const auto page = store.ost_releases(ost.id, after, false, 1);
            if (page.empty()) {
                break;
            }
            ++owed;
            after = page[0].plan_id;
            EXPECT_EQ(store.ost_releases(ost.id, after, true, 10).size(), 1u);
        }
    }
    EXPECT_EQ(owed, 2u);

    EXPECT_FALSE(store.ost_releases(a, plans[0].plan_id, true, 10).empty());
    store.plan_released(plans[0].plan_id, a);
    EXPECT_TRUE(store.ost_releases(a, plans[0].plan_id, true, 10).empty());
}

TEST_F(PlanTest, the_mds_releases_the_copies_left_on_its_own_witness) {
    ObjectStore& store = make_hosts_store(2);
    TopologyOST mds = make_ost("00000000-0000-7000-8000-000000000099", "mds");
    mds.roles = {rawstor::mdsserver::Role::Witness};
    store.set_local_witness(mds);
    const RawstdUUID id = make_object(store, 2);
    RawstorObjectSpec spec{};
    spec.size = chunk_size;
    spec.width = 2;
    spec.chunk_size = chunk_size;
    store.create_witness(RawstdUUID{}, id, 0, spec);

    store.operation_start(RawstdUUID{}, mirrors_of(id, 1));
    const Plan plan =
        store.plan_create(make_id(), id, 0, op_of(store, id), make_id());
    store.plan_publish(make_id(), plan.plan_id, 1);
    store.plan_close(make_id(), plan.plan_id, 1);
    ASSERT_EQ(store.ost_releases(mds.id, plan.plan_id, true, 10).size(), 1u);

    store.clean_up();
    EXPECT_TRUE(store.ost_releases(mds.id, plan.plan_id, true, 10).empty());
    EXPECT_EQ(errno_of([&] { store.witness_meta(id, 0); }), ENOENT);
    // The copy of the member that left is its OST's to release.
    EXPECT_EQ(releases_of(store, plan).size(), 1u);
}

TEST_F(ObjectStoreTest, postgres_advisory_lock_alive_checks_pg_locks) {
#ifndef RAWSTOR_WITH_LIBPQ
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#else
    const char* pg_uri = getenv("RAWSTOR_MDS_TEST_PG_URI");
    if (pg_uri == nullptr || pg_uri[0] == '\0') {
        GTEST_SKIP() << "PostgreSQL backend not configured";
    }
    const RawstdUUID run_uuid = make_id();
    int64_t test_key = 0;
    memcpy(&test_key, run_uuid.bytes, sizeof(test_key));
    auto db1 = rawstor::mdsserver::db::Database::open(pg_uri);
    auto db2 = rawstor::mdsserver::db::Database::open(pg_uri);
    ASSERT_TRUE(db1->try_advisory_lock(test_key));
    EXPECT_TRUE(db1->alive());
    EXPECT_FALSE(db2->try_advisory_lock(test_key));

    // Explicitly releasing the advisory lock must cause alive() to return false
    // even while the TCP connection stays open.
    auto unlock = db1->prepare("SELECT pg_advisory_unlock(?);");
    unlock->bind_int64(1, static_cast<uint64_t>(test_key));
    ASSERT_TRUE(unlock->step());
    EXPECT_FALSE(db1->alive());
    EXPECT_TRUE(db2->try_advisory_lock(test_key));
    EXPECT_TRUE(db2->alive());
#endif
}

TEST_F(ObjectStoreTest, postgres_commit_rejects_aborted_transaction) {
#ifndef RAWSTOR_WITH_LIBPQ
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#else
    if (!dir.is_postgres()) {
        GTEST_SKIP() << "PostgreSQL backend not configured";
    }
    auto db = rawstor::mdsserver::db::Database::open(dir.db_uri());
    db->init_schema();
    db->begin(rawstor::mdsserver::db::TransactionMode::write);
    try {
        db->exec("SELECT * FROM nonexistent_table_for_abort_test;");
        FAIL() << "expected EIO";
    } catch (const std::system_error&) {
    }
    try {
        db->commit();
        FAIL() << "expected commit() to fail on aborted transaction";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }
#endif
}

TEST_F(ObjectStoreTest, list_locations_unlimited_works_on_all_backends) {
    ObjectStore& store = make_store();
    const Topology hosts = make_hosts(3);
    for (const TopologyOST& ost : hosts.osts()) {
        store.register_ost(registration_of(ost));
    }
    RawstdUUID token{};
    const std::vector<TopologyOST> all = store.list_locations(token, 0);
    EXPECT_EQ(all.size(), 3u);
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));
}

TEST_F(ObjectStoreTest, database_validate_rejects_malformed_postgres_uri) {
#ifdef RAWSTOR_WITH_LIBPQ
    try {
        rawstor::mdsserver::db::Database::validate(
            "postgres://host:notaport/db"
        );
        FAIL() << "expected EINVAL";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
#else
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#endif
}

TEST_F(ObjectStoreTest, database_validate_rejects_password_in_postgres_uri) {
#ifdef RAWSTOR_WITH_LIBPQ
    const std::vector<std::string> bad_uris = {
        "postgres://user:secret@localhost/mds",
        "postgresql://user:secret@localhost:5432/mds",
        "postgres://user@localhost/mds?password=secret",
        "postgres://user@localhost/mds?sslpassword=keypass",
    };
    for (const std::string& uri : bad_uris) {
        EXPECT_EQ(
            errno_of([&] { rawstor::mdsserver::db::Database::validate(uri); }),
            EINVAL
        );
        EXPECT_EQ(
            errno_of([&] { rawstor::mdsserver::db::Database::open(uri); }),
            EINVAL
        );
    }
#else
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#endif
}

TEST_F(ObjectStoreTest, postgres_tls_policy_enforces_verified_tls_for_remote) {
#ifdef RAWSTOR_WITH_LIBPQ
    using rawstor::mdsserver::db::Database;
    using rawstor::mdsserver::db::PostgresDatabase;

    struct ScopedEnvClear {
        const char* names[4] = {
            "PGHOST", "PGHOSTADDR", "PGSERVICE", "PGSSLMODE"
        };
        std::optional<std::string> saved[4];
        ScopedEnvClear() {
            for (size_t i = 0; i < 4; ++i) {
                if (const char* v = std::getenv(names[i]); v != nullptr) {
                    saved[i] = v;
                }
                unsetenv(names[i]);
            }
        }
        ~ScopedEnvClear() {
            for (size_t i = 0; i < 4; ++i) {
                if (saved[i].has_value()) {
                    setenv(names[i], saved[i]->c_str(), 1);
                } else {
                    unsetenv(names[i]);
                }
            }
        }
    } env_guard;

    // Remote hosts without explicit sslmode default to sslmode=verify-full.
    EXPECT_NO_THROW(Database::validate("postgres://db.example.com/mds"));
    const std::string remote_ci =
        PostgresDatabase::prepare_conninfo("postgres://db.example.com/mds");
    EXPECT_NE(remote_ci.find("sslmode=verify-full"), std::string::npos);

    // Explicit verify-full is accepted on remote hosts.
    EXPECT_NO_THROW(
        Database::validate("postgres://db.example.com/mds?sslmode=verify-full")
    );

    // Downgrading remote TLS (including via hostaddr or multi-host) is
    // rejected.
    const std::vector<std::string> rejected_uris = {
        "postgres://db.example.com/mds?sslmode=disable",
        "postgres://db.example.com/mds?sslmode=allow",
        "postgres://db.example.com/mds?sslmode=prefer",
        "postgres://db.example.com/mds?sslmode=require",
        "postgres://db.example.com/mds?sslmode=verify-ca",
        "postgres://localhost/mds?hostaddr=10.0.0.5&sslmode=disable",
        "postgres://localhost,db.example.com/mds?sslmode=disable",
        "postgres://localhost/mds?sslmode=prefer",
        "postgres://localhost/mds?sslmode=require",
    };
    for (const std::string& uri : rejected_uris) {
        EXPECT_EQ(errno_of([&] { Database::validate(uri); }), EINVAL) << uri;
        EXPECT_EQ(errno_of([&] { Database::open(uri); }), EINVAL) << uri;
    }

    // Trusted local deployments: Unix sockets work without sslmode, and
    // loopback TCP defaults to verify-full unless explicitly opted into
    // sslmode=disable.
    const std::string sock_ci = PostgresDatabase::prepare_conninfo(
        "postgresql://postgres@/postgres?host=/tmp/pgsock"
    );
    EXPECT_EQ(sock_ci.find("sslmode="), std::string::npos);

    const std::string local_default_ci =
        PostgresDatabase::prepare_conninfo("postgres://localhost/mds");
    EXPECT_NE(local_default_ci.find("sslmode=verify-full"), std::string::npos);

    EXPECT_NO_THROW(
        Database::validate("postgres://127.0.0.1:5432/mds?sslmode=disable")
    );
    const std::string local_opt_in_ci = PostgresDatabase::prepare_conninfo(
        "postgres://127.0.0.1:5432/mds?sslmode=disable"
    );
    EXPECT_NE(local_opt_in_ci.find("sslmode=disable"), std::string::npos);
    EXPECT_EQ(local_opt_in_ci.find("sslmode=verify-full"), std::string::npos);

    // PGSSLMODE=verify-full + ?service= must still emit explicit
    // sslmode=verify-full in conninfo so pg_service.conf cannot override it.
    setenv("PGSSLMODE", "verify-full", 1);
    const std::string svc_ci =
        PostgresDatabase::prepare_conninfo("postgres:///mds?service=mds");
    EXPECT_NE(svc_ci.find("sslmode=verify-full"), std::string::npos);

    // PGSSLMODE=disable must be rejected for remote hosts.
    setenv("PGSSLMODE", "disable", 1);
    EXPECT_EQ(
        errno_of([&] { Database::validate("postgres://db.example.com/mds"); }),
        EINVAL
    );
#else
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#endif
}

TEST_F(ObjectStoreTest, postgres_store_enforces_exclusive_ownership) {
#ifndef RAWSTOR_WITH_LIBPQ
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#else
    if (!dir.is_postgres()) {
        GTEST_SKIP() << "PostgreSQL backend not configured";
    }
    {
        ObjectStore primary(dir.db_uri());
        EXPECT_EQ(errno_of([&] { ObjectStore second(dir.db_uri()); }), EBUSY);
    }
    // Once the first store closes its session, a new store can take ownership.
    ObjectStore replacement(dir.db_uri());
    EXPECT_TRUE(replacement.topology()->osts().empty());
#endif
}

TEST_F(ObjectStoreTest, postgres_lock_timeout_maps_to_eagain_and_retryable) {
#ifndef RAWSTOR_WITH_LIBPQ
    GTEST_SKIP() << "PostgreSQL backend not compiled";
#else
    if (!dir.is_postgres()) {
        GTEST_SKIP() << "PostgreSQL backend not configured";
    }
    auto db1 = rawstor::mdsserver::db::Database::open(dir.db_uri());
    auto db2 = rawstor::mdsserver::db::Database::open(dir.db_uri());
    db1->init_schema();
    db1->exec(
        "INSERT INTO mds_meta (key, value) VALUES ('lock_test', 1)"
        " ON CONFLICT (key) DO UPDATE SET value = 1;"
    );
    db1->begin(rawstor::mdsserver::db::TransactionMode::write);
    auto hold = db1->prepare(
        "SELECT value FROM mds_meta WHERE key = 'lock_test' FOR UPDATE;"
    );
    ASSERT_TRUE(hold->step());

    db2->exec("SET lock_timeout = '50ms';");
    db2->begin(rawstor::mdsserver::db::TransactionMode::write);
    rawstor::mdsserver::db::Database::clear_retryable_error();
    auto contend = db2->prepare(
        "SELECT value FROM mds_meta WHERE key = 'lock_test' FOR UPDATE;"
    );
    EXPECT_EQ(errno_of([&] { contend->step(); }), EAGAIN);
    EXPECT_TRUE(rawstor::mdsserver::db::Database::consume_retryable_error());
    db2->rollback();
    db1->rollback();
#endif
}
