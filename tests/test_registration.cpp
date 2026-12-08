// An OST keeps itself in the topology of the MDS of its cluster (docs/mds.md,
// "OST registration"): a real ostserver::Registrar serving a file:// store,
// against a real mdsserver::Server.
#include "rawio_sync.hpp"
#include "tmp_dir.hpp"

#include <mds/server.hpp>
#include <mds/store.hpp>

#include <ost/registrar.hpp>

#include <rawio/queue.hpp>

#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include <cstring>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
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
        _listen_fd(rawstor::mdsserver::Server::bind_listen("127.0.0.1", port)),
        _port(port) {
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

// A plain TCP connection to an MDS that has handshaken, for one request at a
// time.
class Connection {
private:
    int _fd;

    void _send(const void* data, size_t size) {
        ASSERT_EQ(
            send(_fd, data, size, MSG_NOSIGNAL), static_cast<ssize_t>(size)
        );
    }

public:
    explicit Connection(unsigned int port) :
        _fd(socket(AF_INET, SOCK_STREAM, 0)) {
        EXPECT_GE(_fd, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(port));
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        EXPECT_EQ(
            connect(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0
        );
        RawstorFrameHandshake handshake{};
        handshake.head.magic = RAWSTOR_MAGIC;
        handshake.head.cmd = RAWSTOR_CMD_HANDSHAKE;
        std::vector<unsigned char> payload;
        EXPECT_EQ(exchange(&handshake, sizeof(handshake), payload), 8);
    }

    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    ~Connection() { ::close(_fd); }

    // Sends `request` and returns the response's `res`, its payload, if
    // any, in `payload`.
    int32_t exchange(
        const void* request, size_t size, std::vector<unsigned char>& payload
    ) {
        _send(request, size);
        RawstorFrameResponse response{};
        EXPECT_EQ(
            recv(_fd, &response, sizeof(response), MSG_WAITALL),
            static_cast<ssize_t>(sizeof(response))
        );
        payload.clear();
        if (response.body.res > 0) {
            payload.resize(static_cast<size_t>(response.body.res));
            EXPECT_EQ(
                recv(_fd, payload.data(), payload.size(), MSG_WAITALL),
                static_cast<ssize_t>(payload.size())
            );
        }
        return response.body.res;
    }
};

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

// RESOLVE_MEMBERSHIP answers one chunk's membership record by its exact
// incarnation and revision: the chunk entry and its slots, as RESOLVE lays
// them out; another incarnation is stale.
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
            1, rawstor::mdsserver::Level::OST, 1, 0
        }
    );
    auto layout = mds.store().open(id, RawstdUUID{});
    ASSERT_EQ(layout.memberships.size(), 2u);

    RawstorFrameResolveMembership request{};
    request.head.magic = RAWSTOR_MAGIC;
    request.head.cmd = RAWSTOR_CMD_RESOLVE_MEMBERSHIP;
    memcpy(request.payload.id, id.bytes, sizeof(request.payload.id));
    request.payload.offset = chunk_size;
    request.payload.incarnation = layout.incarnation;
    request.payload.revision = layout.memberships[1].revision;

    Connection connection(8952);
    std::vector<unsigned char> payload;
    const std::string location = "ost://127.0.0.1:1";
    ASSERT_EQ(
        connection.exchange(&request, sizeof(request), payload),
        static_cast<int32_t>(
            sizeof(RawstorFrameObjChunkEntry) +
            sizeof(RawstorFrameObjChunkSlot) + location.size()
        )
    );
    RawstorFrameObjChunkEntry entry{};
    memcpy(&entry, payload.data(), sizeof(entry));
    EXPECT_EQ(entry.revision, layout.memberships[1].revision);
    EXPECT_EQ(entry.phase, RAWSTOR_OBJECT_PHASE_SETTLED);
    EXPECT_EQ(entry.plan_seq, 0u);
    ASSERT_EQ(entry.width, 1u);
    RawstorFrameObjChunkSlot slot{};
    memcpy(&slot, payload.data() + sizeof(entry), sizeof(slot));
    EXPECT_EQ(
        memcmp(slot.ost_id, registration.id.bytes, sizeof(slot.ost_id)), 0
    );
    EXPECT_EQ(slot.member_role, RAWSTOR_MEMBER_DATA);
    EXPECT_EQ(slot.flags, RAWSTOR_OBJ_SLOT_VOTER);
    EXPECT_EQ(
        std::string(
            reinterpret_cast<const char*>(payload.data()) + sizeof(entry) +
                sizeof(slot),
            slot.location_len
        ),
        location
    );

    // The incarnation is the one every OST learns when it registers.
    struct {
        RawstorFrameOstRegister frame;
        char location[sizeof("ost://127.0.0.1:1") - 1];
        char domain[sizeof("host1") - 1];
    } __attribute__((packed)) registering{};
    registering.frame.head.magic = RAWSTOR_MAGIC;
    registering.frame.head.cmd = RAWSTOR_CMD_OST_REGISTER;
    memcpy(
        registering.frame.payload.ost_id, registration.id.bytes,
        sizeof(registering.frame.payload.ost_id)
    );
    registering.frame.payload.weight = 1;
    registering.frame.payload.location_len = sizeof(registering.location);
    memcpy(registering.location, location.data(), sizeof(registering.location));
    registering.frame.payload.domain_len = sizeof(registering.domain);
    memcpy(registering.domain, "host1", sizeof(registering.domain));
    ASSERT_EQ(
        connection.exchange(&registering, sizeof(registering), payload),
        static_cast<int32_t>(sizeof(RawstorFrameOstRegisteredPayload))
    );
    RawstorFrameOstRegisteredPayload registered{};
    memcpy(&registered, payload.data(), sizeof(registered));
    EXPECT_EQ(registered.incarnation, layout.incarnation);
    EXPECT_EQ(registered.incarnation, mds.store().incarnation());

    request.payload.incarnation = layout.incarnation + 1;
    EXPECT_EQ(connection.exchange(&request, sizeof(request), payload), -ESTALE);
    request.payload.incarnation = layout.incarnation;
    request.payload.offset = 2 * chunk_size;
    EXPECT_EQ(connection.exchange(&request, sizeof(request), payload), -ENOENT);
}
