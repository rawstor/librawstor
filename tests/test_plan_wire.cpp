// The operations on an object and the plans of its chunks on the wire of
// rawstor-mds (include/rawstor/protocol.h), against a real server.

#include "object.hpp"
#include "object_env.hpp"
#include "rawio_sync.hpp"
#include "target.hpp"

#include <rawio/queue.hpp>

#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <rawstd/uri.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/uuid.h>

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <memory>
#include <string>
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
        address.sin_port = htons(port);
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
    rawio::Queue& queue, const std::string& target, const std::string& data
) {
    rawstor::Target t(rawstd::URI::uriv(target.c_str()));
    auto object = run(queue, t.open(queue, 0));
    EXPECT_EQ(
        run(queue, object->pwrite(data.data(), data.size(), 0, true)),
        data.size()
    );
    run(queue, object->close());
}

std::string read(rawio::Queue& queue, const std::string& target) {
    rawstor::Target t(rawstd::URI::uriv(target.c_str()));
    auto object = run(queue, t.open(queue, RAWSTOR_READONLY));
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
    absent_ost(const char* id, const char* host) {
        rawstor::mdsserver::TopologyOST ost{};
        if (rawstd_uuid_from_string(&ost.id, id) < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        ost.location = "ost://127.0.0.1:1";
        ost.weight = 100;
        ost.path[0] = "dc1";
        ost.path[1] = "row1";
        ost.path[2] = "rack1";
        ost.path[3] = host;
        return ost;
    }

    static rawstor::mdsserver::TopologyOST second_ost() {
        return absent_ost("018f4e2a-0000-7000-8000-000000000002", "host2");
    }

    PlanWireTest() :
        _env(
            8990, 8991,
            {second_ost(),
             absent_ost("018f4e2a-0000-7000-8000-000000000003", "host3")}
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
        std::vector<RawstorFrameObjReleasePayload> ret(
            response.data.size() / sizeof(RawstorFrameObjReleasePayload)
        );
        if (!ret.empty()) {
            memcpy(ret.data(), response.data.data(), response.data.size());
        }
        return ret;
    }
};

// A version the MDS refuses has its id given up and leaves no copy behind; a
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
    EXPECT_EQ(
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_CLAIM, op(plan.plan_id, make_id()))
            .res,
        -EBUSY
    );
    const Response claimed =
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_CLAIM, op(plan.plan_id, owner));
    EXPECT_EQ(
        claimed.as<RawstorFrameObjPlanPayload>().generation, plan.generation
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

// A refusal is a response: the connection goes on.
TEST_F(PlanWireTest, refusals_leave_the_connection_usable) {
    RawstorFrameObjOperationPayload ask = migration();
    ask.type = 0;
    EXPECT_EQ(start(ask).res, -EINVAL);

    uint8_t unknown[16];
    copy(make_id(), unknown);
    EXPECT_EQ(
        _mds.request(RAWSTOR_CMD_OBJ_PLAN_CLAIM, op(unknown)).res, -ENOENT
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

} // namespace
