#include <mds/client.hpp>
#include <rawstor/pki.h>

#include <mds/server.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>
#include <rawstd/socket.h>
#include <rawstd/uri.hpp>

#include <sys/socket.h>

#include <unistd.h>

#include <algorithm>
#include <optional>
#include <system_error>
#include <vector>

#include <cstdint>
#include <cstring>
#include <ctime>

namespace {

using rawstor::mdsserver::ObjectLayout;
using rawstor::mdsserver::ObjectStore;
using rawstor::mdsserver::PlacementSlot;
using rawstor::mdsserver::Topology;
using rawstor::mdsserver::VersionMember;

// Cap listing pages. A request for zero or more than the cap gets this limit.
const unsigned int list_limit = 1024;

// Reads exactly `size` bytes of the next part of a request into `buf`. The
// stream ends with EPIPE when the peer disconnects; a stream that ends in the
// middle of a part is a torn-down connection, EPROTO.
rawstd::Task<void> recv_all(rawio::RecvStream& stream, void* buf, size_t size) {
    rawio::RecvStream::Item item = co_await stream.next(size);
    if (item.size() != size) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    rawstd_iovec_to_buf(item.iov(), item.niov(), 0, buf, size);
}

// Sends all of `buf`, looping over a plain connection's short sends.
rawstd::Task<void>
send_all(rawtls::Transport& transport, const void* buf, size_t size) {
    const uint8_t* p = static_cast<const uint8_t*>(buf);
    size_t sent = 0;
    while (sent < size) {
        size_t n =
            co_await transport.send(p + sent, size - sent, RAWSTD_MSG_NOSIGNAL);
        if (n == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EPIPE);
        }
        sent += n;
    }
}

RawstdUUID uuid_of(const uint8_t bytes[16]) {
    RawstdUUID id;
    memcpy(id.bytes, bytes, sizeof(id.bytes));
    return id;
}

std::string ost_location(const Topology& topology, const RawstdUUID& ost_id) {
    for (const auto& ost : topology.osts()) {
        if (memcmp(ost.id.bytes, ost_id.bytes, sizeof(ost_id.bytes)) == 0) {
            return ost.location;
        }
    }
    return std::string(); // no longer in the topology -- unreachable
}

void append(std::vector<unsigned char>& data, const void* bytes, size_t size) {
    const unsigned char* begin = static_cast<const unsigned char*>(bytes);
    data.insert(data.end(), begin, begin + size);
}

// Appends one chunk's RawstorFrameObjChunkEntry and its
// RawstorFrameObjChunkSlot records, each followed by its location, to `data`.
void encode_chunk(
    const Topology& topology, const std::vector<PlacementSlot>& slots,
    const rawstor::mdsserver::ChunkMembership& membership,
    std::vector<unsigned char>& data
) {
    RawstorFrameObjChunkEntry entry{};
    memcpy(entry.revision, membership.revision.bytes, sizeof(entry.revision));
    memcpy(entry.plan_id, membership.plan_id.bytes, sizeof(entry.plan_id));
    entry.phase = static_cast<uint8_t>(membership.phase);
    entry.width = static_cast<uint8_t>(slots.size());
    append(data, &entry, sizeof(entry));

    for (size_t i = 0; i < slots.size(); ++i) {
        const PlacementSlot& slot = slots[i];
        std::string location = ost_location(topology, slot.ost_id);
        if (location.size() > UINT16_MAX) {
            RAWSTD_THROW_SYSTEM_ERROR(ENAMETOOLONG);
        }

        RawstorFrameObjChunkSlot wire_slot{};
        wire_slot.slot_index = slot.slot_index;
        memcpy(wire_slot.ost_id, slot.ost_id.bytes, sizeof(wire_slot.ost_id));
        wire_slot.location_len = static_cast<uint16_t>(location.size());
        wire_slot.member_role = RAWSTOR_MEMBER_DATA;
        if (i < membership.slots.size()) {
            const rawstor::mdsserver::MembershipSlot& m = membership.slots[i];
            wire_slot.member_role = static_cast<uint8_t>(m.member_role);
            wire_slot.flags = (m.voter ? RAWSTOR_OBJ_SLOT_VOTER : 0) |
                              (m.prev_voter ? RAWSTOR_OBJ_SLOT_PREV_VOTER : 0);
        }

        append(data, &wire_slot, sizeof(wire_slot));
        append(data, location.data(), location.size());
    }
}

// Serializes an ObjectLayout into a RESOLVE_OBJECT response payload:
// descriptor, then one RawstorFrameObjChunkEntry + its width
// RawstorFrameObjChunkSlot records per chunk (docs/mds.md, "Wire protocol").
std::vector<unsigned char>
encode_object_layout(const Topology& topology, const ObjectLayout& layout) {
    RawstorFrameObjDescriptorPayload descriptor{};
    memcpy(descriptor.id, layout.descriptor.id.bytes, sizeof(descriptor.id));
    descriptor.logical_size = layout.descriptor.logical_size;
    descriptor.revision = layout.descriptor.revision;
    descriptor.policy = RawstorFrameObjPolicy{
        .stripe_width = layout.descriptor.policy.stripe_width,
        .redundancy = RAWSTOR_OBJ_REDUNDANCY_MIRROR,
        .width = static_cast<uint8_t>(layout.descriptor.policy.width),
        .failure_domain =
            static_cast<uint8_t>(layout.descriptor.policy.failure_domain),
    };
    // The store only ever holds 0 or a power of two above 1
    // (validate_geometry(), store.cpp).
    descriptor.chunk_shift =
        layout.descriptor.chunk_size == 0
            ? 0
            : static_cast<uint8_t>(
                  __builtin_ctzll(layout.descriptor.chunk_size)
              );
    descriptor.nchunks = static_cast<uint32_t>(layout.chunks.size());

    std::vector<unsigned char> data(sizeof(descriptor));
    memcpy(data.data(), &descriptor, sizeof(descriptor));

    for (size_t i = 0; i < layout.chunks.size(); ++i) {
        encode_chunk(
            topology, layout.chunks[i],
            i < layout.memberships.size()
                ? layout.memberships[i]
                : rawstor::mdsserver::ChunkMembership{},
            data
        );
    }

    return data;
}

std::vector<unsigned char>
encode_operation(const rawstor::mdsserver::Operation& operation) {
    RawstorFrameObjOperationPayload out{};
    memcpy(out.id, operation.object.bytes, sizeof(out.id));
    memcpy(out.operation_id, operation.id.bytes, sizeof(out.operation_id));
    memcpy(out.from_ost, operation.from.bytes, sizeof(out.from_ost));
    memcpy(out.to_ost, operation.to.bytes, sizeof(out.to_ost));
    out.type = static_cast<uint8_t>(operation.type);
    out.state = static_cast<uint8_t>(operation.state);
    out.width = static_cast<uint8_t>(operation.width);
    out.size = operation.size;
    memcpy(out.account_id, operation.account.bytes, sizeof(out.account_id));
    std::vector<unsigned char> data;
    append(data, &out, sizeof(out));
    return data;
}

std::vector<unsigned char> encode_plan(const rawstor::mdsserver::Plan& plan) {
    RawstorFrameObjPlanPayload out{};
    memcpy(out.plan_id, plan.plan_id.bytes, sizeof(out.plan_id));
    memcpy(out.id, plan.object.bytes, sizeof(out.id));
    memcpy(out.operation_id, plan.operation.bytes, sizeof(out.operation_id));
    memcpy(out.owner, plan.owner.bytes, sizeof(out.owner));
    out.offset = plan.offset;
    out.generation = plan.generation;
    memcpy(out.source_revision, plan.source.bytes, sizeof(out.source_revision));
    memcpy(out.add_revision, plan.add.bytes, sizeof(out.add_revision));
    memcpy(out.joint_revision, plan.joint.bytes, sizeof(out.joint_revision));
    memcpy(
        out.settled_revision, plan.settled.bytes, sizeof(out.settled_revision)
    );
    memcpy(out.abort_revision, plan.abort.bytes, sizeof(out.abort_revision));
    out.state = static_cast<uint8_t>(plan.state);
    std::vector<unsigned char> data;
    append(data, &out, sizeof(out));
    return data;
}

// Whether a request riding RawstorFrameObjOpPayload names a plan, not an
// object.
bool names_plan(RawstorCommandType cmd) {
    return cmd != RAWSTOR_CMD_OBJ_OPERATION_ABORT &&
           cmd != RAWSTOR_CMD_OBJ_OPERATION_FINISH &&
           cmd != RAWSTOR_CMD_OBJ_PLAN_RELEASES;
}

// Serves a request about an operation or a plan that rides
// RawstorFrameObjOpPayload, and returns the payload of its response.
std::vector<unsigned char> serve_change(
    ObjectStore& store, RawstorCommandType cmd,
    const RawstorFrameObjOpPayload& payload
) {
    const RawstdUUID id = uuid_of(payload.id);
    const RawstdUUID key = uuid_of(payload.idempotency_key);
    const RawstdUUID argument = uuid_of(payload.version_id);
    switch (cmd) {
    case RAWSTOR_CMD_OBJ_OPERATION_ABORT:
        return encode_operation(store.operation_abort(key, id, argument));
    case RAWSTOR_CMD_OBJ_OPERATION_FINISH:
        return encode_operation(store.operation_finish(key, id, argument));
    case RAWSTOR_CMD_OBJ_PLAN_RENEW: {
        RawstorFrameObjRenewedPayload out{};
        out.operation_state =
            static_cast<uint8_t>(store.plan_renew(id, payload.val));
        std::vector<unsigned char> data;
        append(data, &out, sizeof(out));
        return data;
    }
    case RAWSTOR_CMD_OBJ_PLAN_PUBLISH:
        return encode_plan(store.plan_publish(key, id, payload.val));
    case RAWSTOR_CMD_OBJ_PLAN_CLOSE:
        return encode_plan(store.plan_close(key, id, payload.val));
    case RAWSTOR_CMD_OBJ_PLAN_ABORT:
        return encode_plan(store.plan_abort(key, id, payload.val));
    case RAWSTOR_CMD_OBJ_PLAN_RELEASES: {
        std::vector<unsigned char> data;
        for (const auto& release : store.pending_releases(id)) {
            RawstorFrameObjReleasePayload out{};
            memcpy(out.plan_id, release.plan_id.bytes, sizeof(out.plan_id));
            memcpy(out.ost_id, release.ost.bytes, sizeof(out.ost_id));
            out.offset = release.offset;
            if (release.location.size() > UINT16_MAX) {
                RAWSTD_THROW_SYSTEM_ERROR(ENAMETOOLONG);
            }
            out.location_len = static_cast<uint16_t>(release.location.size());
            append(data, &out, sizeof(out));
            append(data, release.location.data(), release.location.size());
        }
        return data;
    }
    case RAWSTOR_CMD_OBJ_PLAN_RELEASED:
        store.plan_released(id, argument);
        return {};
    default:
        RAWSTD_THROW_SYSTEM_ERROR(ENOSYS);
    }
}

} // namespace

namespace rawstor {
namespace mdsserver {

rawstd::Task<std::shared_ptr<Client>> Client::create(
    Server& server, int fd, std::unique_ptr<rawtls::Transport> transport
) {
    std::shared_ptr<Client> client =
        std::make_shared<Client>(Private(), server, fd, std::move(transport));
    _recv_pump(client);
    rawstd::DetachedTask::rethrow_if_pending();
    co_return client;
}

Client::Client(
    Private, Server& server, int fd,
    std::unique_ptr<rawtls::Transport> transport
) :
    _server(server),
    _fd(fd),
    _transport(std::move(transport)) {
}

Client::~Client() {
    if (_fd != -1) {
        ::close(_fd);
    }
}

rawstd::Task<void> Client::_send_response(
    RawstorCommandType type, uint16_t cid, int32_t res, const void* data,
    size_t size
) {
    RawstorFrameResponse response{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = type,
                .cid = cid,
            },
        .body = {
            .hash = 0,
            .res = res,
        },
    };
    co_await send_all(*_transport, &response, sizeof(response));
    if (size > 0) {
        co_await send_all(*_transport, data, size);
    }
}

rawstd::DetachedTask Client::_recv_pump(std::weak_ptr<Client> weak) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    int fd = client->_fd;
    Server& server = client->_server;
    // MDS requests are small: a few KiB at most, so a small ring is plenty.
    rawio::RecvStream stream = client->_transport->recv_multishot(
        4096, 64, sizeof(RawstorFrameHead), 0
    );
    client.reset();

    try {
        while (true) {
            RawstorFrameHead head;
            co_await recv_all(stream, &head, sizeof(head));
            if (head.magic != RAWSTOR_MAGIC) {
                rawstd_error("fd %d: Bad magic\n", fd);
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            co_await _dispatch(weak, head, stream);
        }
    } catch (const std::system_error& e) {
        // ECANCELED is the Server itself shutting down (SIGINT/SIGTERM):
        // it is already tearing every client down, so there's nothing to
        // report and no client left to delete.
        if (e.code().value() == ECANCELED) {
            co_return;
        }
        if (e.code().value() != EPIPE) {
            rawstd_error("fd %d: %s\n", fd, e.what());
        }
    } catch (const std::exception& e) {
        rawstd_error("fd %d: %s\n", fd, e.what());
    }

    co_await server.del_client(fd);
}

rawstd::Task<void> Client::_dispatch(
    std::weak_ptr<Client> weak, const RawstorFrameHead& head,
    rawio::RecvStream& stream
) {
    std::shared_ptr<Client> client = weak.lock();
    if (client == nullptr) {
        co_return;
    }
    int fd = client->_fd;
    ObjectStore& store = client->_server.store();

    // Nothing is served before the handshake. The request's payload is not
    // read: the connection ends here.
    if (!client->_handshaken && head.cmd != RAWSTOR_CMD_HANDSHAKE) {
        co_await client->_send_response(head.cmd, head.cid, -EPROTO);
        rawstd_error("fd %d: Request %u before the handshake\n", fd, head.cmd);
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }

    if (client->_transport->peer() &&
        client->_transport->peer_expiry() <=
            static_cast<uint64_t>(time(nullptr))) {
        co_await client->_send_response(head.cmd, head.cid, -EACCES);
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }

    // Every request below is served synchronously against ObjectStore
    // (docs/mds.md: "Calls are synchronous... a briefly blocked
    // event loop is accepted") -- the only actual awaiting here is the
    // socket read/write around it.
    switch (head.cmd) {
    case RAWSTOR_CMD_SET_OBJECT: {
        // The mandatory handshake; MDS control connections bind no
        // object (docs/mds.md, "Wire protocol") -- just drain
        // the fixed payload and ack. SET_OBJECT rides
        // RawstorFrameSetObjectPayload on the wire (shared with every
        // other server role, protocol.h).
        RawstorFrameSetObjectPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int result = 0;
        try {
            co_await client->_server.run_db([&] {
                auto access =
                    store.authorize(client->_transport->peer(), head.cmd);
            });
        } catch (const std::system_error& e) {
            result = -e.code().value();
        }
        co_await client->_send_response(head.cmd, head.cid, result);
        break;
    }
    case RAWSTOR_CMD_HANDSHAKE: {
        RawstorFrameHandshakePayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        if (client->_handshaken) {
            co_await client->_send_response(head.cmd, head.cid, -EPROTO);
            rawstd_error("fd %d: A second handshake\n", fd);
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        client->_handshaken = true;
        // The capabilities both sides know.
        RawstorFrameHandshakePayload reply{
            .features = payload.features & RAWSTOR_FEATURES_SUPPORTED,
        };
        co_await client->_send_response(
            head.cmd, head.cid, sizeof(reply), &reply, sizeof(reply)
        );
        break;
    }
    case RAWSTOR_CMD_LOCATION_INFO: {
        RawstorFrameBasicPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        RawstorLocationInfo info{};
        int32_t res = 0;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, {}, {}
                );
                info = store.info();
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, sizeof(info), &info, sizeof(info)
            );
        }
        break;
    }
    case RAWSTOR_CMD_OST_REGISTER: {
        RawstorFrameOstRegisterPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        std::string location(payload.location_len, '\0');
        if (!location.empty()) {
            co_await recv_all(stream, location.data(), location.size());
        }
        std::string domain(payload.domain_len, '\0');
        if (!domain.empty()) {
            co_await recv_all(stream, domain.data(), domain.size());
        }
        RawstorFrameOstRegisteredPayload out{};
        int32_t res = 0;
        try {
            rawstor::OstRegistration registration;
            registration.id = uuid_of(payload.ost_id);
            rawstor::mdsserver::ObjectStore::authorize_registration(
                client->_transport->peer(), registration.id
            );
            registration.location = std::move(location);
            registration.weight = payload.weight;
            registration.domain = std::move(domain);
            registration.sampled = payload.flags & RAWSTOR_OST_SAMPLED;
            registration.info = {payload.used, payload.total};
            registration.members = {payload.members, payload.members_hash};
            registration.leaving = payload.flags & RAWSTOR_OST_LEAVING;
            co_await client->_server.run_db_high([&] {
                store.register_ost(registration);
            });
            const rawstor::mdsserver::Opts& opts = store.opts();
            out.heartbeat_interval = opts.heartbeat_interval;
            out.info_interval = opts.info_interval;
            out.info_refresh_delay = opts.info_refresh_delay;
            res = sizeof(out);
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(
            head.cmd, head.cid, res, res > 0 ? &out : nullptr,
            res > 0 ? sizeof(out) : 0
        );
        break;
    }
    case RAWSTOR_CMD_ALLOCATE: {
        RawstorFrameAllocatePayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize_witness(
                    client->_transport->peer(), head.cmd,
                    uuid_of(payload.object_id), payload.chunk_offset,
                    uuid_of(payload.account_id)
                );
                RawstorObjectSpec spec{};
                RawstorMemberRole role{};
                if (int error =
                        rawstor_frame_allocate_decode(&payload, &spec, &role)) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
                const RawstdUUID owner = uuid_of(payload.account_id);
                if (role != RAWSTOR_MEMBER_WITNESS) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                store.create_witness(
                    owner, uuid_of(payload.object_id), payload.chunk_offset,
                    spec
                );
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(head.cmd, head.cid, res);
        break;
    }
    case RAWSTOR_CMD_META:
    case RAWSTOR_CMD_RELEASE: {
        RawstorFrameBasicPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        RawstorFrameMetaPayload out{};
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize_witness(
                    client->_transport->peer(), head.cmd,
                    uuid_of(payload.object_id), payload.offset, {}
                );
                const bool bounded =
                    head.cmd == RAWSTOR_CMD_RELEASE && payload.val;
                RawstdUUID version = uuid_of(payload.version_id);
                if (!bounded && !rawstd_uuid_is_nil(&version)) {
                    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
                }
                if (head.cmd == RAWSTOR_CMD_META) {
                    const auto meta = store.witness_meta(
                        uuid_of(payload.object_id), payload.offset
                    );
                    if (int error = rawstor_frame_meta_encode(&out, &meta)) {
                        RAWSTD_THROW_SYSTEM_ERROR(error);
                    }
                    res = sizeof(out);
                } else {
                    store.remove_witness(
                        uuid_of(payload.object_id), payload.offset,
                        bounded ? std::optional<RawstdUUID>(version)
                                : std::nullopt
                    );
                }
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(
            head.cmd, head.cid, res, res > 0 ? &out : nullptr,
            res > 0 ? sizeof(out) : 0
        );
        break;
    }
    case RAWSTOR_CMD_SET_OWNER: {
        RawstorFrameBasicPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, {}, {}
                );
                store.set_witness_owner(
                    uuid_of(payload.object_id), payload.offset,
                    uuid_of(payload.version_id)
                );
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(head.cmd, head.cid, res);
        break;
    }
    case RAWSTOR_CMD_OBJ_TRANSFER: {
        RawstorFrameObjOpPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        RawstorFrameObjTransferredPayload out{};
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}
                );
                RawstdUUID owner = store.transfer(
                    uuid_of(payload.idempotency_key), uuid_of(payload.id),
                    uuid_of(payload.version_id)
                );
                memcpy(out.account_id, owner.bytes, sizeof(out.account_id));
                res = sizeof(out);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(
            head.cmd, head.cid, res, res > 0 ? &out : nullptr,
            res > 0 ? sizeof(out) : 0
        );
        break;
    }
    case RAWSTOR_CMD_SYNC_PREPARE:
    case RAWSTOR_CMD_SYNC_ACCEPT: {
        RawstorFrameSyncProposePayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        RawstorFrameSyncReplyPayload out{};
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize_witness(
                    client->_transport->peer(), head.cmd,
                    uuid_of(payload.object_id), payload.chunk_offset, {}
                );
                RawstdUUID id = uuid_of(payload.object_id);
                bool ok = false;
                RawstorObjectMeta meta{};
                if (head.cmd == RAWSTOR_CMD_SYNC_PREPARE) {
                    meta = store.sync_prepare(
                        id, payload.chunk_offset, payload.ballot, ok
                    );
                } else {
                    RawstorObjectConfig config{};
                    if (int error = rawstor_frame_config_decode(
                            &payload.config, &config
                        )) {
                        RAWSTD_THROW_SYSTEM_ERROR(error);
                    }
                    meta = store.sync_accept(
                        id, payload.chunk_offset, payload.ballot, payload.next,
                        config, ok
                    );
                }
                out.ok = ok;
                if (int error = rawstor_frame_meta_encode(&out.meta, &meta)) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
                res = sizeof(out);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(
            head.cmd, head.cid, res, res > 0 ? &out : nullptr,
            res > 0 ? sizeof(out) : 0
        );
        break;
    }
    case RAWSTOR_CMD_OBJ_CREATE: {
        RawstorFrameObjCreatePayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        RawstorFrameObjCreatedPayload out{};
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    uuid_of(payload.account_id)
                );
                // 1ull << chunk_shift is undefined from 64 on.
                if (payload.chunk_shift >= 64) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                RawstdUUID object = uuid_of(payload.id);
                if (rawstd_uuid_is_nil(&object)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                const RawstdUUID owner = uuid_of(payload.account_id);
                PlacementPolicy policy{
                    .width = payload.policy.width,
                    .failure_domain = level_of(payload.policy.failure_domain),
                    .stripe_width = payload.policy.stripe_width,
                };
                ObjectDescriptor descriptor = store.create(
                    owner, uuid_of(payload.idempotency_key),
                    uuid_of(payload.id), payload.logical_size,
                    payload.chunk_shift == 0 ? 0 : 1ull << payload.chunk_shift,
                    policy
                );
                out.revision = descriptor.revision;
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, sizeof(out), &out, sizeof(out)
            );
        }
        break;
    }
    case RAWSTOR_CMD_RESOLVE_MEMBERSHIP: {
        RawstorFrameResolveMembershipPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                data.clear();
                RawstdUUID id = uuid_of(payload.id);
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, id, {}
                );
                rawstor::mdsserver::MembershipRecord record = store.membership(
                    id, payload.offset, uuid_of(payload.revision)
                );
                auto topo = store.cached_topology();
                for (const auto& slot : record.slots) {
                    if (ost_location(*topo, slot.ost_id).empty()) {
                        topo = store.topology();
                        break;
                    }
                }
                encode_chunk(*topo, record.slots, record.membership, data);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_RESOLVE_OBJECT: {
        RawstorFrameBasicPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd,
                    uuid_of(payload.object_id), {}
                );
                ObjectLayout layout = store.open(
                    uuid_of(payload.object_id), uuid_of(payload.version_id),
                    payload.val != 0
                );
                auto topo = store.cached_topology();
                bool complete = true;
                for (const auto& chunk : layout.chunks) {
                    for (const auto& slot : chunk) {
                        if (ost_location(*topo, slot.ost_id).empty()) {
                            complete = false;
                            break;
                        }
                    }
                    if (!complete) {
                        break;
                    }
                }
                if (!complete) {
                    topo = store.topology();
                }
                data = encode_object_layout(*topo, layout);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_LIST: {
        RawstorFrameListPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        std::string held_by(payload.held_by_len, '\0');
        if (!held_by.empty()) {
            co_await recv_all(stream, held_by.data(), held_by.size());
        }
        auto token = uuid_of(payload.token_id);
        unsigned int limit = payload.limit == 0 || payload.limit > list_limit
                                 ? list_limit
                                 : payload.limit;
        int32_t res = 0;
        std::vector<RawstorFrameListEntry> entries;
        try {
            if (payload.scope != RAWSTOR_LIST_SCOPE_ALL &&
                payload.scope != RAWSTOR_LIST_SCOPE_ACCOUNT) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            const bool scoped = payload.scope == RAWSTOR_LIST_SCOPE_ACCOUNT;
            std::optional<RawstdUUID> requested;
            if (scoped) {
                requested = uuid_of(payload.account_id);
            }
            co_await client->_server.run_db([&] {
                entries.clear();
                RawstdUUID page_token = token;
                // Refuses an account's client another account, the nil one
                // included.
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, {}, requested
                );
                // An account's client lists its own account whatever it asked
                // for; anyone else lists the scope it asked for.
                std::optional<RawstdUUID> account;
                if (access.account) {
                    account = access.account;
                } else if (scoped) {
                    account = uuid_of(payload.account_id);
                }
                // Cap LIST responses at 64 MiB (matching the client wire limit)
                // on ID boundaries so large pages paginate cleanly via the
                // resume cursor.
                constexpr size_t max_list_entries =
                    (1ULL << 26) / sizeof(RawstorFrameListEntry) - 1;
                auto records =
                    store.list_chunks(account, page_token, limit, held_by);
                RawstdUUID last_id{};
                bool have_last = false;
                for (size_t i = 0; i < records.size();) {
                    size_t j = i + 1;
                    while (j < records.size() &&
                           rawstd_uuid_cmp(&records[j].id, &records[i].id) ==
                               0) {
                        ++j;
                    }
                    const RawstdUUID& group_id = records[i].id;
                    if (client->_transport->peer() &&
                        client->_transport->peer()->type() ==
                            rawtls::Type::account &&
                        !(client->_transport->peer()->permissions().mask(
                              group_id.bytes
                          ) &
                          RAWSTOR_PERM_READ)) {
                        last_id = group_id;
                        have_last = true;
                        i = j;
                        continue;
                    }
                    size_t group_rows = j - i;
                    if (group_rows > max_list_entries) {
                        RAWSTD_THROW_SYSTEM_ERROR(EMSGSIZE);
                    }
                    if (entries.size() + group_rows > max_list_entries) {
                        if (!have_last) {
                            RAWSTD_THROW_SYSTEM_ERROR(EMSGSIZE);
                        }
                        page_token = last_id;
                        break;
                    }
                    for (size_t k = i; k < j; ++k) {
                        const auto& record = records[k];
                        RawstorFrameListEntry entry{};
                        memcpy(entry.id, record.id.bytes, sizeof(entry.id));
                        memcpy(
                            entry.account_id, record.account.bytes,
                            sizeof(entry.account_id)
                        );
                        entry.chunk_offset = record.offset;
                        entry.type = record.type;
                        entries.push_back(entry);
                    }
                    last_id = group_id;
                    have_last = true;
                    i = j;
                }
                RawstorFrameListEntry cursor{};
                memcpy(cursor.id, page_token.bytes, sizeof(cursor.id));
                entries.push_back(cursor);
                res = entries.size() * sizeof(RawstorFrameListEntry);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(
            head.cmd, head.cid, res, res > 0 ? entries.data() : nullptr,
            res > 0 ? static_cast<size_t>(res) : 0
        );
        break;
    }
    case RAWSTOR_CMD_LIST_LOCATIONS: {
        RawstorFrameListLocationsPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        // The token is the topology id the page ended at.
        RawstdUUID token = uuid_of(payload.token);
        unsigned int limit = payload.limit == 0 || payload.limit > list_limit
                                 ? list_limit
                                 : payload.limit;
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                data.clear();
                RawstdUUID page_token = token;
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, {}, {}
                );
                auto page = store.list_locations(page_token, limit);
                RawstorFrameLocationPage header{};
                memcpy(header.token, page_token.bytes, sizeof(header.token));
                data.resize(sizeof(header));
                memcpy(data.data(), &header, sizeof(header));
                for (const rawstor::mdsserver::TopologyOST& ost : page) {
                    // As a URI prints, without the password its user
                    // information may carry: a list of locations is not a way
                    // to a secret.
                    const std::string location =
                        rawstd::URI(ost.location).str();
                    if (location.size() > UINT16_MAX) {
                        RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
                    }
                    RawstorFrameLocationEntry entry{};
                    entry.location_len = static_cast<uint16_t>(location.size());
                    const size_t at = data.size();
                    data.resize(at + sizeof(entry) + location.size());
                    memcpy(data.data() + at, &entry, sizeof(entry));
                    memcpy(
                        data.data() + at + sizeof(entry), location.data(),
                        location.size()
                    );
                }
                if (data.size() > INT32_MAX) {
                    RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
                }
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_LIST_VERSIONS: {
        RawstorFrameBasicPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                data.clear();
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd,
                    uuid_of(payload.object_id), {}
                );
                std::vector<RawstdUUID> ids =
                    store.list_versions(uuid_of(payload.object_id));
                constexpr size_t max_list_versions_bytes = 1ULL << 26;
                if (ids.size() > max_list_versions_bytes /
                                     sizeof(RawstorFrameVersionEntry)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EMSGSIZE);
                }
                data.resize(ids.size() * sizeof(RawstorFrameVersionEntry));
                for (size_t i = 0; i < ids.size(); ++i) {
                    RawstorFrameVersionEntry entry{};
                    memcpy(
                        entry.version_id, ids[i].bytes, sizeof(entry.version_id)
                    );
                    memcpy(
                        data.data() + i * sizeof(entry), &entry, sizeof(entry)
                    );
                }
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OBJ_REMOVE: {
        RawstorFrameObjOpPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}, uuid_of(payload.idempotency_key)
                );
                ObjectLayout layout = store.remove(
                    uuid_of(payload.idempotency_key), uuid_of(payload.id)
                );
                auto topo = store.cached_topology();
                bool complete = true;
                for (const auto& chunk : layout.chunks) {
                    for (const auto& slot : chunk) {
                        if (ost_location(*topo, slot.ost_id).empty()) {
                            complete = false;
                            break;
                        }
                    }
                    if (!complete) {
                        break;
                    }
                }
                if (!complete) {
                    topo = store.topology();
                }
                data = encode_object_layout(*topo, layout);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OBJ_BEGIN_VERSION: {
        RawstorFrameObjOpPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}
                );
                store.begin_version(
                    uuid_of(payload.idempotency_key), uuid_of(payload.id),
                    uuid_of(payload.version_id)
                );
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(head.cmd, head.cid, res);
        break;
    }
    case RAWSTOR_CMD_OBJ_COMMIT_VERSION: {
        RawstorFrameObjCommitVersionPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int authorization_error = 0;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    std::nullopt, {}, std::nullopt, /*lock_row=*/false
                );
            });
        } catch (const std::system_error& e) {
            authorization_error = e.code().value();
        }
        if (authorization_error) {
            co_await client->_send_response(
                head.cmd, head.cid, -authorization_error
            );
            RAWSTD_THROW_SYSTEM_ERROR(authorization_error);
        }
        // Grown batch by batch as member records actually arrive, never
        // sized by the peer-supplied count up front: a bogus nmembers
        // can't force an allocation bigger than what was really sent.
        std::vector<RawstorFrameObjVersionMemberPayload> wire_members;
        while (wire_members.size() < payload.nmembers) {
            size_t done = wire_members.size();
            size_t n = std::min<size_t>(256, payload.nmembers - done);
            wire_members.resize(done + n);
            co_await recv_all(
                stream, wire_members.data() + done,
                n * sizeof(RawstorFrameObjVersionMemberPayload)
            );
        }
        int32_t res = 0;
        RawstorFrameObjVersionCommittedPayload out{};
        try {
            std::vector<VersionMember> members;
            members.reserve(wire_members.size());
            for (const RawstorFrameObjVersionMemberPayload& m : wire_members) {
                members.push_back(
                    VersionMember{
                        .logical_index = m.logical_index,
                        .ost_id = uuid_of(m.ost_id),
                        .revision = uuid_of(m.revision),
                    }
                );
            }
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}
                );
                out.revision = store.commit_version(
                    uuid_of(payload.idempotency_key), uuid_of(payload.id),
                    uuid_of(payload.version_id), members
                );
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, sizeof(out), &out, sizeof(out)
            );
        }
        break;
    }
    case RAWSTOR_CMD_OBJ_REMOVE_VERSION: {
        RawstorFrameObjOpPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                data.clear();
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}
                );
                if (payload.val) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                std::vector<VersionMember> members = store.remove_version(
                    uuid_of(payload.idempotency_key), uuid_of(payload.id),
                    uuid_of(payload.version_id)
                );
                data.resize(
                    members.size() * sizeof(RawstorFrameObjVersionMemberPayload)
                );
                RawstorFrameObjVersionMemberPayload* out =
                    reinterpret_cast<RawstorFrameObjVersionMemberPayload*>(
                        data.data()
                    );
                for (size_t i = 0; i < members.size(); ++i) {
                    out[i].logical_index = members[i].logical_index;
                    memcpy(
                        out[i].ost_id, members[i].ost_id.bytes,
                        sizeof(out[i].ost_id)
                    );
                }
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OBJ_OPERATION_START: {
        RawstorFrameObjOperationPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        std::string from(payload.from_len, '\0');
        if (!from.empty()) {
            co_await recv_all(stream, from.data(), from.size());
        }
        std::string to(payload.to_len, '\0');
        if (!to.empty()) {
            co_await recv_all(stream, to.data(), to.size());
        }
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}, {}, static_cast<OperationType>(payload.type)
                );
                Operation ask;
                ask.object = uuid_of(payload.id);
                ask.id = uuid_of(payload.operation_id);
                ask.from = uuid_of(payload.from_ost);
                ask.to = uuid_of(payload.to_ost);
                // Before a location is looked for: the answer of an operation
                // that names none must not tell which exist.
                if ((!from.empty() || !to.empty()) &&
                    payload.type != RAWSTOR_OBJ_OPERATION_MIGRATE &&
                    payload.type != RAWSTOR_OBJ_OPERATION_DRAIN) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                if (!from.empty()) {
                    if (!rawstd_uuid_is_nil(&ask.from)) {
                        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                    }
                    ask.from = store.entry_at(from, ask.object, true);
                }
                if (!to.empty()) {
                    if (!rawstd_uuid_is_nil(&ask.to)) {
                        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                    }
                    ask.to = store.entry_at(to, ask.object, false);
                }
                ask.type = static_cast<OperationType>(payload.type);
                ask.width = payload.width;
                ask.size = payload.size;
                data = encode_operation(
                    store.operation_start(uuid_of(payload.idempotency_key), ask)
                );
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OBJ_PLAN_CREATE: {
        RawstorFrameObjPlanCreatePayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, uuid_of(payload.id),
                    {}
                );
                data = encode_plan(store.plan_create(
                    uuid_of(payload.idempotency_key), uuid_of(payload.id),
                    payload.offset, uuid_of(payload.operation_id),
                    uuid_of(payload.owner)
                ));
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OST_RELEASES:
    case RAWSTOR_CMD_OST_RELEASED: {
        RawstorFrameOstReleasePayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            const RawstdUUID ost = uuid_of(payload.ost_id);
            // An OST asks about its own copies only.
            rawstor::mdsserver::ObjectStore::authorize_registration(
                client->_transport->peer(), ost
            );
            const RawstdUUID plan_id = uuid_of(payload.plan_id);
            co_await client->_server.run_db_high([&] {
                data.clear();
                if (head.cmd == RAWSTOR_CMD_OST_RELEASED) {
                    store.plan_released(plan_id, ost);
                } else {
                    for (const rawstor::OstRelease& release :
                         store.ost_releases(
                             ost, plan_id,
                             payload.flags & RAWSTOR_OST_RELEASE_ONE,
                             RAWSTOR_OST_RELEASE_PAGE
                         )) {
                        RawstorFrameOstReleaseEntry out{};
                        memcpy(
                            out.plan_id, release.plan_id.bytes,
                            sizeof(out.plan_id)
                        );
                        memcpy(out.id, release.id.bytes, sizeof(out.id));
                        out.offset = release.offset;
                        append(data, &out, sizeof(out));
                    }
                }
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OST_BALLOTS: {
        RawstorFrameOstBallotsPayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            const RawstdUUID ost = uuid_of(payload.ost_id);
            rawstor::mdsserver::ObjectStore::authorize_registration(
                client->_transport->peer(), ost
            );
            for (const rawstor::OstBallot& ballot :
                 store.ballots().take(ost, RAWSTOR_OST_BALLOT_PAGE)) {
                RawstorFrameOstBallotEntry out{};
                out.request = ballot.request;
                memcpy(out.plan_id, ballot.plan_id.bytes, sizeof(out.plan_id));
                out.cmd = ballot.cmd;
                memcpy(
                    out.propose.object_id, ballot.id.bytes,
                    sizeof(out.propose.object_id)
                );
                out.propose.chunk_offset = ballot.offset;
                out.propose.ballot = ballot.ballot;
                out.propose.next = ballot.next;
                if (ballot.cmd == RAWSTOR_CMD_SYNC_ACCEPT) {
                    if (int error = rawstor_frame_config_encode(
                            &out.propose.config, &ballot.config
                        )) {
                        RAWSTD_THROW_SYSTEM_ERROR(error);
                    }
                }
                append(data, &out, sizeof(out));
            }
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    case RAWSTOR_CMD_OST_VOTE: {
        RawstorFrameOstVotePayload payload{};
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        try {
            const RawstdUUID ost = uuid_of(payload.ost_id);
            rawstor::mdsserver::ObjectStore::authorize_registration(
                client->_transport->peer(), ost
            );
            rawstor::OstVote vote;
            vote.request = payload.request;
            vote.error = -payload.res;
            if (payload.res == 0) {
                vote.ok = payload.reply.ok != 0;
                if (int error = rawstor_frame_meta_decode(
                        &payload.reply.meta, &vote.meta
                    )) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
            }
            store.ballots().vote(ost, vote);
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        co_await client->_send_response(head.cmd, head.cid, res);
        break;
    }
    case RAWSTOR_CMD_OBJ_OPERATION_ABORT:
    case RAWSTOR_CMD_OBJ_OPERATION_FINISH:
    case RAWSTOR_CMD_OBJ_PLAN_RENEW:
    case RAWSTOR_CMD_OBJ_PLAN_PUBLISH:
    case RAWSTOR_CMD_OBJ_PLAN_CLOSE:
    case RAWSTOR_CMD_OBJ_PLAN_ABORT:
    case RAWSTOR_CMD_OBJ_PLAN_RELEASES:
    case RAWSTOR_CMD_OBJ_PLAN_RELEASED: {
        RawstorFrameObjOpPayload payload;
        co_await recv_all(stream, &payload, sizeof(payload));
        int32_t res = 0;
        std::vector<unsigned char> data;
        try {
            co_await client->_server.run_db([&] {
                // A plan's requests are allowed to whoever may manage its
                // object; an unknown plan has none.
                RawstdUUID object = uuid_of(payload.id);
                if (names_plan(head.cmd)) {
                    const std::optional<Plan> plan = store.find_plan(object);
                    object = plan ? plan->object : RawstdUUID{};
                }
                auto access = store.authorize(
                    client->_transport->peer(), head.cmd, object, {}
                );
                data = serve_change(store, head.cmd, payload);
            });
        } catch (const std::system_error& e) {
            res = -e.code().value();
        }
        if (res < 0) {
            co_await client->_send_response(head.cmd, head.cid, res);
        } else {
            co_await client->_send_response(
                head.cmd, head.cid, static_cast<int32_t>(data.size()),
                data.data(), data.size()
            );
        }
        break;
    }
    default:
        // Forward-compat and role separation (docs/mds.md, "Wire
        // protocol"): this v1 MDS serves the object group only, not yet
        // the shared metadata group (META/SET_SYNC_STATE -- stage
        // 3's witness role) -- there's no length field on the request to
        // safely skip an unknown payload, so answering -ENOSYS here still
        // requires the peer to close and reconnect, same as an OST's own
        // unknown-command handling.
        rawstd_error("fd %d: Unsupported command: %u\n", fd, head.cmd);
        co_await client->_send_response(head.cmd, head.cid, -ENOSYS);
        RAWSTD_THROW_SYSTEM_ERROR(ENOSYS);
    }
}

} // namespace mdsserver
} // namespace rawstor
