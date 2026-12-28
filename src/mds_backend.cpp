#include "mds_backend.hpp"

#include "chunk.hpp"

#include "slot.hpp"
#include "target.hpp"
#include "tls.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/uuid.h>

#include <algorithm>
#include <chrono>
#include <exception>
#include <memory>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <cerrno>
#include <cstring>

namespace {

// How long a version's write barrier may stand if its holder dies
// (docs/mds.md, "Versions"): a base, plus time for the CoW of every chunk,
// which runs one after another. The OST caps a lease at ten minutes.
std::chrono::milliseconds version_freeze_lease(size_t chunks) {
    const uint64_t ms = 30000 + 2000 * static_cast<uint64_t>(chunks);
    return std::chrono::milliseconds(std::min<uint64_t>(ms, 600000));
}

using rawstor::mds::Operation;
using rawstor::mds::OperationState;
using rawstor::mds::Plan;
using rawstor::mds::PlanState;
using rawstor::mds::WireLayout;
using rawstor::mds::WireMembership;
using rawstor::mds::WireSlot;
namespace mds = rawstor::mds;

void uuid_to_bytes(const RawstdUUID& id, uint8_t out[16]) {
    memcpy(out, id.bytes, 16);
}

RawstdUUID uuid_from_bytes(const uint8_t bytes[16]) {
    RawstdUUID id;
    memcpy(id.bytes, bytes, 16);
    return id;
}

Operation decode_operation(const std::vector<unsigned char>& data) {
    RawstorFrameObjOperationPayload payload;
    if (data.size() != sizeof(payload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    memcpy(&payload, data.data(), sizeof(payload));
    return {
        .operation_id = uuid_from_bytes(payload.operation_id),
        .account_id = uuid_from_bytes(payload.account_id),
        .from_ost = uuid_from_bytes(payload.from_ost),
        .width = payload.width,
        .state = static_cast<OperationState>(payload.state),
    };
}

Plan decode_plan(const std::vector<unsigned char>& data) {
    RawstorFrameObjPlanPayload payload;
    if (data.size() != sizeof(payload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    memcpy(&payload, data.data(), sizeof(payload));
    return {
        .plan_id = uuid_from_bytes(payload.plan_id),
        .object_id = uuid_from_bytes(payload.id),
        .offset = payload.offset,
        .generation = payload.generation,
        .source_revision = uuid_from_bytes(payload.source_revision),
        .add_revision = uuid_from_bytes(payload.add_revision),
        .joint_revision = uuid_from_bytes(payload.joint_revision),
        .settled_revision = uuid_from_bytes(payload.settled_revision),
        .abort_revision = uuid_from_bytes(payload.abort_revision),
        .state = static_cast<PlanState>(payload.state),
    };
}

// Reads `size` bytes of `data` at `off`: a truncated or malformed response
// is EPROTO, never an overread.
void take_bytes(
    const std::vector<unsigned char>& data, size_t& off, void* out, size_t size
) {
    if (size > data.size() - off) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    memcpy(out, data.data() + off, size);
    off += size;
}

// One chunk's entry and its slots, as RESOLVE_OBJECT and RESOLVE_MEMBERSHIP lay
// them out (RawstorFrameObjChunkEntry, then its width RawstorFrameObjChunkSlot
// records, each followed by its location).
void decode_chunk(
    const std::vector<unsigned char>& data, size_t& off,
    WireMembership& membership, std::vector<WireSlot>& slots
) {
    RawstorFrameObjChunkEntry entry;
    take_bytes(data, off, &entry, sizeof(entry));
    // A chunk is always opened at the object's own version, so there is
    // no per-chunk version_id.
    if (entry.phase > RAWSTOR_OBJECT_PHASE_JOINT) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    memcpy(membership.revision.bytes, entry.revision, sizeof(entry.revision));
    membership.phase = static_cast<RawstorObjectMembershipPhase>(entry.phase);
    memcpy(membership.plan_id.bytes, entry.plan_id, sizeof(entry.plan_id));

    slots.resize(entry.width);
    for (uint8_t s = 0; s < entry.width; ++s) {
        RawstorFrameObjChunkSlot wire_slot;
        take_bytes(data, off, &wire_slot, sizeof(wire_slot));

        slots[s].slot_index = wire_slot.slot_index;
        slots[s].ost_id = uuid_from_bytes(wire_slot.ost_id);
        if (wire_slot.member_role != RAWSTOR_MEMBER_DATA &&
            wire_slot.member_role != RAWSTOR_MEMBER_WITNESS) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        slots[s].member_role =
            static_cast<RawstorMemberRole>(wire_slot.member_role);
        slots[s].voter = wire_slot.flags & RAWSTOR_OBJ_SLOT_VOTER;
        slots[s].prev_voter = wire_slot.flags & RAWSTOR_OBJ_SLOT_PREV_VOTER;
        slots[s].location.resize(wire_slot.location_len);
        take_bytes(data, off, slots[s].location.data(), wire_slot.location_len);
    }
}

// The MDS names the OST at each address: a TLS connection to it must be to
// that OST. Published only once the whole reply has been accepted, since the
// table is process-wide.
void expect_osts(const std::vector<WireSlot>& slots) {
    for (const WireSlot& slot : slots) {
        if (!slot.location.empty()) {
            rawstor::tls::expect_ost(
                rawstd::URI(slot.location).host(), slot.ost_id
            );
        }
    }
}

// Deserializes a RESOLVE_OBJECT response payload (descriptor + per-chunk
// entries + slots -- docs/mds.md, "Wire protocol"; the exact inverse of
// mds/client.cpp's encode_object_layout()) into a WireLayout.
WireLayout decode_object_layout(const std::vector<unsigned char>& data) {
    WireLayout layout;
    size_t off = 0;

    RawstorFrameObjDescriptorPayload descriptor;
    take_bytes(data, off, &descriptor, sizeof(descriptor));

    layout.id = uuid_from_bytes(descriptor.id);
    layout.logical_size = descriptor.logical_size;
    // 1ull << chunk_shift is undefined from 64 on. 0 is one chunk that spans
    // the object.
    if (descriptor.chunk_shift >= 64 ||
        (descriptor.chunk_shift == 0 && descriptor.nchunks != 1)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    layout.chunk_size =
        descriptor.chunk_shift == 0 ? 0 : 1ull << descriptor.chunk_shift;
    layout.policy = descriptor.policy;
    layout.revision = descriptor.revision;
    // Every chunk entry takes at least sizeof(RawstorFrameObjChunkEntry)
    // bytes, so a count the remaining payload can't hold is malformed --
    // rejected before it sizes an allocation.
    if (descriptor.nchunks >
        (data.size() - off) / sizeof(RawstorFrameObjChunkEntry)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    layout.chunks.resize(descriptor.nchunks);
    layout.memberships.resize(descriptor.nchunks);

    for (uint32_t i = 0; i < descriptor.nchunks; ++i) {
        decode_chunk(data, off, layout.memberships[i], layout.chunks[i]);
    }
    for (const std::vector<WireSlot>& slots : layout.chunks) {
        expect_osts(slots);
    }

    return layout;
}

/* The wire policy from spec fields; zeros are the documented defaults. */
RawstorFrameObjPolicy policy_of(const RawstorObjectSpec& sp) {
    RawstorFrameObjPolicy ret{};
    ret.redundancy = RAWSTOR_OBJ_REDUNDANCY_MIRROR;
    ret.width = sp.width != 0 ? sp.width : 1;
    ret.failure_domain = sp.failure_domain != RAWSTOR_OBJ_DOMAIN_DEFAULT
                             ? static_cast<uint8_t>(sp.failure_domain)
                             : RAWSTOR_OBJ_DOMAIN_SERVER;
    ret.stripe_width = sp.stripe_width;
    return ret;
}

// One chunk slot's own target URI: "<uuid>/<offset>[/<version_id>]"
// (Target's own doc comment) -- `uuid` is the whole object's own id,
// unchanged for every one of its chunks (docs/mds.md, "Chunk identity":
// obj_id = id -- the physical resource's own name is self-describing, so
// nothing here needs to scramble it into a per-chunk uuid of its own);
// `offset` (index * chunk_size, the same formula docs/mds.md's own
// "chunk_offset" uses) is what parse_target_path() reads back on the
// far end and disambiguates which of the object's chunks this is -- always
// stamped, even 0 for chunk 0 (unlike a plain, non-chunked target's own
// offset segment, which parse_target_path() only ever sees omitted):
// its presence is what marks this URI as one chunk of a larger object
// rather than a standalone one. `version_id` is what Target::version_id()
// reads back, omitted when nil (live). Its `rev` query parameter is the
// membership revision the chunk has published, omitted when nil or when that
// membership is not a settled one. Throws
// if the MDS could not resolve the OST: refuse loudly instead of
// silently opening under-protected.
rawstd::URI chunk_slot_target(
    const RawstdUUID& id, uint64_t index, const WireSlot& slot,
    uint64_t chunk_size, const RawstdUUID& version_id = {},
    const RawstdUUID& revision = {}
) {
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    std::ostringstream oss;
    oss << slot_location(slot).str() << "/" << uuid_string;
    oss << "/" << std::hex << (index * chunk_size);
    if (!rawstd_uuid_is_nil(&version_id)) {
        RawstdUUIDString version_string;
        rawstd_uuid_to_string(&version_id, &version_string);
        oss << "/" << version_string;
    }
    rawstd::URI ret(oss.str());
    if (rawstd_uuid_is_nil(&revision)) {
        return ret;
    }
    RawstdUUIDString revision_string;
    rawstd_uuid_to_string(&revision, &revision_string);
    return ret.with_param("rev", revision_string);
}

RawstdUUID draw_key() {
    RawstdUUID ret;
    if (rawstd_uuid7_init(&ret) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    return ret;
}

// Every real member's own bare location of the chunk at `index` -- for
// Backend::meta() below, unlike chunk_targets() below
// (identity-bearing target URIs, for the client-facing multi-chunk
// Target build_target_uris() builds).
std::vector<rawstd::URI>
chunk_locations(const WireLayout& layout, uint64_t index) {
    std::vector<rawstd::URI> ret;
    ret.reserve(layout.chunks[index].size());
    for (const WireSlot& slot : layout.chunks[index]) {
        ret.push_back(slot_location(slot));
    }
    return ret;
}

// `offset` resolved to its own real chunk index, for meta() below. Not landing
// on a real chunk boundary is -ENOENT, same as a plain target's own
// chunk_uris_at_offset() (target.cpp) finding no chunk there.
uint64_t chunk_index_at(const WireLayout& layout, uint64_t offset) {
    if (layout.chunk_size == 0 ? offset != 0
                               : offset % layout.chunk_size != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    uint64_t index = layout.chunk_size == 0 ? 0 : offset / layout.chunk_size;
    if (index >= layout.chunks.size()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    return index;
}

std::vector<rawstd::URI> chunk_targets(
    const WireLayout& layout, uint64_t index, const RawstdUUID& version_id = {},
    bool with_revision = false
) {
    std::vector<rawstd::URI> ret;
    ret.reserve(layout.chunks[index].size());
    for (const WireSlot& slot : layout.chunks[index]) {
        ret.push_back(chunk_slot_target(
            layout.id, index, slot, layout.chunk_size, version_id,
            with_revision && layout.memberships[index].phase ==
                                 RAWSTOR_OBJECT_PHASE_SETTLED
                ? layout.memberships[index].revision
                : RawstdUUID{}
        ));
    }
    return ret;
}

// Every chunk is exactly chunk_size (the object's own size is always a
// whole number of them -- Target::create()'s own check), or the whole object
// with a chunk_size of 0.
RawstorObjectSpec chunk_spec(const WireLayout& layout) {
    RawstorObjectSpec sp{};
    sp.size = layout.chunk_size != 0 ? layout.chunk_size : layout.logical_size;
    // The chunk's own placement identity is the target string's own
    // id/offset segment (chunk_slot_target() above), not a field of the
    // spec (RawstorObjectSpec's own doc comment in target.h). member_role
    // itself lives on RawstorObjectMeta, not here (its own doc comment)
    // -- create_one() (target.cpp) always creates RAWSTOR_MEMBER_DATA.
    sp.chunk_size = layout.chunk_size;
    sp.width = layout.policy.width;
    sp.failure_domain = layout.policy.failure_domain;
    sp.stripe_width = layout.policy.stripe_width;
    return sp;
}

// The whole object's own spec -- everything Target::create() (target.hpp's
// own doc comment) needs to derive each chunk's own share of it by
// itself (chunk_size + this total size + each chunk's own offset
// segment), so create() below only has to build this once instead of one
// chunk_spec() per chunk. Same fields Backend::meta() below already
// reports for an open object.
RawstorObjectSpec object_spec(const WireLayout& layout) {
    RawstorObjectSpec sp{};
    sp.size = layout.logical_size;
    sp.chunk_size = layout.chunk_size;
    sp.width = layout.policy.width;
    sp.failure_domain = layout.policy.failure_domain;
    sp.stripe_width = layout.policy.stripe_width;
    return sp;
}

// The internal multi-chunk Target (target.hpp's own doc comment)
// describing the whole object: every chunk's own URIs, together with
// every other chunk's -- Target's own constructor sorts them back into
// chunk groups itself, by each URI's own offset path segment, so nothing
// here needs to mark where one chunk's own group ends and the next
// begins.
/*
 * The membership the register of each chunk in [first, end) of `layout` is
 * created with (docs/migration.md, "Membership and local slot records"): the
 * reference to its published record and the summary of its voter set, which
 * that record names by its own revision, with each member's own bit. A new
 * chunk's record is settled; any other is EPROTO.
 */
std::vector<std::vector<RawstorObjectConfig>>
chunk_memberships(const WireLayout& layout, uint64_t first, uint64_t end) {
    std::vector<std::vector<RawstorObjectConfig>> ret;
    for (uint64_t i = first; i < end; ++i) {
        const WireMembership& m = layout.memberships[i];
        const std::vector<WireSlot>& slots = layout.chunks[i];
        if (rawstd_uuid_is_nil(&m.revision) ||
            m.phase != RAWSTOR_OBJECT_PHASE_SETTLED) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        RawstorObjectVoterSet voters{};
        memcpy(voters.revision, m.revision.bytes, sizeof(voters.revision));
        for (const WireSlot& slot : slots) {
            if (!slot.voter) {
                continue;
            }
            uint8_t& count = slot.member_role == RAWSTOR_MEMBER_WITNESS
                                 ? voters.witnesses
                                 : voters.data;
            if (count == UINT8_MAX) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            ++count;
        }
        std::vector<RawstorObjectConfig> members(slots.size());
        for (size_t j = 0; j < slots.size(); ++j) {
            RawstorObjectConfig& c = members[j];
            memcpy(c.revision, m.revision.bytes, sizeof(c.revision));
            c.phase = m.phase;
            memcpy(c.plan_id, m.plan_id.bytes, sizeof(c.plan_id));
            c.source = voters;
            c.source.member = slots[j].voter ? 1 : 0;
            if (!rawstor_object_membership_valid(&c)) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
        }
        ret.push_back(std::move(members));
    }
    return ret;
}

/*
 * The generation the registers of the chunks a resize adds start with: the
 * same for every retry of that resize, so a repeated first value is the same
 * value. A resize without an idempotency key is not retried; its generation
 * is fresh.
 */
uint64_t resize_generation(const RawstdUUID& idempotency_key) {
    RawstdUUID source = idempotency_key;
    uint64_t generation = 0;
    while (generation == 0) {
        if (rawstd_uuid_is_nil(&source) && rawstd_uuid7_init(&source) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        memcpy(&generation, source.bytes + 8, sizeof(generation));
        source = RawstdUUID{};
    }
    return generation;
}

std::vector<rawstd::URI>
build_target_uris(const WireLayout& layout, const RawstdUUID& version_id) {
    std::vector<rawstd::URI> uris;
    for (uint64_t i = 0; i < layout.chunks.size(); ++i) {
        std::vector<rawstd::URI> chunk =
            chunk_targets(layout, i, version_id, true);
        uris.insert(uris.end(), chunk.begin(), chunk.end());
    }
    return uris;
}

// Removes the one copy `uri` names, or finds it gone already. Each on its own:
// that one copy is gone says nothing about another.
rawstd::Task<void> remove_copy(rawio::Queue& queue, const rawstd::URI& uri) {
    // Named: GCC 11 fails on a braced list in a temporary of a co_await.
    const std::vector<rawstd::URI> uris(1, uri);
    const rawstor::Target copy(uris);
    try {
        co_await copy.remove(queue);
    } catch (const std::system_error& e) {
        if (e.code().value() != ENOENT) {
            throw;
        }
    }
}

} // namespace

namespace rawstor {
namespace mds {

// A chunk slot's own bare location -- no object identity of its own
// appended yet. Chunk::create()/resolve_meta() (like Target's own direct
// Slot lookups) take bare locations and the identity (id/offset) as
// separate parameters instead of a single identity-bearing URI.
rawstd::URI slot_location(const WireSlot& slot) {
    if (slot.location.empty() && rawstd_uuid_is_nil(&slot.ost_id)) {
        // Keep each missing member in the member list without routing I/O
        // to an invented address.
        return rawstd::URI("missing://slot-" + std::to_string(slot.slot_index));
    }
    if (slot.location.empty()) {
        rawstd_error("Chunk slot without a resolved OST location\n");
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    rawstd::URI location(slot.location);
    if (location.scheme() == "mds") {
        return rawstd::URI("ost" + location.str().substr(3));
    }
    return location;
}

rawstd::Task<uint64_t> Backend::_obj_create(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    uint64_t logical_size, uint64_t chunk_size,
    const RawstorFrameObjPolicy& policy, const RawstdUUID& owner
) {
    RawstorFrameObjCreate request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_CREATE,
                .cid = 0,
            },
        .payload = {},
    };
    memcpy(
        request.payload.account_id, owner.bytes,
        sizeof(request.payload.account_id)
    );
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(idempotency_key, request.payload.idempotency_key);
    request.payload.logical_size = logical_size;
    // mds::Backend::create() only gets here with 0 or a power of two above 1.
    request.payload.chunk_shift =
        chunk_size == 0 ? 0 : static_cast<uint8_t>(__builtin_ctzll(chunk_size));
    request.payload.policy = policy;

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_CREATE,
        sizeof(RawstorFrameObjCreatedPayload)
    );
    if (data.size() != sizeof(RawstorFrameObjCreatedPayload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    RawstorFrameObjCreatedPayload out;
    memcpy(&out, data.data(), sizeof(out));
    co_return out.revision;
}

rawstd::Task<WireLayout> Backend::_resolve_object(
    const RawstdUUID& id, const RawstdUUID& version_id, bool resizing
) {
    RawstorFrameBasic request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_RESOLVE_OBJECT,
                .cid = 0,
            },
        .payload = {
            .object_id = {},
            .offset = 0,
            .version_id = {},
            .val = resizing ? 1u : 0u
        },
    };
    uuid_to_bytes(id, request.payload.object_id);
    uuid_to_bytes(version_id, request.payload.version_id);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_RESOLVE_OBJECT, SIZE_MAX
    );
    co_return decode_object_layout(data);
}

rawstd::Task<WireChunkMembership> Backend::resolve_membership(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
) {
    if (rawstd_uuid_is_nil(&revision)) {
        WireLayout layout = co_await _resolve_object(id, RawstdUUID{});
        const uint64_t index = chunk_index_at(layout, offset);
        co_return WireChunkMembership{
            layout.memberships[index], std::move(layout.chunks[index])
        };
    }
    RawstorFrameResolveMembership request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_RESOLVE_MEMBERSHIP,
                .cid = 0,
            },
        .payload = {.id = {}, .offset = offset, .revision = {}},
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(revision, request.payload.revision);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_RESOLVE_MEMBERSHIP, SIZE_MAX
    );
    WireChunkMembership ret;
    size_t off = 0;
    decode_chunk(data, off, ret.membership, ret.slots);
    // One entry, exactly the revision asked for.
    if (off != data.size() ||
        rawstd_uuid_cmp(&ret.membership.revision, &revision) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    expect_osts(ret.slots);
    // Data members come first.
    if (!std::is_partitioned(
            ret.slots.begin(), ret.slots.end(), [](const WireSlot& slot) {
                return slot.member_role != RAWSTOR_MEMBER_WITNESS;
            }
        )) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    co_return ret;
}

rawstd::Task<Operation> Backend::_obj_operation_start(
    RawstorFrameObjOperationPayload payload, std::string from, std::string to
) {
    if (from.size() > UINT16_MAX || to.size() > UINT16_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    payload.from_len = static_cast<uint16_t>(from.size());
    payload.to_len = static_cast<uint16_t>(to.size());
    RawstorFrameObjOperation request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_OPERATION_START,
                .cid = 0,
            },
        .payload = payload,
    };
    uuid_to_bytes(draw_key(), request.payload.idempotency_key);
    std::vector<unsigned char> frame(sizeof(request));
    memcpy(frame.data(), &request, sizeof(request));
    frame.insert(frame.end(), from.begin(), from.end());
    frame.insert(frame.end(), to.begin(), to.end());

    std::vector<unsigned char> data = co_await exchange(
        frame.data(), frame.size(), RAWSTOR_CMD_OBJ_OPERATION_START,
        sizeof(RawstorFrameObjOperationPayload)
    );
    co_return decode_operation(data);
}

rawstd::Task<Operation> Backend::operation_start_migrate(
    const RawstdUUID& id, const RawstdUUID& operation_id,
    const std::string& from, const std::string& to
) {
    RawstorFrameObjOperationPayload payload{};
    uuid_to_bytes(id, payload.id);
    uuid_to_bytes(operation_id, payload.operation_id);
    payload.type = RAWSTOR_OBJ_OPERATION_MIGRATE;
    co_return co_await _obj_operation_start(payload, from, to);
}

rawstd::Task<Operation> Backend::operation_start_mirrors(
    const RawstdUUID& id, const RawstdUUID& operation_id, uint8_t width
) {
    RawstorFrameObjOperationPayload payload{};
    uuid_to_bytes(id, payload.id);
    uuid_to_bytes(operation_id, payload.operation_id);
    payload.type = RAWSTOR_OBJ_OPERATION_MIRRORS;
    payload.width = width;
    co_return co_await _obj_operation_start(payload);
}

rawstd::Task<Operation> Backend::operation_start_resize(
    const RawstdUUID& id, const RawstdUUID& operation_id, uint64_t size
) {
    RawstorFrameObjOperationPayload payload{};
    uuid_to_bytes(id, payload.id);
    uuid_to_bytes(operation_id, payload.operation_id);
    payload.type = RAWSTOR_OBJ_OPERATION_RESIZE;
    payload.size = size;
    co_return co_await _obj_operation_start(payload);
}

rawstd::Task<OperationState>
Backend::operation_abort(const RawstdUUID& id, const RawstdUUID& operation_id) {
    co_return co_await _obj_operation_step(
        RAWSTOR_CMD_OBJ_OPERATION_ABORT, id, operation_id
    );
}

rawstd::Task<OperationState> Backend::operation_finish(
    const RawstdUUID& id, const RawstdUUID& operation_id
) {
    co_return co_await _obj_operation_step(
        RAWSTOR_CMD_OBJ_OPERATION_FINISH, id, operation_id
    );
}

rawstd::Task<Plan> Backend::plan_create(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
    const RawstdUUID& owner
) {
    RawstorFrameObjPlanCreate request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_PLAN_CREATE,
                .cid = 0,
            },
        .payload = {},
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(draw_key(), request.payload.idempotency_key);
    uuid_to_bytes(operation_id, request.payload.operation_id);
    uuid_to_bytes(owner, request.payload.owner);
    request.payload.offset = offset;

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_PLAN_CREATE,
        sizeof(RawstorFrameObjPlanPayload)
    );
    co_return decode_plan(data);
}

rawstd::Task<PlanState> Backend::_obj_plan_step(
    RawstorCommandType cmd, const RawstdUUID& plan_id, uint64_t generation
) {
    RawstorFrameObjOp request{
        .head = {.magic = RAWSTOR_MAGIC, .cmd = cmd, .cid = 0},
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(plan_id, request.payload.id);
    uuid_to_bytes(draw_key(), request.payload.idempotency_key);
    request.payload.val = generation;

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), cmd, sizeof(RawstorFrameObjPlanPayload)
    );
    co_return decode_plan(data).state;
}

rawstd::Task<PlanState>
Backend::plan_publish(const RawstdUUID& plan_id, uint64_t generation) {
    co_return co_await _obj_plan_step(
        RAWSTOR_CMD_OBJ_PLAN_PUBLISH, plan_id, generation
    );
}

rawstd::Task<PlanState>
Backend::plan_close(const RawstdUUID& plan_id, uint64_t generation) {
    co_return co_await _obj_plan_step(
        RAWSTOR_CMD_OBJ_PLAN_CLOSE, plan_id, generation
    );
}

rawstd::Task<PlanState>
Backend::plan_abort(const RawstdUUID& plan_id, uint64_t generation) {
    co_return co_await _obj_plan_step(
        RAWSTOR_CMD_OBJ_PLAN_ABORT, plan_id, generation
    );
}

rawstd::Task<OperationState>
Backend::plan_renew(const RawstdUUID& plan_id, uint64_t generation) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_PLAN_RENEW,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(plan_id, request.payload.id);
    request.payload.val = generation;

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_PLAN_RENEW,
        sizeof(RawstorFrameObjRenewedPayload)
    );
    if (data.size() != sizeof(RawstorFrameObjRenewedPayload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    RawstorFrameObjRenewedPayload out;
    memcpy(&out, data.data(), sizeof(out));
    co_return static_cast<OperationState>(out.operation_state);
}

rawstd::Task<std::vector<WireRelease>>
Backend::plan_releases(const RawstdUUID& id) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_PLAN_RELEASES,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(id, request.payload.id);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_PLAN_RELEASES, SIZE_MAX
    );
    std::vector<WireRelease> out;
    std::vector<WireSlot> slots;
    for (size_t off = 0; off < data.size();) {
        RawstorFrameObjReleasePayload record;
        take_bytes(data, off, &record, sizeof(record));
        WireRelease release{
            uuid_from_bytes(record.plan_id), record.offset, WireSlot{}
        };
        release.slot.ost_id = uuid_from_bytes(record.ost_id);
        release.slot.location.resize(record.location_len);
        take_bytes(
            data, off, release.slot.location.data(), record.location_len
        );
        slots.push_back(release.slot);
        out.push_back(std::move(release));
    }
    expect_osts(slots);
    co_return out;
}

rawstd::Task<void>
Backend::plan_released(const RawstdUUID& plan_id, const RawstdUUID& ost_id) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_PLAN_RELEASED,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(plan_id, request.payload.id);
    uuid_to_bytes(ost_id, request.payload.version_id);

    co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_PLAN_RELEASED, 0
    );
}

rawstd::Task<OperationState> Backend::_obj_operation_step(
    RawstorCommandType cmd, const RawstdUUID& id, const RawstdUUID& operation_id
) {
    RawstorFrameObjOp request{
        .head = {.magic = RAWSTOR_MAGIC, .cmd = cmd, .cid = 0},
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(draw_key(), request.payload.idempotency_key);
    uuid_to_bytes(operation_id, request.payload.version_id);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), cmd, sizeof(RawstorFrameObjOperationPayload)
    );
    co_return decode_operation(data).state;
}

rawstd::Task<WireLayout>
Backend::_obj_remove(const RawstdUUID& idempotency_key, const RawstdUUID& id) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_REMOVE,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(idempotency_key, request.payload.idempotency_key);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_REMOVE, SIZE_MAX
    );
    co_return decode_object_layout(data);
}

rawstd::Task<uint64_t> Backend::_obj_commit_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id, const std::vector<WireVersionMember>& members
) {
    RawstorFrameObjCommitVersionPayload payload{};
    uuid_to_bytes(id, payload.id);
    uuid_to_bytes(version_id, payload.version_id);
    uuid_to_bytes(idempotency_key, payload.idempotency_key);
    payload.nmembers = static_cast<uint32_t>(members.size());

    RawstorFrameHead head{
        .magic = RAWSTOR_MAGIC,
        .cmd = RAWSTOR_CMD_OBJ_COMMIT_VERSION,
        .cid = 0,
    };

    std::vector<unsigned char> request(sizeof(head) + sizeof(payload));
    memcpy(request.data(), &head, sizeof(head));
    memcpy(request.data() + sizeof(head), &payload, sizeof(payload));
    for (const WireVersionMember& m : members) {
        RawstorFrameObjVersionMemberPayload wire_member{};
        wire_member.logical_index = m.logical_index;
        uuid_to_bytes(m.ost_id, wire_member.ost_id);
        uuid_to_bytes(m.revision, wire_member.revision);
        size_t off = request.size();
        request.resize(off + sizeof(wire_member));
        memcpy(request.data() + off, &wire_member, sizeof(wire_member));
    }

    std::vector<unsigned char> data = co_await exchange(
        request.data(), request.size(), RAWSTOR_CMD_OBJ_COMMIT_VERSION,
        sizeof(RawstorFrameObjVersionCommittedPayload)
    );
    if (data.size() != sizeof(RawstorFrameObjVersionCommittedPayload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    RawstorFrameObjVersionCommittedPayload out;
    memcpy(&out, data.data(), sizeof(out));
    co_return out.revision;
}

rawstd::Task<void> Backend::_obj_begin_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_BEGIN_VERSION,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(idempotency_key, request.payload.idempotency_key);
    uuid_to_bytes(version_id, request.payload.version_id);

    co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_BEGIN_VERSION, 0
    );
}

rawstd::Task<std::vector<RawstdUUID>>
Backend::_obj_list_versions(const RawstdUUID& id) {
    RawstorFrameBasic request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_LIST_VERSIONS,
                .cid = 0,
            },
        .payload = {.object_id = {}, .offset = 0, .version_id = {}, .val = 0},
    };
    uuid_to_bytes(id, request.payload.object_id);

    constexpr size_t max_list_versions_bytes = 1ULL << 26;
    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_LIST_VERSIONS,
        max_list_versions_bytes
    );
    if (data.size() % sizeof(RawstorFrameVersionEntry) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    size_t n = data.size() / sizeof(RawstorFrameVersionEntry);
    std::vector<RawstdUUID> ret(n);
    for (size_t i = 0; i < n; ++i) {
        RawstorFrameVersionEntry entry;
        memcpy(&entry, data.data() + i * sizeof(entry), sizeof(entry));
        ret[i] = uuid_from_bytes(entry.version_id);
    }
    co_return ret;
}

rawstd::Task<std::vector<WireVersionMember>> Backend::_obj_remove_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_REMOVE_VERSION,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(idempotency_key, request.payload.idempotency_key);
    uuid_to_bytes(version_id, request.payload.version_id);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_REMOVE_VERSION, SIZE_MAX
    );
    if (data.size() % sizeof(RawstorFrameObjVersionMemberPayload) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    size_t n = data.size() / sizeof(RawstorFrameObjVersionMemberPayload);
    std::vector<WireVersionMember> members(n);
    for (size_t i = 0; i < n; ++i) {
        RawstorFrameObjVersionMemberPayload wire_member;
        memcpy(
            &wire_member, data.data() + i * sizeof(wire_member),
            sizeof(wire_member)
        );
        members[i].logical_index = wire_member.logical_index;
        members[i].ost_id = uuid_from_bytes(wire_member.ost_id);
    }
    co_return members;
}

Backend::Backend(Private p, rawio::Queue& queue, const rawstd::URI& location) :
    wire::Backend(p, queue, location) {
}

rawstd::Task<void> Backend::_connect() {
    co_await _wire_connect();
    co_await _wire_set_object({}, {}, 0, 0);
}

// LIST reports registered objects as whole-object rows (no offsets) and
// native members as chunk rows at their physical chunk offsets; the row
// type alone tells them apart. Filtered whole-object queries resolve the
// object's WireLayout.
rawstd::Task<void> Backend::list_chunks(
    RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
    RawstdUUID& token, std::optional<RawstdUUID> account, RawstdUUID version_id,
    std::string held_by
) {
    chunks.clear();
    if (rawstd_uuid_is_nil(&id)) {
        co_await _wire_list_chunks(
            {}, limit, chunks, token, account, version_id, held_by
        );
        std::vector<RawstdUUID> objects;
        for (const auto& group : chunks) {
            if (group.offsets.empty()) {
                objects.push_back(group.id);
            }
        }
        std::erase_if(chunks, [&](const auto& group) {
            return !group.offsets.empty() &&
                   std::any_of(
                       objects.begin(), objects.end(), [&](const auto& object) {
                           return rawstd_uuid_cmp(&group.id, &object) == 0;
                       }
                   );
        });
        co_return;
    }
    if (!held_by.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    token = {};

    WireLayout layout;
    try {
        layout = co_await _resolve_object(id, version_id);
    } catch (const std::system_error& e) {
        if (e.code().value() != ENOENT) {
            throw;
        }
        co_return;
    }

    ChunkGroup group{id, {}, {}};
    group.offsets.reserve(layout.chunks.size());
    for (uint64_t i = 0; i < layout.chunks.size(); ++i) {
        group.offsets.push_back(i * layout.chunk_size);
    }
    if (!group.offsets.empty()) {
        chunks.push_back(std::move(group));
    }
}

rawstd::Task<void> Backend::list_locations(
    unsigned int limit, std::vector<std::string>& locations, RawstdUUID& token
) {
    return _wire_list_locations(limit, locations, token);
}

// The payload, then the bytes of the location and of the domain.
rawstd::Task<OstRegistered>
Backend::register_ost(const OstRegistration& registration) {
    if (registration.location.size() > UINT16_MAX ||
        registration.domain.size() > UINT16_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstorFrameOstRegister request{};
    request.head = {
        .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_OST_REGISTER, .cid = 0
    };
    RawstorFrameOstRegisterPayload& payload = request.payload;
    memcpy(payload.ost_id, registration.id.bytes, sizeof(payload.ost_id));
    payload.weight = registration.weight;
    if (registration.sampled) {
        payload.flags |= RAWSTOR_OST_SAMPLED;
        payload.used = registration.info.used;
        payload.total = registration.info.total;
        payload.members = registration.members.count;
        payload.members_hash = registration.members.hash;
    }
    if (registration.leaving) {
        payload.flags |= RAWSTOR_OST_LEAVING;
    }
    payload.location_len = static_cast<uint16_t>(registration.location.size());
    payload.domain_len = static_cast<uint16_t>(registration.domain.size());

    std::vector<unsigned char> frame(sizeof(request));
    memcpy(frame.data(), &request, sizeof(request));
    frame.insert(
        frame.end(), registration.location.begin(), registration.location.end()
    );
    frame.insert(
        frame.end(), registration.domain.begin(), registration.domain.end()
    );

    std::vector<unsigned char> response;
    try {
        response = co_await exchange(
            frame.data(), frame.size(), RAWSTOR_CMD_OST_REGISTER,
            sizeof(RawstorFrameOstRegisteredPayload)
        );
    } catch (const std::system_error&) {
        throw;
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    RawstorFrameOstRegisteredPayload registered;
    if (response.size() != sizeof(registered)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    memcpy(&registered, response.data(), sizeof(registered));
    co_return OstRegistered{
        .heartbeat_interval = registered.heartbeat_interval,
        .info_interval = registered.info_interval,
        .info_refresh_delay = registered.info_refresh_delay,
    };
}

rawstd::Task<std::vector<OstRelease>> Backend::ost_releases(
    const RawstdUUID& ost_id, const RawstdUUID& plan_id, bool one
) {
    RawstorFrameOstRelease request{};
    request.head = {
        .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_OST_RELEASES, .cid = 0
    };
    memcpy(request.payload.ost_id, ost_id.bytes, sizeof(ost_id.bytes));
    memcpy(request.payload.plan_id, plan_id.bytes, sizeof(plan_id.bytes));
    request.payload.flags = one ? RAWSTOR_OST_RELEASE_ONE : 0;

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OST_RELEASES,
        RAWSTOR_OST_RELEASE_PAGE * sizeof(RawstorFrameOstReleaseEntry)
    );
    if (data.size() % sizeof(RawstorFrameOstReleaseEntry) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    std::vector<OstRelease> ret(
        data.size() / sizeof(RawstorFrameOstReleaseEntry)
    );
    for (size_t i = 0; i < ret.size(); ++i) {
        RawstorFrameOstReleaseEntry entry;
        memcpy(&entry, data.data() + i * sizeof(entry), sizeof(entry));
        memcpy(ret[i].plan_id.bytes, entry.plan_id, sizeof(entry.plan_id));
        memcpy(ret[i].id.bytes, entry.id, sizeof(entry.id));
        ret[i].offset = entry.offset;
    }
    co_return ret;
}

rawstd::Task<void>
Backend::ost_released(const RawstdUUID& ost_id, const RawstdUUID& plan_id) {
    RawstorFrameOstRelease request{};
    request.head = {
        .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_OST_RELEASED, .cid = 0
    };
    memcpy(request.payload.ost_id, ost_id.bytes, sizeof(ost_id.bytes));
    memcpy(request.payload.plan_id, plan_id.bytes, sizeof(plan_id.bytes));

    co_await exchange(&request, sizeof(request), RAWSTOR_CMD_OST_RELEASED, 0);
}

rawstd::Task<std::vector<OstBallot>>
Backend::ost_ballots(const RawstdUUID& ost_id) {
    RawstorFrameOstBallots request{};
    request.head = {
        .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_OST_BALLOTS, .cid = 0
    };
    memcpy(request.payload.ost_id, ost_id.bytes, sizeof(ost_id.bytes));

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OST_BALLOTS,
        RAWSTOR_OST_BALLOT_PAGE * sizeof(RawstorFrameOstBallotEntry)
    );
    if (data.size() % sizeof(RawstorFrameOstBallotEntry) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    std::vector<OstBallot> ret(
        data.size() / sizeof(RawstorFrameOstBallotEntry)
    );
    for (size_t i = 0; i < ret.size(); ++i) {
        RawstorFrameOstBallotEntry entry;
        memcpy(&entry, data.data() + i * sizeof(entry), sizeof(entry));
        OstBallot& out = ret[i];
        out.request = entry.request;
        memcpy(out.plan_id.bytes, entry.plan_id, sizeof(entry.plan_id));
        out.cmd = entry.cmd;
        memcpy(
            out.id.bytes, entry.propose.object_id,
            sizeof(entry.propose.object_id)
        );
        out.offset = entry.propose.chunk_offset;
        out.ballot = entry.propose.ballot;
        out.next = entry.propose.next;
        if (out.cmd == RAWSTOR_CMD_SYNC_ACCEPT) {
            if (int error = rawstor_frame_config_decode(
                    &entry.propose.config, &out.config
                )) {
                RAWSTD_THROW_SYSTEM_ERROR(error);
            }
        }
    }
    co_return ret;
}

rawstd::Task<void>
Backend::ost_vote(const RawstdUUID& ost_id, const OstVote& vote) {
    RawstorFrameOstVote request{};
    request.head = {
        .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_OST_VOTE, .cid = 0
    };
    memcpy(request.payload.ost_id, ost_id.bytes, sizeof(ost_id.bytes));
    request.payload.request = vote.request;
    request.payload.res = -vote.error;
    if (vote.error == 0) {
        request.payload.reply.ok = vote.ok;
        if (int error = rawstor_frame_meta_encode(
                &request.payload.reply.meta, &vote.meta
            )) {
            RAWSTD_THROW_SYSTEM_ERROR(error);
        }
    }

    co_await exchange(&request, sizeof(request), RAWSTOR_CMD_OST_VOTE, 0);
}

rawstd::Task<void> Backend::create(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& sp, RawstorMemberRole member_role,
    const RawstdUUID& owner
) {
    if (member_role != RAWSTOR_MEMBER_DATA || offset != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    // A chunk_size of 0 is one chunk that spans the object. 1 would read as 0
    // on the wire, which carries log2(chunk_size).
    if (sp.size == 0 || sp.chunk_size == 1 ||
        (sp.chunk_size & (sp.chunk_size - 1)) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    RawstorFrameObjPolicy policy = policy_of(sp);

    // Replayed, not re-applied, when this is a retry of a create whose
    // reply got lost (docs/mds.md, "Idempotent mutations"); a retry after
    // the rollback below creates the object afresh.
    co_await _obj_create(
        idempotency_key, id, sp.size, sp.chunk_size, policy, owner
    );

    /* Materialize every chunk object on its OSTs. */
    WireLayout layout = co_await _resolve_object(id, RawstdUUID{});

    // co_await isn't allowed inside a catch block, so the failure is only
    // recorded here; rolling back happens just below, outside the
    // handler.
    std::exception_ptr error;
    try {
        // Target::create() (target.hpp's own doc comment) already fans
        // out across every chunk group in build_target_uris()'s own
        // flat string, and already rolls back whatever chunks it managed
        // to create before a later one's own failure -- only the object
        // layout registration itself is left for this call to roll back.
        co_await Target(build_target_uris(layout, RawstdUUID{}))
            .create(
                _queue, object_spec(layout), owner,
                chunk_memberships(layout, 0, layout.chunks.size())
            );
    } catch (...) {
        error = std::current_exception();
    }

    if (error) {
        try {
            // Applied once, never retried, so it needs no idempotency
            // key of its own (a nil one is never recorded or replayed).
            co_await _obj_remove(RawstdUUID{}, id);
        } catch (const std::exception& e) {
            rawstd_error("Failed to rollback object: %s\n", e.what());
        }
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> Backend::remove_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t,
    const RawstdUUID& version_id
) {
    co_await _remove_version(idempotency_key, id, version_id);
}

rawstd::Task<void> Backend::remove(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t
) {
    /*
     * The versions go first, each exactly as remove_version() removes it:
     * unregistered at the MDS, then destroyed on the members it recorded,
     * which are found through the object's layout -- still there at this
     * point. A crash in between leaves the object registered with the
     * versions that remain, and a retry removes those.
     */
    std::vector<RawstdUUID> versions;
    try {
        versions = co_await _obj_list_versions(id);
    } catch (const std::system_error& e) {
        /* Already gone: _obj_remove() below replays or reports it. */
        if (e.code().value() != ENOENT) {
            throw;
        }
    }
    for (const RawstdUUID& version_id : versions) {
        RawstdUUID key;
        if (rawstd_uuid7_init(&key) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        try {
            co_await _remove_version(key, id, version_id);
        } catch (const std::system_error& e) {
            if (e.code().value() != ENOENT) {
                throw;
            }
        }
    }

    /*
     * Then unregister the object (docs/mds.md, deletion order): an
     * unregistered layout means no new opens while the chunks below are
     * destroyed. The MDS still refuses with EBUSY -- before any data is
     * touched -- if a version was created since the versions above were
     * removed. A crash in between leaves unregistered chunk objects: the
     * same garbage class as a crashed version removal. The layout to destroy
     * comes back with the reply -- also on a retry whose first reply got
     * lost, when the object is already gone (the MDS replays it by
     * idempotency_key).
     */
    WireLayout layout = co_await _obj_remove(idempotency_key, id);

    // A missing voter occupies a quorum position but has no copy to delete.
    auto copies = build_target_uris(layout, RawstdUUID{});
    std::erase_if(copies, [](const auto& uri) {
        return uri.scheme() == "missing";
    });
    co_await rawstd::gather(copies.size(), [&](size_t i) {
        return remove_copy(_queue, copies[i]);
    });
}

rawstd::Task<void> Backend::resize(
    const RawstdUUID&, const RawstdUUID& id, uint64_t, uint64_t new_size
) {
    if (new_size == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    /* For the chunk_size to validate new_size against. */
    WireLayout before = co_await _resolve_object(id, RawstdUUID{});

    // Growth only ever adds whole chunks (create()'s own invariant: every
    // chunk is exactly chunk_size), and an object without a chunk_size
    // has no chunk to grow by at all.
    if (before.chunk_size == 0) {
        rawstd_error("A one-chunk object cannot be resized\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (new_size % before.chunk_size != 0) {
        rawstd_error(
            "New size (%llu) is not a multiple of chunk_size (%llu)\n",
            static_cast<unsigned long long>(new_size),
            static_cast<unsigned long long>(before.chunk_size)
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // The second round follows one that finished an abort left half done.
    for (int round = 0; round < 2; ++round) {
        // An id of its own for every start: the copies a given up operation
        // may still release name that one, never its successor.
        const Operation operation =
            co_await operation_start_resize(id, draw_key(), new_size);
        const RawstdUUID operation_id = operation.operation_id;
        // The object has that size already.
        if (operation.state == OperationState::DONE) {
            break;
        }

        // Resolved while the operation holds the object, so that the chunks
        // between the two are the ones it adds.
        WireLayout current = co_await _resolve_object(id, RawstdUUID{});
        WireLayout reserved = co_await _resolve_object(id, RawstdUUID{}, true);
        const uint64_t first = current.chunks.size();
        // The reservation answered is the one the object has now, which is
        // another operation's if ours is over: nothing of it is ours to make.
        bool ours = true;
        for (uint64_t i = first; i < reserved.chunks.size() && ours; ++i) {
            ours = rawstd_uuid_cmp(
                       &reserved.memberships[i].plan_id, &operation_id
                   ) == 0;
        }
        if (!ours) {
            break;
        }

        if (operation.state == OperationState::ABORTING) {
            co_await _abandon_resize(id, operation_id, reserved, first);
            continue;
        }

        std::exception_ptr error;
        try {
            co_await _materialize_chunks(
                reserved, first, operation.account_id, operation_id
            );
        } catch (...) {
            error = std::current_exception();
        }
        if (error) {
            // The resize does not happen: the object takes other changes
            // again, and a repeat places the chunks anew.
            try {
                co_await _abandon_resize(id, operation_id, reserved, first);
            } catch (const std::exception& e) {
                rawstd_error("Resize abort: %s\n", e.what());
            }
            std::rethrow_exception(error);
        }

        try {
            co_await _obj_operation_step(
                RAWSTOR_CMD_OBJ_OPERATION_FINISH, id, operation_id
            );
        } catch (const std::system_error& e) {
            // Another operation follows ours: the size below tells what
            // came of it.
            if (e.code().value() != ESTALE) {
                throw;
            }
        }
        break;
    }

    // The size says whether the chunks were published, whoever finished.
    WireLayout after = co_await _resolve_object(id, RawstdUUID{});
    if (after.logical_size < new_size) {
        RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
    }
}

rawstd::Task<void> Backend::_materialize_chunks(
    const WireLayout& reserved, uint64_t first, const RawstdUUID& owner,
    const RawstdUUID& operation_id
) {
    const uint64_t end = reserved.chunks.size();
    if (first >= end) {
        co_return;
    }

    /*
     * One copy at a time. A copy that is there already is this chunk's when
     * its record names the operation, or when it has no record yet and is what
     * the chunk takes, the owner included. Any other was left by a given up
     * resize: it is released on its own plan's behalf and made anew. That
     * takes a chunk seen, after the copy was read, to be unpublished and still
     * reserved by this operation: no plan of the chunk or of a later resize
     * has named the copy then, so the plan read is of an operation that
     * published nothing, and the release takes no copy that a layout has,
     * however late it arrives.
     */
    for (uint64_t i = first; i < end; ++i) {
        const uint64_t offset = i * reserved.chunk_size;
        const RawstorObjectSpec spec = chunk_spec(reserved);
        for (const auto& member : reserved.chunks[i]) {
            auto slot = co_await Slot::create(_queue, slot_location(member));
            std::exception_ptr error;
            try {
                auto create = [&]() -> rawstd::Task<bool> {
                    try {
                        co_await slot->create(
                            reserved.id, offset, spec, member.member_role, owner
                        );
                    } catch (const std::system_error& e) {
                        if (e.code().value() != EEXIST) {
                            throw;
                        }
                        co_return false;
                    }
                    co_return true;
                };
                if (!co_await create()) {
                    auto metas = co_await slot->meta(reserved.id, offset);
                    if (metas.empty()) {
                        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                    }
                    const RawstorObjectMeta& meta = metas.front();
                    const bool recorded = meta.config.epoch != 0;
                    const RawstdUUID plan =
                        uuid_from_bytes(meta.config.plan_id);
                    const bool ours =
                        recorded && rawstd_uuid_cmp(&plan, &operation_id) == 0;
                    const bool blank =
                        !recorded && meta.member_role == member.member_role &&
                        meta.spec.size == spec.size &&
                        meta.spec.width == spec.width &&
                        memcmp(
                            meta.account_id, owner.bytes, sizeof(owner.bytes)
                        ) == 0;
                    if (!ours && !blank) {
                        const WireLayout published =
                            co_await _resolve_object(reserved.id, RawstdUUID{});
                        const WireLayout now = co_await _resolve_object(
                            reserved.id, RawstdUUID{}, true
                        );
                        if (published.logical_size > offset ||
                            i >= now.memberships.size() ||
                            rawstd_uuid_cmp(
                                &now.memberships[i].plan_id, &operation_id
                            ) != 0) {
                            // Nothing left to make: the finish of the
                            // operation tells how it ended.
                            co_await slot->close();
                            co_return;
                        }
                        // A plan of no copy takes one with no record only.
                        try {
                            co_await slot->release(
                                reserved.id, offset,
                                recorded ? plan : draw_key()
                            );
                        } catch (const std::system_error& e) {
                            // Gone, or made anew since it was read.
                            if (e.code().value() != ENOENT &&
                                e.code().value() != ESTALE) {
                                throw;
                            }
                        }
                        co_await create();
                    }
                }
            } catch (...) {
                error = std::current_exception();
            }
            co_await slot->close();
            if (error) {
                std::rethrow_exception(error);
            }
        }
    }

    // The registers start at the membership records. Every attempt of the
    // operation writes the same first value (the generation comes from its
    // id), and a register a writer has meanwhile started is left to it.
    std::vector<rawstd::URI> uris;
    for (uint64_t i = first; i < end; ++i) {
        std::vector<rawstd::URI> chunk = chunk_targets(reserved, i);
        uris.insert(uris.end(), chunk.begin(), chunk.end());
    }
    co_await Target(uris).initialize(
        _queue, chunk_memberships(reserved, first, end),
        resize_generation(operation_id)
    );
}

rawstd::Task<void> Backend::_abandon_resize(
    const RawstdUUID& id, const RawstdUUID& operation_id,
    const WireLayout& reserved, uint64_t first
) {
    // Once aborting, no finish publishes these chunks.
    const OperationState state = co_await _obj_operation_step(
        RAWSTOR_CMD_OBJ_OPERATION_ABORT, id, operation_id
    );
    if (state != OperationState::ABORTING) {
        co_return;
    }

    /*
     * Released on the operation's behalf: what another resize has since made
     * under the same names stays. Best effort: a copy that cannot be reached
     * is left behind.
     */
    for (uint64_t i = first; i < reserved.chunks.size(); ++i) {
        const uint64_t offset = i * reserved.chunk_size;
        for (const auto& member : reserved.chunks[i]) {
            try {
                auto slot =
                    co_await Slot::create(_queue, slot_location(member));
                std::exception_ptr error;
                try {
                    co_await slot->release(reserved.id, offset, operation_id);
                } catch (...) {
                    error = std::current_exception();
                }
                co_await slot->close();
                if (error) {
                    std::rethrow_exception(error);
                }
            } catch (const std::system_error& e) {
                const int code = e.code().value();
                if (code != ENOENT && code != ESTALE) {
                    rawstd_error("Resize abort: %s\n", e.what());
                }
            }
        }
    }

    co_await _obj_operation_step(
        RAWSTOR_CMD_OBJ_OPERATION_FINISH, id, operation_id
    );
}

// OBJ_TRANSFER: the owner the object has when the MDS answers. Sent again with
// the same idempotency_key it applies nothing and reads the owner as it is
// then.
rawstd::Task<RawstdUUID> Backend::_obj_transfer(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& owner
) {
    RawstorFrameObjOp request{
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_OBJ_TRANSFER,
                .cid = 0,
            },
        .payload = {
            .id = {}, .idempotency_key = {}, .version_id = {}, .val = 0
        },
    };
    uuid_to_bytes(id, request.payload.id);
    uuid_to_bytes(idempotency_key, request.payload.idempotency_key);
    uuid_to_bytes(owner, request.payload.version_id);

    std::vector<unsigned char> data = co_await exchange(
        &request, sizeof(request), RAWSTOR_CMD_OBJ_TRANSFER,
        sizeof(RawstorFrameObjTransferredPayload)
    );
    if (data.size() != sizeof(RawstorFrameObjTransferredPayload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    RawstorFrameObjTransferredPayload out;
    memcpy(&out, data.data(), sizeof(out));
    RawstdUUID ret;
    memcpy(ret.bytes, out.account_id, sizeof(ret.bytes));
    co_return ret;
}

// Records `owner` with every member of the chunks of `layout` from
// `first_chunk` up to `end_chunk`, one at a time. With `only_if_different`
// a member that already records it is not written, which takes no
// administrator.
rawstd::Task<void> Backend::_set_members_owner(
    const WireLayout& layout, uint64_t first_chunk, uint64_t end_chunk,
    const RawstdUUID& owner, bool only_if_different
) {
    bool unaddressed = false;
    for (uint64_t i = first_chunk; i < end_chunk; ++i) {
        for (const auto& member : layout.chunks[i]) {
            // A member the topology has no address for cannot be reached:
            // the others are done first, then the transfer fails, so that
            // the caller does not take it for complete.
            if (member.location.empty()) {
                unaddressed = true;
                continue;
            }
            auto slot = co_await Slot::create(_queue, slot_location(member));
            std::exception_ptr error;
            try {
                bool current = false;
                if (only_if_different) {
                    auto metas =
                        co_await slot->meta(layout.id, i * layout.chunk_size);
                    current =
                        !metas.empty() && memcmp(
                                              metas.front().account_id,
                                              owner.bytes, sizeof(owner.bytes)
                                          ) == 0;
                }
                if (!current) {
                    co_await slot->set_owner(
                        layout.id, i * layout.chunk_size, owner
                    );
                }
            } catch (...) {
                error = std::current_exception();
            }
            co_await slot->close();
            if (error) {
                std::rethrow_exception(error);
            }
        }
    }
    if (unaddressed) {
        rawstd_error("transfer: a member of the object has no address\n");
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
}

// Two transfers of one object can reach the MDS in one order and their members
// in another, so the members are not taken for done until the MDS, asked again
// after they were written, still has the owner they were written with: if it
// has another by then, that is the owner they are written with next. Whoever
// writes a member last has read the MDS after it, so they agree in the end.
rawstd::Task<void> Backend::set_owner(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t,
    const RawstdUUID& owner
) {
    RawstdUUID written = co_await _obj_transfer(idempotency_key, id, owner);

    // A transfer storm can go on, but not forever.
    const unsigned int max_rounds = 16;
    for (unsigned int round = 0; round < max_rounds; ++round) {
        WireLayout layout = co_await _resolve_object(id, RawstdUUID{});
        co_await _set_members_owner(layout, 0, layout.chunks.size(), written);

        RawstdUUID current = co_await _obj_transfer(idempotency_key, id, owner);
        if (rawstd_uuid_cmp(&current, &written) == 0) {
            co_return;
        }
        written = current;
    }
    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&version_id)) {
        /* nil is the live version, never a created one. */
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    WireLayout layout = co_await _resolve_object(id, RawstdUUID{});

    /*
     * The id is reserved before the first copy (docs/mds.md, "Versions"): a
     * copy found under it below was taken by this call, not by an earlier one
     * that did not live to clean up. A retry of this call holds the id by the
     * same idempotency_key, and none follows one that copied anything.
     */
    co_await _obj_begin_version(idempotency_key, id, version_id);

    /*
     * The write barrier (docs/mds.md, "Versions"): every DATA member of
     * every chunk, frozen in parallel -- their leases tick meanwhile -- all
     * or none.
     */
    std::vector<Target> barrier;
    for (uint64_t i = 0; i < layout.chunks.size(); ++i) {
        for (const WireSlot& slot : layout.chunks[i]) {
            if (slot.location.empty() ||
                slot.member_role == RAWSTOR_MEMBER_WITNESS) {
                continue;
            }
            barrier.emplace_back(
                std::vector<rawstd::URI>{chunk_slot_target(
                    layout.id, i, slot, layout.chunk_size, version_id
                )}
            );
        }
    }
    std::vector<rawstd::Task<void>> freezes;
    freezes.reserve(barrier.size());
    for (const Target& t : barrier) {
        freezes.push_back(
            t.freeze(_queue, version_freeze_lease(layout.chunks.size()))
        );
    }
    std::vector<size_t> frozen;
    std::exception_ptr error;
    for (size_t i = 0; i < barrier.size(); ++i) {
        try {
            co_await freezes[i];
            frozen.push_back(i);
        } catch (...) {
            if (!error) {
                error = std::current_exception();
            }
        }
    }

    std::vector<mds::WireVersionMember> members;
    std::vector<Target> copies;
    bool copying = !error;
    if (!error) {
        try {
            co_await _copy_version(version_id, layout, members, copies);
        } catch (...) {
            error = std::current_exception();
        }
    }

    /* Writers resume whether or not the version was taken. */
    std::exception_ptr thaw_error;
    for (size_t i : frozen) {
        try {
            co_await barrier[i].thaw(_queue);
        } catch (const std::exception& e) {
            rawstd_error("Version thaw: %s\n", e.what());
            if (!thaw_error) {
                thaw_error = std::current_exception();
            }
        }
    }
    /*
     * A THAW that did not succeed -- the lease ran out (ESTALE), or the
     * member could not be asked at all -- leaves it unknown whether writes
     * were let through before every copy existed: not a consistent point.
     */
    if (!error) {
        error = thaw_error;
    }

    // Registered only now that every member kept the barrier to the end. The
    // MDS refuses it if a chunk's members changed since they were resolved.
    bool committing = !error;
    bool unknown = false;
    if (committing) {
        try {
            co_await _obj_commit_version(
                idempotency_key, id, version_id, members
            );
        } catch (const std::system_error& e) {
            // Only the MDS's refusals count as one. ECANCELED does not: it
            // is the queue's own as well, with the request already sent.
            const int code = e.code().value();
            unknown = code != EBUSY && code != ESTALE && code != EINVAL &&
                      code != ENOENT && code != EEXIST;
            error = std::current_exception();
        }
    }

    if (!error) {
        co_await _commit_version(copies, layout.logical_size);
        co_return;
    }
    // Nothing was copied: the call may be retried as it is.
    if (!copying) {
        std::rethrow_exception(error);
    }

    /*
     * The id stays this call's, so its copies are no version unless this
     * call's commit registered them. Those of an unanswered one stay: it may
     * be on its way still.
     */
    if (unknown) {
        if (co_await _is_registered(id, version_id)) {
            co_await _commit_version(copies, layout.logical_size);
            co_return;
        }
    } else {
        // EEXIST: there is a version under this id, its copies are not to go.
        bool registered = false;
        try {
            std::rethrow_exception(error);
        } catch (const std::system_error& e) {
            registered = e.code().value() == EEXIST && committing;
        } catch (...) {
        }
        if (!registered) {
            for (const Target& t : barrier) {
                try {
                    co_await t.remove(_queue);
                } catch (const std::system_error& e) {
                    if (e.code().value() != ENOENT) {
                        rawstd_error("Version cleanup: %s\n", e.what());
                    }
                }
            }
        }
    }

    // Permanent: the same version id is not to be tried again.
    try {
        std::rethrow_exception(error);
    } catch (const std::system_error& e) {
        if (is_permanent_backend_error(e.code().value())) {
            throw;
        }
        rawstd_error("Version create: %s\n", e.what());
    }
    RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
}

// Marks the copies of the version just registered (docs/mds.md, "A version the
// database lost"). The version is there whatever becomes of the marks.
rawstd::Task<void>
Backend::_commit_version(const std::vector<Target>& copies, uint64_t size) {
    for (const Target& t : copies) {
        try {
            co_await t.commit_version(_queue, size);
        } catch (const std::system_error& e) {
            rawstd_warning("Version mark: %s\n", e.what());
        }
    }
}

rawstd::Task<bool>
Backend::_is_registered(const RawstdUUID& id, const RawstdUUID& version_id) {
    try {
        // A connection of its own: the one in use may be what failed.
        std::shared_ptr<rawstor::Backend> backend =
            co_await rawstor::Backend::create(_queue, location());
        std::exception_ptr error;
        try {
            co_await static_cast<Backend&>(*backend)._resolve_object(
                id, version_id
            );
        } catch (...) {
            error = std::current_exception();
        }
        // The answer stands whatever becomes of the connection.
        try {
            co_await backend->close();
        } catch (const std::system_error& e) {
            rawstd_error("Version check: %s\n", e.what());
        }
        if (error) {
            std::rethrow_exception(error);
        }
    } catch (const std::system_error& e) {
        rawstd_error("Version check: %s\n", e.what());
        co_return false;
    }
    co_return true;
}

rawstd::Task<void> Backend::_copy_version(
    const RawstdUUID& version_id, const WireLayout& layout,
    std::vector<mds::WireVersionMember>& members, std::vector<Target>& copies
) {
    /*
     * Chunks are CoW'd in descending index order (docs/mds.md): a crash
     * midway always leaves a hole at the low indices, so the reconstruct
     * scan can never mistake a partial leftover for a complete
     * (legitimately shorter, pre-resize) version.
     */
    for (uint64_t i = layout.chunks.size(); i-- > 0;) {
        bool any = false;
        std::exception_ptr last_error;
        // Only a current copy is versioned: every one registered holds the
        // same bytes (read under the barrier).
        std::vector<rawstd::URI> current;
        const bool mirrored = layout.chunks[i].size() > 1;
        if (mirrored) {
            std::vector<rawstd::URI> locations;
            for (const WireSlot& slot : layout.chunks[i]) {
                locations.push_back(slot_location(slot));
            }
            current = co_await Chunk::current_copies(
                _queue, locations, layout.id, i * layout.chunk_size, location(),
                layout.memberships[i].phase == RAWSTOR_OBJECT_PHASE_SETTLED
                    ? layout.memberships[i].revision
                    : RawstdUUID{}
            );
        }
        for (const WireSlot& slot : layout.chunks[i]) {
            if (slot.location.empty() ||
                slot.member_role == RAWSTOR_MEMBER_WITNESS) {
                continue;
            }
            if (mirrored && std::none_of(
                                current.begin(), current.end(),
                                [&](const rawstd::URI& copy) {
                                    return copy.str() ==
                                           slot_location(slot).str();
                                }
                            )) {
                continue;
            }
            try {
                Target t({chunk_slot_target(
                    layout.id, i, slot, layout.chunk_size, version_id
                )});
                // `t`'s own path already carries version_id -- Target::
                // create_version()'s own already-bound branch takes it,
                // never create() (create() is only ever for a fresh
                // object, this class's own doc comment).
                try {
                    co_await t.create_version(_queue, /*frozen=*/true);
                } catch (const std::system_error& e) {
                    // Taken by an earlier attempt of this same call: the
                    // MDS holds version_id for it alone.
                    if (e.code().value() != EEXIST) {
                        throw;
                    }
                }
                copies.push_back(t);
                members.push_back(
                    mds::WireVersionMember{
                        i, slot.ost_id, layout.memberships[i].revision
                    }
                );
                any = true;
            } catch (const std::exception& e) {
                rawstd_error(
                    "Version create: chunk %llu, %s: %s\n",
                    static_cast<unsigned long long>(i), slot.location.c_str(),
                    e.what()
                );
                last_error = std::current_exception();
            }
        }
        if (!any) {
            /*
             * Nothing survived this chunk -- the version would be
             * incomplete. Leave whatever native copies already landed on
             * lower-index chunks unregistered for the reconstruct scan
             * (docs/mds.md: "the same garbage class as a crashed
             * deletion") rather than trying to roll them back here.
             * Surfacing the last member's own error (e.g. -ENOTSUP on a
             * file://-backed chunk) is more useful than a generic one.
             */
            if (last_error) {
                std::rethrow_exception(last_error);
            }
            rawstd_error(
                "Version create: chunk %llu has no reachable member\n",
                static_cast<unsigned long long>(i)
            );
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
    }
}

// Fan-out destroy of a previously committed version -- the `version_id`
// branch of remove() above. The MDS unregisters it (no new
// readers) before this returns the recorded member set; the per-member
// destroy below is therefore best-effort cleanup -- a member that can no
// longer be resolved (location changed, OST replaced) is left for the
// reconstruct scan.
rawstd::Task<void> Backend::_remove_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    std::vector<mds::WireVersionMember> members =
        co_await _obj_remove_version(idempotency_key, id, version_id);

    /*
     * The MDS has already unregistered the version above (no new
     * readers); the destroy below is best-effort cleanup on whichever
     * members it recorded -- a member that no longer resolves (location
     * changed, OST replaced) is left for the reconstruct scan.
     */
    WireLayout layout = co_await _resolve_object(id, RawstdUUID{});

    std::exception_ptr error;
    for (const mds::WireVersionMember& m : members) {
        if (m.logical_index >= layout.chunks.size()) {
            continue;
        }
        const std::vector<WireSlot>& slots = layout.chunks[m.logical_index];
        auto it =
            std::find_if(slots.begin(), slots.end(), [&m](const WireSlot& s) {
                return memcmp(
                           s.ost_id.bytes, m.ost_id.bytes,
                           sizeof(m.ost_id.bytes)
                       ) == 0;
            });
        if (it == slots.end() || it->location.empty()) {
            rawstd_error(
                "Version remove: chunk %llu member no longer resolvable\n",
                static_cast<unsigned long long>(m.logical_index)
            );
            continue;
        }
        try {
            Target t({chunk_slot_target(
                layout.id, m.logical_index, *it, layout.chunk_size, version_id
            )});
            co_await t.remove(_queue);
        } catch (const std::exception& e) {
            rawstd_error("Version remove: %s\n", e.what());
            error = std::current_exception();
        }
    }
    if (error) {
        std::rethrow_exception(error);
    }
}

// Resolves `offset` to one of this object's own real chunks, then
// queries every one of that chunk's own real member locations
// concurrently through Target's own resolve_meta() (target.cpp): every
// location queried, a zero-filled entry for one that doesn't answer. A
// non-nil `version_id` resolves that version's own layout and members.
// Every location here is already a bare ost:// member, never itself
// mds://, so there's no further flattening to do. `offset` not landing on a
// real chunk boundary (including a WireLayout whose own chunk_size is somehow
// 0) is -ENOENT, same as a plain target's own chunk_uris_at_offset()
// (target.cpp) finding no chunk there. A member persists only its own chunk's
// shape, not the object's placement policy, so every answering entry gets
// failure_domain/stripe_width from the layout -- which is also what
// rawstor_target_spec() reports, through resolve_spec().
rawstd::Task<std::vector<RawstorObjectMeta>> Backend::meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    WireLayout layout = co_await _resolve_object(id, version_id);
    uint64_t index = chunk_index_at(layout, offset);
    std::vector<RawstorObjectMeta> ret = co_await resolve_meta(
        _queue, chunk_locations(layout, index), id, offset, version_id
    );
    for (RawstorObjectMeta& m : ret) {
        if (m.state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            m.spec.failure_domain = layout.policy.failure_domain;
            m.spec.stripe_width = layout.policy.stripe_width;
        }
    }
    co_return ret;
}

// The MDS's own version registry for the whole object -- a version
// covers every chunk, so `offset` plays no part.
rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID& id, uint64_t) {
    co_return co_await _obj_list_versions(id);
}

rawstd::Task<bool> Backend::sync_prepare(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot& ballot,
    bool proposed, RawstorObjectMeta& meta
) {
    return _wire_sync_prepare(id, offset, ballot, proposed, meta);
}

rawstd::Task<bool> Backend::sync_accept(
    const RawstdUUID& id, uint64_t offset, uint8_t member_index,
    const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
    const RawstorObjectConfig& config, bool proposed, RawstorObjectMeta& meta
) {
    return _wire_sync_accept(
        id, offset, member_index, ballot, next, config, proposed, meta
    );
}

rawstd::Task<void>
Backend::set_object(const RawstdUUID&, const RawstdUUID&, uint64_t, int) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return;
}

rawstd::Task<std::vector<rawstd::URI>>
Backend::resolve_targets(const RawstdUUID& id, const RawstdUUID& version_id) {
    WireLayout layout = co_await _resolve_object(id, version_id);
    co_return build_target_uris(layout, version_id);
}

rawstd::Task<WireShape>
Backend::resolve_shape(const RawstdUUID& id, const RawstdUUID& version_id) {
    const WireLayout layout = co_await _resolve_object(id, version_id);
    co_return WireShape{
        layout.logical_size, layout.chunk_size, layout.policy.width
    };
}

rawstd::Task<void> Backend::close() {
    co_await _wire_close();
}

rawstd::Task<void> Backend::leave() {
    co_return;
}

// The MDS keeps no object data: it is a placement authority, and an
// object's I/O goes to its members (resolve_targets()).
rawstd::Task<size_t> Backend::pread(void*, size_t, uint64_t, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t>
Backend::preadv(iovec*, unsigned int, size_t, uint64_t, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t> Backend::pwrite(
    const void*, size_t, uint64_t, bool, uint64_t, std::optional<uint64_t>*
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t>
Backend::resync_pwrite(const void*, size_t, uint64_t, bool, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t> Backend::pwritev(
    const iovec*, unsigned int, size_t, uint64_t, bool, uint64_t,
    std::optional<uint64_t>*
) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t> Backend::discard(size_t, uint64_t, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t>
Backend::write_zeroes(size_t, uint64_t, bool, bool, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<size_t>
Backend::resync_write_zeroes(size_t, uint64_t, bool, bool, uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return 0;
}

rawstd::Task<void> Backend::flush(uint64_t) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    co_return;
}

} // namespace mds
} // namespace rawstor
