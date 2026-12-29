#ifndef RAWSTOR_MDS_BACKEND_HPP
#define RAWSTOR_MDS_BACKEND_HPP

#include "wire_backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/target.h>

#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <cstdint>

namespace rawstor {

class Target;
namespace mds {

struct WireSlot {
    uint8_t slot_index;
    RawstdUUID ost_id;
    std::string location; /* location URI; empty = unresolved */
    RawstorMemberRole member_role = RAWSTOR_MEMBER_DATA;
    bool voter = false;
    bool prev_voter = false;
};

/* A chunk's membership record, as RESOLVE_OBJECT names it (a nil revision:
 * none). */
struct WireMembership {
    RawstdUUID revision{};
    RawstorObjectMembershipPhase phase = RAWSTOR_OBJECT_PHASE_SETTLED;
    RawstdUUID plan_id{};
};

/* One chunk's membership record with its slots, by exact revision. */
struct WireChunkMembership {
    WireMembership membership;
    std::vector<WireSlot> slots;
};

/* A copy an ended plan left behind, of those PLAN_RELEASES reports. */
struct WireRelease {
    RawstdUUID plan_id;
    uint64_t offset;
    // The OST and its address; only these fields of the slot are set.
    WireSlot slot;
};

struct WireShape {
    uint64_t size;
    uint64_t chunk_size;
    // The number of data copies the object's chunks are to have.
    uint8_t width;
};

struct WireLayout {
    RawstdUUID id;
    uint64_t logical_size;
    uint64_t chunk_size;
    RawstorFrameObjPolicy policy;
    uint64_t revision;
    std::vector<std::vector<WireSlot>> chunks;
    std::vector<WireMembership> memberships;
};

/* One chunk copy holding a version. */
struct WireVersionMember {
    uint64_t logical_index;
    RawstdUUID ost_id;
    /* The chunk's membership record the copy was taken under. */
    RawstdUUID revision{};
};

/* Where the copy of `slot` is served: its own location, an mds:// one as the
 * ost:// of the same endpoint. Missing recovery members have no backend.
 * EIO for other slots the MDS could not resolve. */
rawstd::URI slot_location(const WireSlot& slot);

/*
 * mds:// object storage backend: the control-plane client of one MDS.
 *
 * Location URI: mds://host:port
 *
 * A peer of file/lvm/ost/zfs::Backend as far as Slot is concerned, but it
 * holds no data and serves no data-path I/O (every such method fails with
 * ENOTSUP). `mds://host:port/<id>` names a whole object whose chunk layout
 * lives on the MDS: resolve_targets() turns it into the ordinary
 * multi-chunk target string of that object's real members (see target.hpp),
 * which Target::open() then opens like any other -- the object's I/O never
 * passes through this backend. Whole-object operations (create, resize,
 * remove, versions) are MDS commands plus a fan-out to the members.
 */
class Backend final : public wire::Backend {
private:
    // OBJ commands share the member transport and preserve caller mutation IDs.
    rawstd::Task<uint64_t> _obj_create(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t logical_size, uint64_t chunk_size,
        const RawstorFrameObjPolicy& policy, const RawstdUUID& owner
    );

    // `resizing`: with the chunks a resize in progress has reserved.
    rawstd::Task<WireLayout> _resolve_object(
        const RawstdUUID& id, const RawstdUUID& version_id,
        bool resizing = false
    );

    // OBJ_OPERATION_START of `payload`, under an idempotency key of its own.
    rawstd::Task<Operation> _obj_operation_start(
        RawstorFrameObjOperationPayload payload, std::string from = {},
        std::string to = {}
    );

    // OBJ_OPERATION_ABORT or OBJ_OPERATION_FINISH.
    rawstd::Task<OperationState> _obj_operation_step(
        RawstorCommandType cmd, const RawstdUUID& id,
        const RawstdUUID& operation_id
    );

    // OBJ_PLAN_PUBLISH, OBJ_PLAN_CLOSE or OBJ_PLAN_ABORT.
    rawstd::Task<PlanState> _obj_plan_step(
        RawstorCommandType cmd, const RawstdUUID& plan_id, uint64_t generation
    );

    // The volumes and registers of the chunks of `reserved` from `first` on,
    // for the resize `operation_id`.
    rawstd::Task<void> _materialize_chunks(
        const WireLayout& reserved, uint64_t first, const RawstdUUID& owner,
        const RawstdUUID& operation_id
    );

    // Gives up the resize `operation_id`: the chunks of `reserved` from
    // `first` on go, unless it has been finished meanwhile.
    rawstd::Task<void> _abandon_resize(
        const RawstdUUID& id, const RawstdUUID& operation_id,
        const WireLayout& reserved, uint64_t first
    );

    rawstd::Task<RawstdUUID> _obj_transfer(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& owner
    );

    rawstd::Task<void> _set_members_owner(
        const WireLayout& layout, uint64_t first_chunk, uint64_t end_chunk,
        const RawstdUUID& owner, bool only_if_different = false
    );

    /* Returns the layout the object had, for the fan-out destroy. */
    rawstd::Task<WireLayout>
    _obj_remove(const RawstdUUID& idempotency_key, const RawstdUUID& id);

    /*
     * Registers the version; version_id is the caller's own already-
     * generated version id (like every object id). Returns the bumped
     * revision.
     */
    rawstd::Task<uint64_t> _obj_commit_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id,
        const std::vector<WireVersionMember>& members
    );

    /* Every version registered for `id`, in no particular order. */
    rawstd::Task<std::vector<RawstdUUID>>
    _obj_list_versions(const RawstdUUID& id);

    /* Reserves `version_id` for the creation named by `idempotency_key`
     * (EEXIST for one that is in use or ever was). */
    rawstd::Task<void> _obj_begin_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id
    );

    /* Unregisters and returns the member set for the fan-out destroy. */
    rawstd::Task<std::vector<WireVersionMember>> _obj_remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id
    );

    rawstd::Task<void>
    _commit_version(const std::vector<Target>& copies, uint64_t size);

    // Whether the MDS has `version_id` as a version, asked on a connection of
    // its own: false as well if it could not be asked.
    rawstd::Task<bool>
    _is_registered(const RawstdUUID& id, const RawstdUUID& version_id);

    rawstd::Task<void> _connect() override;

    // The CoW of each chunk for create_version() below, which holds every
    // member's write barrier: fills `members` with the copies there are.
    rawstd::Task<void> _copy_version(
        const RawstdUUID& version_id, const WireLayout& layout,
        std::vector<mds::WireVersionMember>& members,
        std::vector<Target>& copies
    );

    // Shared by remove_version() below.
    rawstd::Task<void> _remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id
    );

public:
    Backend(Private p, rawio::Queue& queue, const rawstd::URI& location);

    // Id-filtered form only (a nil `id` is ENOTSUP): that one object's
    // own real chunk offsets, off its own WireLayout.
    rawstd::Task<void> list_chunks(
        RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
        RawstdUUID& token, std::optional<RawstdUUID> account = std::nullopt,
        RawstdUUID version_id = {}, std::string held_by = {}
    ) override;

    rawstd::Task<WireChunkMembership> resolve_membership(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
    ) override;

    rawstd::Task<Operation> operation_start_migrate(
        const RawstdUUID& id, const RawstdUUID& operation_id,
        const std::string& from, const std::string& to
    ) override;

    rawstd::Task<Operation> operation_start_mirrors(
        const RawstdUUID& id, const RawstdUUID& operation_id, uint8_t width
    ) override;

    rawstd::Task<Operation> operation_start_resize(
        const RawstdUUID& id, const RawstdUUID& operation_id, uint64_t size
    ) override;

    rawstd::Task<OperationState> operation_abort(
        const RawstdUUID& id, const RawstdUUID& operation_id
    ) override;

    rawstd::Task<OperationState> operation_finish(
        const RawstdUUID& id, const RawstdUUID& operation_id
    ) override;

    rawstd::Task<Plan> plan_create(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
        const RawstdUUID& owner
    ) override;

    rawstd::Task<PlanState>
    plan_publish(const RawstdUUID& plan_id, uint64_t generation) override;

    rawstd::Task<PlanState>
    plan_close(const RawstdUUID& plan_id, uint64_t generation) override;

    rawstd::Task<PlanState>
    plan_abort(const RawstdUUID& plan_id, uint64_t generation) override;

    rawstd::Task<OperationState>
    plan_renew(const RawstdUUID& plan_id, uint64_t generation) override;

    rawstd::Task<std::vector<mds::WireRelease>>
    plan_releases(const RawstdUUID& id) override;

    rawstd::Task<void>
    plan_released(const RawstdUUID& plan_id, const RawstdUUID& ost_id) override;

    // Makes `owner` the owner of the whole object: the MDS first, then every
    // member's own record, one at a time, and again until the MDS still has the
    // owner they were written with, which another transfer meanwhile can
    // change. Repeating it after a failure finishes the job.
    rawstd::Task<void> set_owner(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& owner
    ) override;

    // One page of the locations of the MDS's topology.
    rawstd::Task<void> list_locations(
        unsigned int limit, std::vector<std::string>& locations,
        RawstdUUID& token
    ) override;

    rawstd::Task<OstRegistered>
    register_ost(const OstRegistration& registration) override;

    rawstd::Task<std::vector<OstRelease>> ost_releases(
        const RawstdUUID& ost_id, const RawstdUUID& plan_id, bool one
    ) override;
    rawstd::Task<void>
    ost_released(const RawstdUUID& ost_id, const RawstdUUID& plan_id) override;

    rawstd::Task<std::vector<OstBallot>>
    ost_ballots(const RawstdUUID& ost_id) override;
    rawstd::Task<void>
    ost_vote(const RawstdUUID& ost_id, const OstVote& vote) override;

    // DATA creates a whole placed object; WITNESS creates one metadata member.
    rawstd::Task<void> create(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstorObjectSpec& sp,
        RawstorMemberRole member_role, const RawstdUUID& owner
    ) override;

    // Unregisters and destroys the whole object (docs/mds.md, deletion
    // order). The MDS unregisters first (no new readers), before this
    // returns; the per-chunk destroy that follows is therefore
    // best-effort cleanup -- a member that can no longer be resolved
    // (location changed, OST replaced) is left for the reconstruct scan.
    rawstd::Task<void> remove(
        const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset
    ) override;

    // Removes one previously committed version, via _remove_version()
    // above. Same MDS-unregisters-first, best-effort per-chunk cleanup
    // convention as remove() above.
    rawstd::Task<void> remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    // `offset` is always 0 here -- a single mds:// URI is never
    // itself split into chunks (chunking happens one level down, inside
    // the object) -- see rawstor::Backend::resize()'s own doc comment.
    rawstd::Task<void> resize(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, uint64_t new_size
    ) override;

    // MDS-orchestrated version (docs/mds.md, "Versions (stage 2)"):
    // `version_id` is the caller's own already-generated version id (like
    // every object id -- client-generated, single point of generation,
    // rawstor_target_create_version(), target.h). There is no separate
    // "assign" step: a client-generated id can never collide with a
    // crashed attempt's leftovers, so there's nothing for the MDS to
    // reserve ahead of time.
    // backend-CoWs every reachable chunk member under it (descending
    // logical index, so a crash midway always leaves a hole at the low
    // indices -- the reconstruct scan tells that apart from a
    // legitimately shorter, pre-resize version), then registers the
    // surviving membership under the revisions it was resolved with. v1 caveat
    // (see the design doc): assumes no concurrent writer -- see below. `offset`
    // is always 0, same reason as resize() above.
    //
    // The write barrier: before any chunk is touched, every DATA member of
    // every chunk is frozen (RAWSTOR_CMD_FREEZE, Target::freeze()) with the
    // version id as the holder's token -- new writes wait, admitted ones are
    // drained and flushed -- and they are thawed once every copy is made (or
    // the attempt failed). All chunks are frozen before the first one is
    // CoW'd, so the version is one point in time across the object, not one
    // per chunk. It is registered only after every THAW succeeded: a freeze
    // lease that ran out (ESTALE) leaves no such point. A version that does
    // not get registered, for that or because the MDS refuses it, has its id
    // given up and its copies removed; the call fails for good, with ECANCELED
    // where the cause could have passed.
    rawstd::Task<void> create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    // Resolves `offset` to one of this object's own real chunks (its
    // own WireLayout), then reports every one of that chunk's own real
    // members' real mirror consistency state -- querying every one of
    // that chunk's own real member locations concurrently, the same
    // resolve_meta() (target.hpp) a plain target's mirror set uses.
    // `id`/`offset` at the
    // *outer* Target level (Slot::open()/Chunk::create(), see this
    // class's own doc comment) is always chunk 0's -- the whole object
    // trusted outright there (mirrors == 1 at that level), taking this
    // method's own first entry as its answer (Backend::meta()'s own doc
    // comment).
    rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset) override;

    rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    ) override;

    // MDS holds no copy of its own: it votes in the register as a witness
    // only, and a chunk that is not one fails with ENOENT.

    rawstd::Task<bool> sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, bool proposed,
        RawstorObjectMeta& meta
    ) override;
    rawstd::Task<bool> sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, bool proposed,
        RawstorObjectMeta& meta
    ) override;

    // The MDS holds no object to open: the connection serves them all.
    rawstd::Task<void> set_object(
        const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
        int flags
    ) override;

    // The whole object's current WireLayout (that of `version_id` when it is
    // not nil) as the multi-chunk target string of its real members: every
    // chunk's own member URIs, each one "<ost>/<id>/<offset>[/<version_id>]"
    // (chunk_slot_target() in mds_backend.cpp).
    rawstd::Task<std::vector<rawstd::URI>> resolve_targets(
        const RawstdUUID& id, const RawstdUUID& version_id = {}
    ) override;

    rawstd::Task<mds::WireShape>
    resolve_shape(const RawstdUUID& id, const RawstdUUID& version_id) override;

    rawstd::Task<void> close() override;

    rawstd::Task<void> leave() override;

    rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) override;

    rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) override;

    rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync,
        uint64_t epoch, std::optional<uint64_t>* hash_cache = nullptr
    ) override;

    rawstd::Task<size_t> resync_pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch, std::optional<uint64_t>* hash_cache = nullptr
    ) override;

    rawstd::Task<size_t>
    discard(size_t size, uint64_t offset, uint64_t epoch) override;

    rawstd::Task<size_t> write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> resync_write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<void> flush(uint64_t epoch) override;
};

} // namespace mds
} // namespace rawstor

#endif // RAWSTOR_MDS_BACKEND_HPP
