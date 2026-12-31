#ifndef RAWSTOR_BACKEND_HPP
#define RAWSTOR_BACKEND_HPP

#include <optional>

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include "mds_plan.hpp"
#include "ost_registration.hpp"

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <memory>
#include <string>
#include <vector>

namespace rawstor {
namespace mds {
struct WireChunkMembership;
struct WireRelease;
struct WireShape;
} // namespace mds

// One list_chunks() entry: an id and every offset this one backend holds
// for it (sorted ascending) -- one entry per id, not one per (id,
// offset) pair, since more than one offset can share an id: distinct
// chunks of the same multi-chunk object (docs/concepts.md), or, for an
// mds:// volume specifically, every one of its own chunks (mds::Backend's
// own chunk_slot_target(), docs/mds.md's "Chunk identity": obj_id =
// volume_id). Empty offsets address the object as a whole; {0} addresses
// its chunk at offset zero. An absent object has no entry. `account` is the
// owner of the object, nil for none; a listing of one `id` leaves it nil.
struct ChunkGroup {
    RawstdUUID id;
    std::vector<uint64_t> offsets;
    RawstdUUID account;
};

struct EcUndoItem {
    uint64_t seq = 0;
    uint32_t epoch = 0;
    uint32_t write_set = 0;
    uint32_t lba_au = 0;
    uint16_t len_aus = 0;
    bool zero = false;
};

struct EcUndoReport {
    uint64_t boot_id = 0;
    uint64_t trimmed_seq = 0;
    uint32_t fenced_epoch = 0;
    std::vector<EcUndoItem> entries;
};

class Backend : public std::enable_shared_from_this<Backend> {
private:
    rawstd::URI _location;
    int _fd;

protected:
    struct Private {
        explicit Private() = default;
    };

    rawio::Queue& _queue;

    inline void set_fd(int fd) noexcept { _fd = fd; }

    // Establishes whatever this backend needs before any other call
    // below is usable (e.g. the OST backend's TCP connect + the start of
    // its response demultiplex pump). Called exactly once by create(),
    // before it hands the Backend back.
    virtual rawstd::Task<void> _connect() = 0;

public:
    // Constructs the right backend for `location`'s scheme and
    // _connect()s it -- the returned Backend is immediately usable.
    static rawstd::Task<std::shared_ptr<Backend>> create(
        rawio::Queue& queue, const rawstd::URI& location, bool try_rdma = true
    );
    virtual bool retry_rdma() const noexcept { return true; }

    Backend(Private, rawio::Queue& queue, const rawstd::URI& location);
    Backend(const Backend&) = delete;
    Backend(Backend&&) noexcept = delete;
    virtual ~Backend();
    Backend& operator=(const Backend&) = delete;
    Backend& operator=(Backend&&) = delete;

    std::string str() const;

    // A failed device remains attached until its handles are closed.
    virtual bool device_faulted() const noexcept { return false; }

    // An EIO reply can arrive on a fully operational connection.
    virtual bool receiving_replies() const noexcept { return false; }

    inline const rawstd::URI& location() const noexcept { return _location; }

    inline int fd() const noexcept { return _fd; }

    // Tears down what _connect() set up. Not called implicitly by
    // ~Backend() (a coroutine can't run in a destructor) -- callers that
    // want a graceful async teardown must co_await this themselves.
    virtual rawstd::Task<void> close() = 0;

    // Forwards a clean departure to a remote copy or nested object.
    // For a locally stored copy this is a no-op: Slot owns writer sessions.
    virtual rawstd::Task<void> leave() = 0;

    // Changes the copy's own state only if it still equals expected.
    // Storage backends persist this transition; forwarding backends leave
    // it to the destination's writer sessions.
    virtual rawstd::Task<void> set_state(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue expected, RawstorObjectSyncStateValue state
    ) = 0;

    // `chunks`: overwritten with this page's own ChunkGroups, one per id,
    // each addressing a whole object with empty offsets, or carrying every
    // physical offset this backend holds for that id
    // (ascending, including every chunk of an mds:// volume, now that
    // they all share their volume's own id -- ChunkGroup's own doc
    // comment) -- the caller (Location::list()) combines each one with
    // this backend's own location() to build a Target itself; a single
    // Backend never owns enough context to do that (it doesn't know its
    // sibling mirrors' own URIs). `token`: this call's pagination cursor
    // on entry (the last id already returned), overwritten with the next
    // page's cursor on return (nil once there's nothing left) -- resumes
    // strictly after the id `token` itself names, so `limit` counts ids
    // (ChunkGroups), not individual offsets: a concrete backend never
    // splits one id's own offsets across two pages. A concrete backend
    // implements this by re-deriving its own full, sorted-by-id listing
    // each call and resuming from the first id strictly
    // greater than `token` (e.g. std::upper_bound).
    //
    // A non-nil `id` filters the listing down to that one id (nil lists
    // everything): `chunks` comes back with at most that id's own
    // ChunkGroup -- empty if this backend holds no chunk of it at all --
    // and `token`/`limit` play no part (`token` comes back nil, nothing
    // left to page through). This is how a caller learns every real
    // chunk offset one object has (Target::chunks(),
    // rawstor_target_chunks()) when the target string itself doesn't
    // spell them out -- only an mds:// target asks the backend this way.
    // mds::Backend answers a nil `id` off the MDS's own object table (one
    // group per object, offset 0) and the filtered form off its own
    // WireLayout.
    //
    // An `account` (only with a nil `id`) lists the objects of that account
    // alone, the nil UUID being an account like any other (docs/accounts.md);
    // none lists them all.
    //
    // A non-nil `version_id` (only with a non-nil `id`) lists the chunks
    // that version of `id` has instead of the live ones; ENOTSUP on a
    // backend without versions.
    //
    // A non-empty `held_by` (only with a nil `id`) is the location URI of an
    // entry of an MDS's topology: it lists the objects that have a slot or a
    // version member on it, one group per object with no offsets; ENOENT for
    // a location the topology does not have. Only mds::Backend answers it;
    // every other backend is ENOTSUP.
    virtual rawstd::Task<void> list_chunks(
        RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
        RawstdUUID& token, std::optional<RawstdUUID> account = std::nullopt,
        RawstdUUID version_id = {}, std::string held_by = {}
    ) = 0;

    // Records `owner` as the owner of the copy `id`/`offset` in the copy's own
    // metadata (docs/accounts.md); setting the owner it already has changes
    // nothing. mds::Backend makes `owner` the owner of the whole object, in
    // the MDS and in every member; offset is unused there.
    virtual rawstd::Task<void> set_owner(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& owner
    ) = 0;

    // One page of the location URIs of the MDS's topology, in ascending order
    // of the topology ids of its entries, strictly after `token` (nil = from
    // the start). `token` comes back as the last id of the page while more
    // follow, nil on the last page. A `limit` of 0 is the server's own cap.
    // ENOTSUP elsewhere: only an MDS has a topology.
    virtual rawstd::Task<void> list_locations(
        unsigned int limit, std::vector<std::string>& locations,
        RawstdUUID& token
    );

    // Enters an OST in the topology of the MDS, or keeps it there
    // (OST_REGISTER, docs/mds.md "OST registration"); ENOTSUP elsewhere.
    virtual rawstd::Task<OstRegistered>
    register_ost(const OstRegistration& registration);

    // The copies the OST `ost_id` still has to release (OST_RELEASES): a page
    // of those of the plans after `plan_id`, or with `one` that of `plan_id`
    // alone; and the report that one is gone (OST_RELEASED). ENOTSUP but of an
    // MDS.
    virtual rawstd::Task<std::vector<OstRelease>>
    ost_releases(const RawstdUUID& ost_id, const RawstdUUID& plan_id, bool one);
    virtual rawstd::Task<void>
    ost_released(const RawstdUUID& ost_id, const RawstdUUID& plan_id);

    // The register requests waiting for the copies of the OST `ost_id`
    // (OST_BALLOTS), and the answer to one of them (OST_VOTE). MDS only.
    virtual rawstd::Task<std::vector<OstBallot>>
    ost_ballots(const RawstdUUID& ost_id);
    virtual rawstd::Task<void>
    ost_vote(const RawstdUUID& ost_id, const OstVote& vote);

    // Creates one data or metadata-only witness member. member_role is
    // placement identity, distinct from the chunk-wide specification. `owner`
    // is the account the object belongs to (docs/accounts.md), recorded with it
    // until set_owner() records another. It is never the nil UUID: Slot and
    // the servers refuse that with EINVAL.
    virtual rawstd::Task<void> create(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstorObjectSpec& sp,
        RawstorMemberRole member_role, const RawstdUUID& owner
    ) = 0;

    // Removes the live version of `id`/`offset`. A version
    // previously registered via create_version() below is removed via
    // remove_version() below instead.
    virtual rawstd::Task<void> remove(
        const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset
    ) = 0;

    // remove() bounded by a plan: the copy goes only if its record names
    // `plan_id`, or it has no record yet; ESTALE otherwise. The check and the
    // removal are one operation only under the lock of the copy's record
    // (Slot::release()), or where the copy is served (ost::Backend).
    virtual rawstd::Task<void> release(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& plan_id
    );

    // Removes one version previously registered via create_version()
    // below (`version_id`, never nil -- nil is the live version, removed via
    // remove() above). Default: ENOTSUP, covering file::Backend and
    // lvm::Backend (classic LVM has no thin CoW -- docs/mds.md's own
    // "Versions" section) without each needing its own override;
    // zfs::Backend overrides this with the real thing, mds::Backend
    // overrides it with its own MDS-orchestrated fan-out (see
    // mds_backend.cpp).
    virtual rawstd::Task<void> remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    );

    // The full creation-time shape (size/width/chunk_size) plus this
    // copy's own state and writer count, the chunk's configuration as last
    // set on it (see docs/mirroring.md) and its own member_role -- the one
    // metadata round trip every concrete Backend implements, no separate
    // cheaper variant that only reports a subset (a caller that only wants
    // the spec half, e.g. Target's own spec lookup, just discards the
    // rest).
    //
    // Returns one entry per real member of the chunk at `offset` -- every
    // backend but mds::Backend represents exactly one physical copy of
    // its own, so this is always a single-element vector for them
    // (Target's own resolve_meta(), target.cpp, is what fans out across
    // a plain chunk's own mirror URIs, one single-element Backend::meta()
    // call per URI). Slot::open() -- the "is my one location healthy"
    // question Chunk::create() asks of every location in its own pool --
    // takes this vector's own first entry as that location's answer;
    // every backend but mds::Backend only ever has the one to give
    // anyway. mds::Backend is the one case where a single Backend
    // instance stands for a whole many-chunk object: at a real chunk
    // offset, it resolves that chunk's own real OST members (via its own
    // WireLayout) and reports every one of their real states, via the same
    // direct-to-Slot fan-out (mds_backend.cpp).
    //
    // A non-nil `version_id` reports that version's own copy instead of
    // the live one: its shape as of the version, and whatever sync
    // identity the backend records for it (a version is never opened
    // through the mirror state machine, so nothing acts on it). ENOTSUP
    // on a backend without versions.
    virtual rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    ) = 0;

    // The multi-chunk target string (Target's own doc comment) of the
    // object `id` -- of its `version_id` version when that is not nil --
    // whose layout this backend keeps: every chunk's member URIs, so the
    // caller can open the object's members directly instead of going
    // through this backend. Only a placement authority (mds::Backend) has
    // one to give; default: ENOTSUP. Each URI names, as its `rev` query
    // parameter, the membership revision its chunk has published.
    virtual rawstd::Task<std::vector<rawstd::URI>>
    resolve_targets(const RawstdUUID& id, const RawstdUUID& version_id = {});

    // The size and the chunk size of the object `id`, as the placement
    // authority records them: no member is asked. Default: ENOTSUP.
    virtual rawstd::Task<mds::WireShape>
    resolve_shape(const RawstdUUID& id, const RawstdUUID& version_id = {});

    // The membership record of the live chunk at `offset` of `id` by its exact
    // `revision` (docs/migration.md, "Resolving slots during a change"): its
    // ordered slots, the data ones first, with their roles, addresses and
    // current and previous voters, and its phase. ESTALE for a revision the
    // chunk does not have (retired or never published), ENOENT for an unknown
    // object or chunk, EPROTO for an answer that is another record. A nil
    // revision asks for the published record, whichever it is. Only a
    // placement authority has records to give; default: ENOTSUP.
    virtual rawstd::Task<mds::WireChunkMembership> resolve_membership(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
    );

    // The change of an object's members (docs/migration.md, "MDS side"):
    // the start of an operation on the object `id`, under `operation_id`, or
    // the one the object has when that asks for the same. A placement
    // authority only; default: ENOTSUP.
    virtual rawstd::Task<mds::Operation> operation_start_migrate(
        const RawstdUUID& id, const RawstdUUID& operation_id,
        const std::string& from, const std::string& to
    );

    virtual rawstd::Task<mds::Operation> operation_start_mirrors(
        const RawstdUUID& id, const RawstdUUID& operation_id, uint8_t width
    );

    virtual rawstd::Task<mds::Operation> operation_start_resize(
        const RawstdUUID& id, const RawstdUUID& operation_id, uint64_t size
    );

    virtual rawstd::Task<mds::OperationState>
    operation_abort(const RawstdUUID& id, const RawstdUUID& operation_id);

    virtual rawstd::Task<mds::OperationState>
    operation_finish(const RawstdUUID& id, const RawstdUUID& operation_id);

    // The plan of the chunk at `offset` of `id` under `operation_id`, owned by
    // `owner`: the one the chunk has, if it has one.
    virtual rawstd::Task<mds::Plan> plan_create(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
        const RawstdUUID& owner
    );

    // The steps of the plan `plan_id` under `generation`; the state the plan
    // is in after them.
    virtual rawstd::Task<mds::PlanState>
    plan_publish(const RawstdUUID& plan_id, uint64_t generation);

    virtual rawstd::Task<mds::PlanState>
    plan_close(const RawstdUUID& plan_id, uint64_t generation);

    virtual rawstd::Task<mds::PlanState>
    plan_abort(const RawstdUUID& plan_id, uint64_t generation);

    // Extends the lease of `plan_id` held under `generation`; the state of
    // the plan's operation.
    virtual rawstd::Task<mds::OperationState>
    plan_renew(const RawstdUUID& plan_id, uint64_t generation);

    // The copies the ended plans of the object `id` leave to be released, and
    // the report that one of them, of `plan_id` on `ost_id`, is gone.
    virtual rawstd::Task<std::vector<mds::WireRelease>>
    plan_releases(const RawstdUUID& id);
    virtual rawstd::Task<void>
    plan_released(const RawstdUUID& plan_id, const RawstdUUID& ost_id);

    // The two requests of the chunk's configuration register
    // (docs/multiattach.md, "The register"), applied to this copy's record
    // with the rawstd::caspaxos acceptor rules and persisted before the
    // reply. sync_accept() takes the register's value from `config`.
    // Acceptance is one vote; the caller establishes the register quorum.
    // `member_index` is this copy's position among the chunk's members. A
    // backend that holds no copy of its own rejects register requests with
    // ENOSYS.
    virtual rawstd::Task<bool> sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, bool proposed,
        RawstorObjectMeta& meta
    ) = 0;
    virtual rawstd::Task<bool> sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, bool proposed,
        RawstorObjectMeta& meta
    ) = 0;

    virtual rawstd::Task<RawstorLocationInfo> info() = 0;

    // Binds this Backend to the live version of `id`/`offset` -- data-path
    // methods below need this done first. Also the one operation that
    // actually touches the real store for every backend kind (a
    // blk-backed one's own _open_object(const RawstdUUID&, uint64_t) is
    // lazy -- see blk::Backend's own doc comment -- so nothing before
    // this call genuinely proves the object exists; an ost:// one's is a
    // real wire round trip either way), so a caller that also needs this
    // copy's own meta() (e.g. Slot::open(), see its own doc comment)
    // calls it separately, afterward. A previously created version is
    // bound via set_version() below instead. `flags` is RAWSTOR_READONLY
    // or 0 (<rawstor/target.h>): READONLY opens the object read-only all
    // the way down to the final open (blk-backed: O_RDONLY; ost://: the
    // server's own rawstor_target_open() does the same).
    //
    // `session_id` identifies the client session this open serves. A
    // transport that has sessions sends it, so a replacement connection of
    // the same session can take over the registration of the one it
    // replaces; storage backends ignore it.
    virtual rawstd::Task<void> set_object(
        const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
        int flags
    ) = 0;

    // Same as set_object() above, but binds one previously created
    // version of `object_id`/`offset` (`version_id`, never nil -- see
    // create_version() below, docs/mds.md "Versions") instead of its
    // live version. Default: ENOTSUP, covering file::Backend and
    // lvm::Backend (classic LVM has no thin CoW) without each needing its
    // own override; blk::Backend overrides this for its own subclasses
    // capable of it (currently zfs::Backend only), mds::Backend overrides
    // it with its own MDS-orchestrated fan-out (see mds_backend.cpp).
    virtual rawstd::Task<void> set_version(
        const RawstdUUID& session_id, const RawstdUUID& object_id,
        uint64_t offset, const RawstdUUID& version_id
    );

    // Native CoW version of the live version as `version_id` (never nil --
    // nil is the live version; like every object id, the caller
    // generates it itself before calling, docs/mds.md). Its removal is
    // remove_version() above, called with this same `version_id`. Default:
    // ENOTSUP, covering file::Backend and lvm::Backend (classic LVM has no thin
    // CoW -- docs/mds.md's own "Versions" section) without each needing
    // its own override; zfs::Backend overrides this with the real thing,
    // mds::Backend overrides it with its own MDS-orchestrated fan-out
    // (see mds_backend.cpp).
    virtual rawstd::Task<void> create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    );

    // Marks the version `version_id` of `id`/`offset` as registered
    // (RAWSTOR_CMD_COMMIT_VERSION): meta() of the version reports it. ENOENT if
    // there is no such version. ENOTSUP by default, as create_version().
    virtual rawstd::Task<void> commit_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
        uint64_t size
    );

    // The write barrier of a consistent version (RAWSTOR_CMD_FREEZE/THAW,
    // docs/mds.md "Versions"): freeze() stops new writes to `id`/`offset`,
    // waits for the admitted ones and flushes it; `token` names the holder
    // and `lease_ms` bounds the freeze if nobody thaws it. thaw() lifts it
    // and throws ESTALE if the lease already ran out. Default: nothing to
    // stop -- a backend used in process has no other writer than its own
    // caller; ost::Backend asks its server.
    virtual rawstd::Task<void> freeze(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& token,
        uint64_t lease_ms
    );

    virtual rawstd::Task<void>
    thaw(const RawstdUUID& id, uint64_t offset, const RawstdUUID& token);

    // Every version (version_id) `id`/`offset` has,
    // in no particular order. Default: an empty list, covering
    // file::Backend and lvm::Backend, which hold no versions; zfs::Backend
    // lists its own version datasets, ost::Backend asks its server
    // (LIST_VERSIONS), mds::Backend asks the MDS (LIST_VERSIONS).
    virtual rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset);

    // Grows `id` to `new_size` (grow-only -- docs/mds.md: shrink
    // interacts with GC and versions, deferred past v1). Default:
    // ENOTSUP, covering every backend a plain (non-mds://) target
    // addresses directly -- their own size is fixed at create() time.
    // mds::Backend overrides this with the real per-chunk
    // materialization; `offset` is always 0 there (a single mds:// URI is never
    // itself split into chunks -- resize operates on the whole volume).
    virtual rawstd::Task<void> resize(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, uint64_t new_size
    );

    virtual rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) = 0;

    virtual rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) = 0;

    // Slot admits requests by epoch and coordinates resync ranges. The
    // context travels with remote requests so the destination enforces its
    // current configuration too; raw storage I/O needs no further checks.
    virtual rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) = 0;

    // Copy restoration data; remote backends preserve the RESYNC flag so
    // the destination Slot protects newer client writes.
    virtual rawstd::Task<size_t> resync_pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) = 0;

    virtual rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    ) = 0;

    // Hints that [offset, offset + size) is no longer in use -- a pure
    // optimization (space reclamation), never a correctness requirement:
    // unlike write_zeroes() below, discard() does *not* guarantee the
    // range reads back as zero afterward. Returns the number of bytes
    // covered by the hint, mirroring pwrite()'s own byte-count result.
    virtual rawstd::Task<size_t>
    discard(size_t size, uint64_t offset, uint64_t epoch) = 0;

    // Zeroes [offset, offset + size) -- unlike discard() above, the range
    // is guaranteed to read back as zero once this completes. `unmap`
    // hints that the backend may (not must) deallocate the underlying
    // storage for the zeroed range, same as virtio-blk's
    // VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP. `sync` has the same meaning as
    // pwrite()/pwritev()'s own `sync`.
    virtual rawstd::Task<size_t> write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) = 0;

    virtual rawstd::Task<size_t> resync_write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) = 0;

    virtual rawstd::Task<void> flush(uint64_t epoch) = 0;

    // Erasure Coding versioned CoW rollback log operations.
    // Default implementations throw ENOTSUP; implemented by raw::Backend and
    // ost::Backend.
    virtual rawstd::Task<size_t> ec_write(
        const void* buf, size_t size, uint64_t offset, uint32_t epoch,
        uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync, bool zero_data = false,
        void* out_delta_buf = nullptr
    );
    virtual rawstd::Task<size_t> ec_writev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint32_t epoch, uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync, bool zero_data = false
    );
    virtual rawstd::Task<size_t> ec_write_xor(
        const void* delta_buf, size_t size, uint64_t offset, uint32_t epoch,
        uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync
    );
    virtual rawstd::Task<EcUndoReport> ec_undo_query(uint32_t epoch);
    virtual rawstd::Task<void>
    ec_rollback(uint32_t epoch, uint64_t seq, uint64_t trimmed_seq, bool sync);
};

} // namespace rawstor

#endif // RAWSTOR_BACKEND_HPP
