#ifndef RAWSTOR_MDS_STORE_HPP
#define RAWSTOR_MDS_STORE_HPP

#include <optional>
#include <rawtls/spiffe.hpp>

#include "ballot_box.hpp"
#include "opts.hpp"
#include "ost_registration.hpp"
#include "placement.hpp"
#include "topology.hpp"

#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace rawstor {
namespace mdsserver {

namespace db {
class Database;
} // namespace db

struct ChunkEntry {
    RawstdUUID id;
    uint64_t offset;
    RawstorListEntryType type;
    RawstdUUID account;
};

struct ObjectDescriptor {
    RawstdUUID id;
    uint64_t logical_size;
    uint64_t chunk_size;
    PlacementPolicy policy;
    uint64_t revision;
};

/* One slot of a membership record, beside its PlacementSlot. */
struct MembershipSlot {
    RawstorMemberRole member_role;
    bool voter;
    bool prev_voter;
};

/*
 * A chunk's immutable membership record (docs/migration.md, "Immutable
 * membership records in MDS"): its revision (a UUID), the phase and the
 * plan that introduced it (nil for none), and the role and votes of every
 * slot. A version's layout has none: a nil revision and no slots here.
 */
struct ChunkMembership {
    RawstdUUID revision{};
    RawstorObjectMembershipPhase phase = RAWSTOR_OBJECT_PHASE_SETTLED;
    RawstdUUID plan_id{};
    std::vector<MembershipSlot> slots;
};

struct ObjectLayout {
    ObjectDescriptor descriptor;
    /* DATA slots followed by one witness for newly placed even widths. */
    std::vector<std::vector<PlacementSlot>> chunks;
    /* Each chunk's published membership record, in the order of `chunks`. */
    std::vector<ChunkMembership> memberships;
};

/* One chunk's membership record with its slots, by exact revision. */
struct MembershipRecord {
    std::vector<PlacementSlot> slots;
    ChunkMembership membership;
};

/*
 * One stored chunk copy found by the reconstruct scan of one OST.
 * `obj_id` is the whole object's own id for every one of its chunks
 * (docs/mds.md, "Chunk identity": obj_id = id -- the physical
 * resource's own name is self-describing, so nothing here needs a
 * separate id field); `offset` (read back via rawstor_target_chunks(),
 * the same suffix chunk_slot_target() stamped on the target LIST
 * returned) disambiguates which of that object's chunks this is.
 */
struct ScanRecord {
    // A version the copy has. `size` is what its mark records, the size of
    // the object the version is of; 0 for a copy that is not marked.
    struct Version {
        RawstdUUID id;
        uint64_t size;
    };

    RawstdUUID ost_id;
    RawstdUUID obj_id;
    uint64_t offset;
    RawstorObjectMeta meta;
    std::vector<Version> versions = {};
};

// A chunk an OST holds that the scan could not read in full: its META or the
// list of its versions. What it holds is unknown. With no offset the OST's
// chunks of the object could not be listed, and that goes for every one.
struct ScanFailure {
    RawstdUUID ost_id;
    RawstdUUID obj_id;
    std::optional<uint64_t> offset;
};

/*
 * What an object's operation asks for (docs/migration.md, "MDS side"):
 * `migrate` replaces the slots on the entry `from` by ones on `to`, placed
 * when `to` is nil; `mirrors` makes every chunk `width` DATA copies wide;
 * `drain` migrates every slot off the entry `from`. Unused fields are nil
 * or 0.
 */
enum class OperationType : unsigned {
    migrate = 1,
    mirrors = 2,
    drain = 3,
    resize = 4,
};

enum class OperationState : unsigned { running = 1, aborting = 2, done = 3 };

/*
 * The one operation an object has at a time: the id its caller drew, what it
 * asks for and where it stands.
 */
struct Operation {
    RawstdUUID id{};
    RawstdUUID object{};
    OperationType type = OperationType::migrate;
    RawstdUUID from{};
    RawstdUUID to{};
    unsigned width = 0;
    uint64_t size = 0;
    OperationState state = OperationState::running;
    /* The owner of the object, not part of what is asked. */
    RawstdUUID account{};
};

enum class PlanState : unsigned {
    created = 1,
    published = 2,
    closed = 3,
    aborted = 4,
};

/*
 * The plan that changes the members of one chunk (docs/migration.md, "The
 * change as register decisions"): the executor that owns it and the
 * generation of that ownership, where it stands, and the revisions of the
 * membership records the MDS persisted for it: the settled one the chunk
 * started from, the add, joint and settled ones of the change, and the one an
 * abort decides. `membership()` resolves each of them.
 */
struct Plan {
    RawstdUUID plan_id{};
    RawstdUUID object{};
    uint64_t offset = 0;
    RawstdUUID operation{};
    RawstdUUID owner{};
    uint64_t generation = 0;
    PlanState state = PlanState::created;
    RawstdUUID source{};
    RawstdUUID add{};
    RawstdUUID joint{};
    RawstdUUID settled{};
    RawstdUUID abort{};
};

/* A copy an ended plan leaves behind and nobody released yet. */
struct PendingRelease {
    RawstdUUID plan_id{};
    uint64_t offset = 0;
    RawstdUUID ost{};
    // Empty for an OST the topology no longer has.
    std::string location;
};

/* One live member the layout places on an OST: a chunk of an object. */
struct Member {
    RawstdUUID id;
    uint64_t offset;
};

/* One chunk copy holding a version. `revision` is the chunk's membership
 * record the copy was taken under, and nil for a registered one. */
struct VersionMember {
    uint64_t logical_index;
    RawstdUUID ost_id;
    RawstdUUID revision{};
};

/* A self-hosted system object (e.g. PolarDB-MDS meta_obj / data_obj) stored
 * on shared cluster OSTs and protected from client mutations. */
struct SystemObjectSpec {
    RawstdUUID id{};
    uint64_t logical_size = 0;
    std::vector<RawstdUUID> ost_ids;
    std::vector<std::string> ost_locations;
};

// What reconstruct() knows of a version id (store.cpp).
struct SavedVersion;
struct ScannedVersion;

/*
 * The explicit chunk layout, stored in a database (docs/mds.md, "MDS
 * server, v1") whose every committed transaction is durable — crash-safety
 * by construction rather than by our own fsync protocol. The layout is an index
 * over the OST-side truth and can be rebuilt by scan; single instance,
 * no replication in v1.
 *
 * Calls are synchronous: v1 MDS is a control-plane-only server and its
 * mutations are rare (create/resize/remove), so a briefly blocked event
 * loop is accepted. They are also thread-safe, each one serialized
 * against every other.
 *
 * Errors are thrown as std::system_error: EINVAL (malformed request or
 * unsatisfiable placement), ENOENT (no such object), EEXIST, EIO
 * (storage failure).
 */
class ObjectStore final {
public:
    using Clock = std::chrono::steady_clock;

private:
    // When an OST registered last; `leaving` if it said it was stopping.
    struct Seen {
        Clock::time_point at;
        bool leaving = false;
    };

    // An OST's member digest against the layout's: the last one it sent, the
    // layout's at the time, since when they disagree, and whether that has
    // been reported.
    struct Digests {
        MemberDigest reported;
        MemberDigest expected;
        bool checked = false;
        std::optional<Clock::time_point> disagreeing;
        bool reported_disagreement = false;
    };

    // Serializes every public call on single-connection backends (SQLite).
    // Concurrent backends (PostgreSQL / PolarDB) use the connection pool below
    // and only take `_state_mutex` around in-memory maps.
    std::recursive_mutex _mutex;
    std::string _uri;
    bool _concurrent_db = false;
    std::unique_ptr<db::Database> _db;
    std::mutex _pool_mu;
    std::vector<std::unique_ptr<db::Database>> _pool;
    std::shared_mutex _sweep_mu;
    mutable std::shared_mutex _state_mutex;
    std::atomic<uint64_t> _leader_epoch{0};
    std::atomic<bool> _fenced{false};

    class DbLease;
    db::Database& _conn();
    std::unique_ptr<db::Database> _borrow_conn();
    void _return_conn(std::unique_ptr<db::Database> conn) noexcept;
    void _lock_object(const RawstdUUID& id);
    void _lock_plan_object(const RawstdUUID& plan_id);
    void _apply_system_objects_in_tx(
        const std::vector<SystemObjectSpec>& objects, bool replace_existing
    );

    Opts _opts;
    // How long a registration keeps an OST available: three heartbeats.
    Clock::duration _lease;
    Clock::time_point _started;
    Clock::time_point _last_sweep;
    // Liveness is kept in memory only: a heartbeat writes nothing, and after
    // a restart every OST is unavailable until it registers again.
    std::unordered_map<std::string, Seen> _seen;
    // The witness this MDS hosts itself, nil for none: always available.
    RawstdUUID _local_witness{};
    std::atomic<bool> _reconstructing{false};
    BallotBox _ballots;
    std::unordered_map<std::string, Digests> _digests;
    std::function<void(const TopologyOST&)> _on_disagreement;
    std::unordered_set<std::string> _system_objects;
    std::vector<SystemObjectSpec> _system_object_specs;
    mutable std::shared_ptr<const Topology> _topology_cache;
    uint64_t _topology_gen = 0;

    bool _is_system_object(const RawstdUUID& id) const;
    void _invalidate_topology_cache() noexcept;

    // The caller holds _mutex.
    void _insert_version_hold(
        const RawstdUUID& id, const RawstdUUID& version_id,
        const RawstdUUID* creation_key
    );
    // Inserts the version of a rebuilt object that reconstruct() has decided
    // to register, from what the database (`known`) and the scan (`found`)
    // have of it.
    void _restore_version(
        const RawstdUUID& origin, const RawstdUUID& id,
        const SavedVersion* known, const ScannedVersion* found,
        const std::vector<RawstdUUID>& answered,
        const std::vector<ScanFailure>& failures
    );
    bool _holds_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id
    );
    Topology _load_topology();
    bool _alive(const RawstdUUID& id, Clock::time_point now) const;
    void _sweep(Clock::time_point now, bool force);
    Topology _available_topology();
    void _check_members(
        const TopologyOST& ost, const MemberDigest& reported,
        Clock::time_point now
    );
    ObjectDescriptor
    _descriptor(const RawstdUUID& id, const RawstdUUID& version_id = {});
    ObjectLayout _open_layout(
        const RawstdUUID& id, const RawstdUUID& version_id,
        bool resizing = false
    );
    // The caller holds _mutex and a transaction.
    MembershipRecord
    _record(const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision);
    // The caller holds _mutex, and a transaction when it stores.
    RawstorObjectMeta _load_witness(
        const RawstdUUID& id, uint64_t offset, bool for_update = false
    );
    void _store_witness(
        const RawstdUUID& id, uint64_t offset, const RawstorObjectMeta& meta
    );

public:
    struct Access {
        std::shared_ptr<DbLease> lease;
        uint32_t permissions;
        // The account an account's client is, none for any other peer.
        std::optional<RawstdUUID> account;
    };
    // Holds ownership state stable through the synchronous operation.
    // `operation_type` is what OBJ_OPERATION_START asks for: an account may ask
    // only for a change of the number of mirrors, and may abort or finish no
    // other one, as a migration and a drain choose locations.
    Access authorize(
        const rawtls::SpiffeId* peer, RawstorCommandType command,
        const RawstdUUID& object = {},
        const std::optional<RawstdUUID>& account = std::nullopt,
        const RawstdUUID& mutation = {},
        const std::optional<OperationType>& operation_type = std::nullopt,
        bool lock_row = true
    );

    Access authorize_witness(
        const rawtls::SpiffeId* peer, RawstorCommandType command,
        const RawstdUUID& object, uint64_t offset,
        const RawstdUUID& account = {}
    );

    /*
     * Opens the store in the database the connection string `uri` names
     * (db::Database::open(): `sqlite:///path/to/file`), creating it if
     * missing; EINVAL for a connection string it does not take. `opts`
     * gives the heartbeat interval the OSTs are held to.
     */
    explicit ObjectStore(const std::string& uri, const Opts& opts = Opts());
    ObjectStore(const ObjectStore&) = delete;
    ObjectStore(ObjectStore&&) = delete;
    ~ObjectStore();

    ObjectStore& operator=(const ObjectStore&) = delete;
    ObjectStore& operator=(ObjectStore&&) = delete;

    // `account` owns the object (docs/accounts.md).
    void create_witness(
        const RawstdUUID& account, const RawstdUUID& id, uint64_t offset,
        const RawstorObjectSpec& spec
    );
    RawstorObjectMeta witness_meta(const RawstdUUID& id, uint64_t offset);
    // With `plan_id`, only a record that names that plan, or has no decision
    // yet: ESTALE otherwise.
    void remove_witness(
        const RawstdUUID& id, uint64_t offset,
        const std::optional<RawstdUUID>& plan_id = std::nullopt
    );

    /*
     * Makes `account` the owner of the object (docs/accounts.md): ENOENT for an
     * unknown object.
     * Idempotent by `idempotency_key` like every mutation: a repeat of it
     * is answered without applying it again. Either way it returns the owner
     * the object has now, which a repeat reports as it is at that time (ENOENT
     * if the object is gone), so that a caller can tell whether another
     * transfer has come in since. set_witness_owner() does the same for a
     * witness record, which a repeat leaves as it is anyway.
     */
    RawstdUUID transfer(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& account
    );
    void set_witness_owner(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& account
    );

    /*
     * The witness is a CASPaxos acceptor of the chunk's configuration
     * register (docs/multiattach.md, "The register"). Both return the
     * record as it stands after the request, whether `ok` or not, durable
     * (synchronous=FULL) before they return.
     */
    RawstorObjectMeta sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, bool& ok
    );
    RawstorObjectMeta sync_accept(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, bool& ok
    );

    /*
     * One page of ids and all their offsets; token is nil on the last page.
     * Only the objects `account` owns (the nil UUID is an account like any
     * other), or every object without one.
     * A non-empty `held_by`, the location URI of an entry of the topology
     * (as a URI prints, without a password or a trailing '/'), limits the
     * page to the objects
     * that have a slot or a version member on it, one row per object; ENOENT
     * for a location the topology does not have, EINVAL for a string that is
     * not a URI.
     */
    std::vector<ChunkEntry> list_chunks(
        const std::optional<RawstdUUID>& account, RawstdUUID& token,
        unsigned int limit, const std::string& held_by = {}
    );

    /*
     * One page of the topology's entries in ascending order of their id,
     * strictly after `token` (nil = from the start); `token` is the last id of
     * the page while more follow and nil on the last page. A `limit` of 0 is
     * no limit.
     */
    std::vector<TopologyOST>
    list_locations(RawstdUUID& token, unsigned int limit);

    /* A snapshot of the database topology at the time of this call. */
    std::shared_ptr<const Topology> topology();
    std::shared_ptr<const Topology> cached_topology();

    const Opts& opts() const noexcept { return _opts; }

    /* Last space samples of the topology's OSTs, available or not. An OST
     * that has sent none contributes zero, and so does a witness. */
    RawstorLocationInfo info();

    /*
     * OST_REGISTER (docs/mds.md, "OST registration"). An OST peer may
     * register only its own id (EPERM), and no other peer may register
     * (EACCES); without TLS (a nil `peer`) anyone may.
     */
    static void
    authorize_registration(const rawtls::SpiffeId* peer, const RawstdUUID& id);

    /*
     * Enters the OST in the topology, or updates its entry, as a DATA and
     * witness candidate, and makes it available for placement for three
     * heartbeat intervals -- or, for a `leaving` registration, takes it out
     * of placement. A new domain or weight is logged as a warning; the chunks
     * placed on the OST stay where they are. EINVAL for a malformed location
     * or domain, EEXIST for the id of the local witness or for an available
     * OST's id at another location. The entry of an OST that is unavailable
     * and holds nothing is dropped.
     */
    void register_ost(const OstRegistration& registration);

    /*
     * Enters the witness this MDS hosts itself in the topology: a witness
     * candidate only, always available while the MDS runs.
     */
    void set_local_witness(const TopologyOST& witness);

    bool backend_available(const RawstdUUID& id);

    /* The OSTs available for placement now, the local witness left out. */
    std::vector<TopologyOST> available_osts();

    /*
     * While --reconstruct waits for the OSTs and rebuilds the layout
     * (docs/mds.md, "Reconstruct / DR"), every request but a registration
     * fails with EAGAIN: the layout it would answer from is the one being
     * replaced.
     */
    void set_reconstructing(bool reconstructing);

    /* The members the layout places on `ost`: every slot of a live chunk on it,
     * at its chunk offset. */
    std::vector<Member> members_on(const RawstdUUID& ost);

    /*
     * Called, under the store's lock, with an OST whose member digest has
     * disagreed with the layout's for a lease (docs/mds.md, "Member digest"):
     * once for one disagreement, again only once the two have changed. It
     * must be quick and must not call back into the store.
     */
    void
    set_disagreement_listener(std::function<void(const TopologyOST&)> listener);

    /*
     * Every mutating call takes an `idempotency_key`: the client's idempotency
     * key for one logical operation, the same across its retries (docs/mds.md,
     * "Idempotent mutations"). The first call that applies it records its
     * result in the same transaction; a repeat of that idempotency_key returns
     * the recorded result instead of applying anything again (EINVAL if the
     * idempotency_key was recorded for a different call). A nil idempotency_key
     * opts out. Records are dropped after a day.
     */

    // Thread-local retryable DB contention state (PG 40001/40P01/55P03).
    static void clear_retryable_db_error() noexcept;
    static bool consume_retryable_db_error() noexcept;

    // Configures database-level leader epoch fencing on every write transaction
    // (0 disables epoch checks for standalone / SQLite deployments).
    void set_leader_epoch(uint64_t epoch);

    // Immediately fences this store instance on HA demotion, failing new DB
    // leases with ESTALE and dropping idle pooled connections.
    void fence();

    /*
     * Registers and mutation-guards self-hosted system objects (such as
     * PolarDB-MDS meta_obj/data_obj) residing on shared cluster OSTs.
     */
    void register_system_objects(const std::vector<SystemObjectSpec>& objects);

    /*
     * Places every chunk up front; the backends stay sparse. The object's
     * own id is client-generated (like every object id); EEXIST on reuse, and
     * while a removed object of the id has copies still to be released.
     * A repeated idempotency_key whose object has since been removed (the
     * caller's own rollback) creates it afresh.
     */
    ObjectDescriptor create(
        const RawstdUUID& account, const RawstdUUID& idempotency_key,
        const RawstdUUID& id, uint64_t logical_size, uint64_t chunk_size,
        const PlacementPolicy& policy
    );

    /*
     * A non-nil version_id opens the registered version view: the logical
     * size frozen at commit, chunks routed to the recorded members only.
     */
    ObjectLayout open(
        const RawstdUUID& id, const RawstdUUID& version_id,
        bool resizing = false
    );

    /*
     * The membership record of the live chunk at `offset` of `id` by its
     * exact `revision` (docs/migration.md, "Resolving slots during a
     * change"). ESTALE for a revision the chunk does not have, ENOENT for an
     * unknown object or chunk.
     */
    MembershipRecord membership(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
    );

    /*
     * EBUSY while versions exist, which must be removed explicitly, or a
     * chunk has a plan in flight. What ended plans left to be released stays
     * known. Returns the layout the object had, for the caller's fan-out
     * destroy of its chunks.
     */
    ObjectLayout
    remove(const RawstdUUID& idempotency_key, const RawstdUUID& id);

    /*
     * Reserves `version_id` for one creation, told by its idempotency_key,
     * before it takes any copy: no other one can then take the id and adopt
     * what this one leaves behind, so the id is never freed. A repeat with the
     * same key succeeds until it is registered. EEXIST for an object or a
     * registered version, ECANCELED for an id held by another creation or of a
     * removed version,
     * ENOENT for an unknown object, EINVAL for a nil `version_id` or
     * idempotency_key.
     */
    void begin_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id
    );

    /*
     * Registers the version: members = exactly the chunk copies that
     * hold it. `version_id` is the one begin_version() reserved under this
     * idempotency_key: ECANCELED without that reservation, EEXIST for a
     * registered one. Nil is reserved for the live version (EINVAL). Every
     * chunk must be covered (EINVAL), by members it has: ESTALE for another
     * one. The version stores the descriptor at commit time. Returns the
     * bumped revision.
     */
    uint64_t commit_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id, const std::vector<VersionMember>& members
    );

    /*
     * Every version registered for `id`, oldest first (version ids are
     * UUID v7). ENOENT for an unknown object.
     */
    std::vector<RawstdUUID> list_versions(const RawstdUUID& id);

    /*
     * Unregisters the version (no new readers) and returns what was
     * registered: the member set for the caller's fan-out destroy.
     */
    std::vector<VersionMember> remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        const RawstdUUID& version_id
    );

    // The id of the topology entry at `location`, compared as
    // rawstd::URI::canonical(). ENOENT when none is there, EINVAL when several
    // are, or for what is not a URI. The entry the unfinished operation of
    // `object` has as its source (`from`) or destination is the one meant if
    // it is there, whatever else is.
    RawstdUUID
    entry_at(const std::string& location, const RawstdUUID& object, bool from);

    /*
     * Starts `ask` (its `state` is ignored) as the operation of the object
     * `ask.object`, or answers with the one the object has when it asks for
     * the same. The id of an operation names the run that carries it out,
     * which holds it for a plan lease, renewed by every call about a plan of
     * it: the same ask under another id is EAGAIN while the lease holds, and
     * takes the operation over, under its id, once it lapsed, with the
     * generation of its plans raised. A resize is held by nobody and keeps its
     * id. Another operation that is running or being aborted is EBUSY; a
     * finished one is replaced. ENOENT for an unknown
     * object or an entry the topology does not have, EINVAL for an ask that
     * does not fit its type.
     */
    Operation
    operation_start(const RawstdUUID& idempotency_key, const Operation& ask);

    /*
     * Marks the object's operation `operation_id` as being aborted, which its
     * executors learn of; one that is finished stays so. ENOENT when the
     * object has none, ESTALE when it has another one.
     */
    Operation operation_abort(
        const RawstdUUID& idempotency_key, const RawstdUUID& object,
        const RawstdUUID& operation_id
    );

    /*
     * Marks the object's operation `operation_id` done. A mirrors operation
     * that is running gives the object its width, so that new chunks take it:
     * EINVAL while a chunk has another one. One being aborted leaves the
     * descriptor, and the chunks it already changed, as they are. EBUSY while
     * a chunk of the object has a plan in flight, ENOENT when the object has
     * no operation, ESTALE when it has another one.
     */
    Operation operation_finish(
        const RawstdUUID& idempotency_key, const RawstdUUID& object,
        const RawstdUUID& operation_id
    );

    /* The object's operation, none when it has had none. */
    std::optional<Operation> operation(const RawstdUUID& object);

    /*
     * Begins the plan that carries out the object's operation `operation_id`
     * on the chunk
     * at `offset`, for the executor `owner`: what changes follows from the
     * operation and the chunk's published, settled membership, and the added
     * slots are placed like those of a new chunk, around the members that
     * stay. Persists the plan with the add, joint, settled and abort
     * membership records before it replies. A chunk that has a plan in
     * flight answers with it, placing nothing again, and a repeat of
     * `idempotency_key` with the plan it was answered with, ESTALE once that
     * plan has another generation. ENOENT for an
     * unknown object, chunk or operation, ECANCELED for a chunk with no plan
     * unless the operation is running, ESTALE when the object has another one,
     * ENODATA when the chunk has nothing to change, EBUSY while the plan of
     * another owner holds its lease, ETXTBSY when a member that would leave
     * holds a version, EINVAL for a destination the chunk cannot
     * take, for a placement that is unsatisfiable and for a change that needs
     * more than RAWSTOR_OBJECT_MAX_WIDTH members at once.
     */
    Plan plan_create(
        const RawstdUUID& idempotency_key, const RawstdUUID& object,
        uint64_t offset, const RawstdUUID& operation_id, const RawstdUUID& owner
    );

    /*
     * Extends the lease of the plan for its owner of `generation`, and
     * returns the state of its operation, which is how an executor learns of
     * an abort. ESTALE for another generation or a plan that is over.
     */
    OperationState plan_renew(const RawstdUUID& plan_id, uint64_t generation);

    /*
     * Publishes the settled record of the plan as the chunk's membership and
     * advances the object's revision: the change is decided, and opens now
     * get its members. Repeating it, or after the plan is closed, answers the
     * same;
     * ESTALE for another generation, EINVAL for a plan that was aborted.
     * The data members the plan adds, which the executor has copied the
     * versions of the chunk to, enter their layouts: ETXTBSY if a version
     * would be left with no copy.
     */
    Plan plan_publish(
        const RawstdUUID& idempotency_key, const RawstdUUID& plan_id,
        uint64_t generation
    );

    /*
     * Records that the settled membership is decided over the new members and
     * retires the records of the plan and the one the chunk started from: a
     * request for one of them is ESTALE from then on. EINVAL for a plan that
     * is not published yet or was aborted.
     */
    Plan plan_close(
        const RawstdUUID& idempotency_key, const RawstdUUID& plan_id,
        uint64_t generation
    );

    /*
     * Drops the plan whose abort the register decided: the record that
     * decision names becomes the chunk's membership, and the others of the
     * plan are retired. EINVAL for a plan that is published, whose commit the
     * register may have decided.
     */
    Plan plan_abort(
        const RawstdUUID& idempotency_key, const RawstdUUID& plan_id,
        uint64_t generation
    );

    /*
     * The copies the ended plans of the object's chunks leave behind, to be
     * released: the members that left a closed plan, the ones added by an
     * aborted one. By chunk and plan; none for an unknown object, and those of
     * a removed one stay.
     */
    std::vector<PendingRelease> pending_releases(const RawstdUUID& object);

    /*
     * Records that the copy on `ost` was released; a repeat does nothing.
     * ENOENT for an unknown plan, EINVAL for one still in flight.
     */
    void plan_released(const RawstdUUID& plan_id, const RawstdUUID& ost);

    /*
     * The copies still to be released on the OST, for it to release them: a
     * page of those of the plans after `plan_id` in the order of their ids, or
     * with `one` that of `plan_id` alone. While one is listed no copy of its
     * chunk is placed on the OST. Cleared with plan_released().
     */
    std::vector<OstRelease> ost_releases(
        const RawstdUUID& ost, const RawstdUUID& plan_id, bool one,
        unsigned int limit
    );

    /*
     * Cleans up what dead executors left on the MDS (docs/migration.md, "What
     * the MDS cleans up"): finishes the operations with no plan in flight
     * whose lease lapsed a plan lease ago, and releases the copies ended plans
     * left on the witness this MDS hosts.
     */
    void clean_up();

    /*
     * The plans the MDS ends itself (docs/migration.md, "Plans the MDS ends"):
     * the ones in flight of an operation whose run is gone for a lease past
     * its own, and of the operations `ender` holds already. None for a lease
     * after the start of the MDS, nor while it reconstructs.
     */
    std::vector<Plan> abandoned_plans(const RawstdUUID& ender);

    // Takes one of them over for `ender`, as a later OBJ_OPERATION_START
    // takes an operation over; none if it is not abandoned any more.
    std::optional<Plan>
    take_plan(const RawstdUUID& plan_id, const RawstdUUID& ender);

    // Lets go of a taken plan that could not be ended, so that a run need not
    // wait for its lease.
    void leave_plan(const Plan& plan, const RawstdUUID& ender);

    // Finishes the operation `ender` holds once no plan of it is in flight,
    // and lets go of it once none is worked on.
    void finish_taken(const RawstdUUID& object, const RawstdUUID& ender);

    BallotBox& ballots() noexcept { return _ballots; }
    bool local_witness(const RawstdUUID& ost) const noexcept {
        std::shared_lock<std::shared_mutex> sl(_state_mutex);
        return rawstd_uuid_cmp(&ost, &_local_witness) == 0;
    }

    /* The plan by its id, none for an unknown one. */
    std::optional<Plan> find_plan(const RawstdUUID& plan_id);

    /* The chunk's plan in flight, none when it has none. */
    std::optional<Plan> chunk_plan(const RawstdUUID& object, uint64_t offset);

    /*
     * Rebuilds the whole layout from a scan of every OST in the topology
     * (docs/mds.md, "Reconstruct / DR"): the stored chunk identity
     * is the truth, the layout is an index over it. Replaces every stored
     * object in one transaction.
     *
     * Managed chunks retain the observed phase and witness votes without
     * changing the register. Plain chunks keep only data. Records group by
     * `obj_id` directly (ScanRecord's own doc comment) -- the topology's
     * own OSTs are dedicated to MDS-managed objects (docs/mds.md), so
     * every id found there is exactly one object's own id, standalone
     * objects included (an "object" of a single chunk, byte-for-byte
     * compatible with a plain object, docs/mds.md's own "Chunk
     * identity"). Invalid geometry fails with EINVAL. Missing intermediate
     * chunks and invalid memberships leave holes: opening the affected
     * object fails with EIO. Skip objects with ambiguous ownership.
     *
     * A version is registered if the database has it, or if a scanned copy
     * of it is marked and the database does not have it as removed. Every
     * other id the database or the scan knows stays used (docs/mds.md, "A
     * version the database lost").
     *
     * The placement policy (failure_domain, stripe_width) is the
     * database's; for an object it does not have, the one the scanned copies
     * were allocated under, and with none the weakest (per-OST domain,
     * spread).
     */
    void reconstruct(
        const std::vector<ScanRecord>& records,
        const std::vector<ScanFailure>& failures = {}
    );
};

} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_STORE_HPP
