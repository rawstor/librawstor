#include <mds/store.hpp>
#include <rawstor/pki.h>
#include <rawstor/protocol.h>
#include <rawtls/authorization.hpp>

#include "database.hpp"

#include <rawstd/caspaxos.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/uri.hpp>

#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <cerrno>
#include <cstring>
#include <ctime>

namespace {

using rawstor::mdsserver::PlacementPolicy;
using rawstor::mdsserver::db::Database;
using rawstor::mdsserver::db::Statement;
using rawstor::mdsserver::db::Transaction;

constexpr uint64_t SCHEMA_VERSION = 0;

/*
 * An object has one account, its owner, recorded when it is created
 * (docs/accounts.md); the nil UUID is an account like any other.
 */
constexpr const char* SCHEMA =
    "CREATE TABLE IF NOT EXISTS witnesses ("
    " object_id BLOB NOT NULL, chunk_offset INTEGER NOT NULL,"
    " record BLOB NOT NULL, account_id BLOB NOT NULL,"
    " PRIMARY KEY(object_id, chunk_offset)"
    ") WITHOUT ROWID;"
    /*
     * The topology: every OST that has registered (docs/mds.md, "OST
     * registration") and the MDS's own witness. `roles` is a bitmask of
     * role_data and role_witness, `domain` the failure domain path
     * ("[[[dc/]row/]rack/]server"), and `used`, `total`, `members` and
     * `members_hash` its latest sample (all 0 for none).
     */
    "CREATE TABLE IF NOT EXISTS osts ("
    " id BLOB PRIMARY KEY, location TEXT NOT NULL,"
    " weight INTEGER NOT NULL DEFAULT 0, roles INTEGER NOT NULL DEFAULT 3,"
    " domain TEXT NOT NULL DEFAULT '',"
    " used INTEGER NOT NULL DEFAULT 0, total INTEGER NOT NULL DEFAULT 0,"
    " members INTEGER NOT NULL DEFAULT 0,"
    " members_hash INTEGER NOT NULL DEFAULT 0"
    ") WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS objects ("
    "  id BLOB PRIMARY KEY,"
    "  origin_id BLOB REFERENCES objects(id) ON DELETE RESTRICT,"
    "  account_id BLOB NOT NULL,"
    "  logical_size INTEGER NOT NULL,"
    "  chunk_size INTEGER NOT NULL,"
    "  width INTEGER NOT NULL,"
    "  failure_domain INTEGER NOT NULL,"
    "  stripe_width INTEGER NOT NULL,"
    "  revision INTEGER NOT NULL,"
    /*
     * A version id that names no version: one a creation reserved, or a
     * removed one. The row only keeps the id from being used again.
     * `creation_key` is the idempotency_key of the creation that may register
     * it. NULL for a removed version, nil for an id that no creation holds
     * but a reconstruct has not seen removed either.
     */
    "  deleted INTEGER NOT NULL DEFAULT 0,"
    "  creation_key BLOB"
    ");"
    /*
     * The immutable membership records of the live chunks (docs/migration.md,
     * "Immutable membership records in MDS"): a revision is a UUID, and one
     * record per chunk is published. A record's slots are the rows of
     * `slots` with its revision. `plan_id` is nil for none.
     */
    "CREATE TABLE IF NOT EXISTS chunks ("
    "  object_id BLOB NOT NULL"
    "    REFERENCES objects(id) ON DELETE CASCADE,"
    "  offset INTEGER NOT NULL,"
    "  revision BLOB NOT NULL,"
    "  phase INTEGER NOT NULL,"
    "  plan_id BLOB NOT NULL,"
    "  published INTEGER NOT NULL,"
    "  PRIMARY KEY (object_id, offset, revision)"
    ") WITHOUT ROWID;"
    "CREATE UNIQUE INDEX IF NOT EXISTS chunks_published"
    " ON chunks(object_id, offset) WHERE published;"
    /*
     * The slots of a chunk's membership records, and of a version's layout
     * (a nil revision, no votes). `member_role` is a RawstorMemberRole.
     */
    "CREATE TABLE IF NOT EXISTS slots ("
    "  object_id BLOB NOT NULL"
    "    REFERENCES objects(id) ON DELETE CASCADE,"
    "  offset INTEGER NOT NULL,"
    "  revision BLOB NOT NULL DEFAULT (zeroblob(16)),"
    "  slot_index INTEGER NOT NULL,"
    "  ost_id BLOB NOT NULL,"
    "  member_role INTEGER NOT NULL DEFAULT 1,"
    "  voter INTEGER NOT NULL DEFAULT 0,"
    "  prev_voter INTEGER NOT NULL DEFAULT 0,"
    "  PRIMARY KEY (object_id, offset, revision, slot_index)"
    ") WITHOUT ROWID;"
    "CREATE INDEX IF NOT EXISTS objects_by_origin ON objects(origin_id, id);"
    "CREATE INDEX IF NOT EXISTS slots_by_ost ON slots(ost_id, object_id);"
    /* Applied mutations by idempotency_key, for replaying a retried request. */
    "CREATE TABLE IF NOT EXISTS applied_mutations ("
    "  idempotency_key BLOB PRIMARY KEY,"
    "  type INTEGER NOT NULL,"
    "  id BLOB NOT NULL,"
    "  result BLOB NOT NULL,"
    "  created_at INTEGER NOT NULL"
    ") WITHOUT ROWID;"
    /*
     * The operation of an object (docs/migration.md, "MDS side"), at most
     * one: `type`, `from_ost`, `to_ost` and `width` are what it asks for,
     * `state` an OperationState and `lease_until` the time the lease of the
     * run its id names ends, in milliseconds since the epoch; 0 for one held
     * by nobody.
     */
    "CREATE TABLE IF NOT EXISTS operations ("
    "  object_id BLOB PRIMARY KEY"
    "    REFERENCES objects(id) ON DELETE CASCADE,"
    "  operation_id BLOB NOT NULL,"
    "  type INTEGER NOT NULL,"
    "  from_ost BLOB NOT NULL,"
    "  to_ost BLOB NOT NULL,"
    "  width INTEGER NOT NULL,"
    "  size INTEGER NOT NULL,"
    "  state INTEGER NOT NULL,"
    "  lease_until INTEGER NOT NULL DEFAULT 0"
    ") WITHOUT ROWID;"
    /*
     * The plan that changes the members of one chunk (docs/migration.md,
     * "MDS side"). `state` is a PlanState and `lease_until` the
     * time its owner's lease ends, in milliseconds since the epoch. The
     * membership records of the plan are rows of `chunks` and `slots` that
     * are not published, under the revisions named here. The in-flight plans
     * are at most one per chunk. A plan outlives its object: what it left
     * behind still has to be released.
     */
    "CREATE TABLE IF NOT EXISTS plans ("
    "  plan_id BLOB PRIMARY KEY,"
    "  object_id BLOB NOT NULL,"
    "  offset INTEGER NOT NULL,"
    "  operation_id BLOB NOT NULL,"
    "  owner BLOB NOT NULL,"
    "  generation INTEGER NOT NULL,"
    "  lease_until INTEGER NOT NULL,"
    "  state INTEGER NOT NULL,"
    "  source_revision BLOB NOT NULL,"
    "  add_revision BLOB NOT NULL,"
    "  joint_revision BLOB NOT NULL,"
    "  settled_revision BLOB NOT NULL,"
    "  abort_revision BLOB NOT NULL,"
    /* When the plan was closed or aborted, in seconds; 0 while in flight. */
    "  ended_at INTEGER NOT NULL DEFAULT 0"
    ") WITHOUT ROWID;"
    "CREATE UNIQUE INDEX IF NOT EXISTS plans_in_flight"
    " ON plans(object_id, offset) WHERE state IN (1, 2);"
    "CREATE INDEX IF NOT EXISTS plans_by_chunk"
    " ON plans(object_id, offset, state);"
    /*
     * The members a plan takes away from the chunk (`added` = 0) and the ones
     * it puts in (`added` = 1): what its end releases, `released` once done.
     */
    "CREATE TABLE IF NOT EXISTS plan_changes ("
    "  plan_id BLOB NOT NULL"
    "    REFERENCES plans(plan_id) ON DELETE CASCADE,"
    "  ost_id BLOB NOT NULL,"
    "  added INTEGER NOT NULL,"
    "  released INTEGER NOT NULL DEFAULT 0,"
    "  PRIMARY KEY (plan_id, ost_id)"
    ") WITHOUT ROWID;"
    "CREATE TABLE IF NOT EXISTS removed_owners ("
    " idempotency_key BLOB PRIMARY KEY REFERENCES "
    "applied_mutations(idempotency_key) ON DELETE CASCADE,"
    " id BLOB NOT NULL, account_id BLOB NOT NULL"
    ") WITHOUT ROWID;";

// The releases of its own witness the MDS does in one clean_up().
constexpr unsigned int clean_up_batch = 256;

// A chunk_size of 0 is one chunk that spans the object, whatever its size.
uint64_t nchunks_of(uint64_t logical_size, uint64_t chunk_size) {
    return chunk_size == 0 ? 1 : (logical_size + chunk_size - 1) / chunk_size;
}

uint64_t chunk_index_of(uint64_t offset, uint64_t chunk_size) {
    return chunk_size == 0 ? 0 : offset / chunk_size;
}

bool chunk_boundary(uint64_t offset, uint64_t chunk_size) {
    return chunk_size == 0 ? offset == 0 : offset % chunk_size == 0;
}

// 1 is refused: the wire carries log2(chunk_size), where 0 means "one chunk".
bool chunk_size_valid(uint64_t chunk_size) {
    return chunk_size != 1 && (chunk_size & (chunk_size - 1)) == 0;
}

void validate_geometry(uint64_t logical_size, uint64_t chunk_size) {
    if (logical_size == 0) {
        rawstd_error("Object size 0\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    /* architecture.md: the chunk size must be a power of two. */
    if (!chunk_size_valid(chunk_size)) {
        rawstd_error("Chunk size is not a power of two\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (chunk_size != 0 && logical_size % chunk_size != 0) {
        rawstd_error("Object size is not a multiple of chunk size\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (nchunks_of(logical_size, chunk_size) > UINT32_MAX) {
        rawstd_error("Object has too many chunks\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
}

/*
 * Records and publishes a settled membership record of the live chunk at
 * `offset` of `id` whose voters are all of `slots`: the ones at
 * `data_width` and beyond are witnesses. Its revision is a new UUID.
 */
void publish_settled(
    Database& db, const RawstdUUID& id, uint64_t offset,
    const std::vector<rawstor::mdsserver::PlacementSlot>& slots,
    unsigned int data_width, const RawstdUUID& plan_id
) {
    RawstdUUID revision{};
    if (rawstd_uuid7_init(&revision) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    auto record = db.prepare(
        "INSERT INTO chunks"
        " (object_id, offset, revision, phase, plan_id, published)"
        " VALUES (?, ?, ?, ?, ?, 1);"
    );
    record->bind_blob(1, id.bytes, sizeof(id.bytes))
        .bind_int64(2, offset)
        .bind_blob(3, revision.bytes, sizeof(revision.bytes))
        .bind_int64(4, RAWSTOR_OBJECT_PHASE_SETTLED)
        .bind_blob(5, plan_id.bytes, sizeof(plan_id.bytes))
        .step();

    auto insert = db.prepare(
        "INSERT INTO slots"
        " (object_id, offset, revision, slot_index, ost_id, member_role,"
        " voter, prev_voter)"
        " VALUES (?, ?, ?, ?, ?, ?, 1, 0);"
    );
    for (const rawstor::mdsserver::PlacementSlot& slot : slots) {
        insert->reset();
        insert->bind_blob(1, id.bytes, sizeof(id.bytes))
            .bind_int64(2, offset)
            .bind_blob(3, revision.bytes, sizeof(revision.bytes))
            .bind_int64(4, slot.slot_index)
            .bind_blob(5, slot.ost_id.bytes, sizeof(slot.ost_id.bytes))
            .bind_int64(
                6, slot.slot_index < data_width ? RAWSTOR_MEMBER_DATA
                                                : RAWSTOR_MEMBER_WITNESS
            )
            .step();
    }
}

void insert_chunks(
    Database& db, const rawstor::mdsserver::Topology& topology,
    const rawstor::mdsserver::ObjectDescriptor& descriptor,
    uint64_t first_index, uint64_t end_index,
    const RawstdUUID& plan_id = RawstdUUID{}
) {
    for (uint64_t index = first_index; index < end_index; ++index) {
        std::vector<rawstor::mdsserver::PlacementSlot> slots =
            rawstor::mdsserver::place_chunk(
                topology, descriptor.id, index, descriptor.policy
            );
        publish_settled(
            db, descriptor.id, index * descriptor.chunk_size, slots,
            descriptor.policy.width, plan_id
        );
    }
}

/*
 * Idempotency records (ObjectStore's own doc comment on idempotency_key).
 * `type` tells the mutations apart, so an idempotency_key replayed for a
 * different call is caught instead of answered with a foreign result.
 */
enum class MutationType : unsigned {
    create = 1,
    remove = 3,
    commit_version = 4,
    remove_version = 5,
    transfer = 8,
    operation_start = 9,
    operation_abort = 10,
    operation_finish = 16,
    plan_create = 11,
    plan_publish = 13,
    plan_close = 14,
    plan_abort = 15,
};

// How long a record is kept: far beyond any client's retry window.
const uint64_t mutation_record_ttl_seconds = 24 * 60 * 60;

/* A recorded result, packed field by field in host byte order. */
class ResultWriter final {
private:
    std::vector<unsigned char> _data;

public:
    ResultWriter() : _data() {}

    template <typename T>
    ResultWriter& put(const T& value) {
        const unsigned char* p = reinterpret_cast<const unsigned char*>(&value);
        _data.insert(_data.end(), p, p + sizeof(value));
        return *this;
    }

    const std::vector<unsigned char>& data() const noexcept { return _data; }
};

class ResultReader final {
private:
    const std::vector<unsigned char>& _data;
    size_t _off;

public:
    explicit ResultReader(const std::vector<unsigned char>& data) :
        _data(data),
        _off(0) {}

    template <typename T>
    T get() {
        T value;
        if (sizeof(value) > _data.size() - _off) {
            rawstd_error("MDS store: truncated op record\n");
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        memcpy(&value, _data.data() + _off, sizeof(value));
        _off += sizeof(value);
        return value;
    }
};

/*
 * The recorded result of `idempotency_key`, if it was already applied; EINVAL
 * if it was applied as a different call. A nil idempotency_key never replays.
 */
std::optional<std::vector<unsigned char>> replay_mutation(
    Database& db, const RawstdUUID& idempotency_key, MutationType type,
    const RawstdUUID& id
) {
    if (rawstd_uuid_is_nil(&idempotency_key)) {
        return std::nullopt;
    }
    auto select = db.prepare(
        "SELECT type, id, result FROM applied_mutations WHERE "
        "idempotency_key = ?;"
    );
    select->bind_blob(1, idempotency_key.bytes, sizeof(idempotency_key.bytes));
    if (!select->step()) {
        return std::nullopt;
    }
    RawstdUUID recorded_id;
    select->column_uuid(1, &recorded_id);
    if (select->column_int64(0) != static_cast<uint64_t>(type) ||
        rawstd_uuid_cmp(&recorded_id, &id) != 0) {
        rawstd_error(
            "MDS store: idempotency_key reused for a different request\n"
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return select->column_blob(2);
}

/* Inside the mutation's own transaction; also drops expired records. */
void record_mutation(
    Database& db, const RawstdUUID& idempotency_key, MutationType type,
    const RawstdUUID& id, const std::vector<unsigned char>& result
) {
    if (rawstd_uuid_is_nil(&idempotency_key)) {
        return;
    }
    uint64_t now = static_cast<uint64_t>(time(nullptr));
    {
        auto expire =
            db.prepare("DELETE FROM applied_mutations WHERE created_at < ?;");
        expire
            ->bind_int64(
                1, now > mutation_record_ttl_seconds
                       ? now - mutation_record_ttl_seconds
                       : 0
            )
            .step();
    }
    auto insert = db.prepare(
        "INSERT OR REPLACE INTO applied_mutations (idempotency_key, type, "
        "id, result, created_at)"
        " VALUES (?, ?, ?, ?, ?);"
    );
    insert->bind_blob(1, idempotency_key.bytes, sizeof(idempotency_key.bytes))
        .bind_int64(2, static_cast<uint64_t>(type))
        .bind_blob(3, id.bytes, sizeof(id.bytes))
        .bind_blob(4, result.data(), result.size())
        .bind_int64(5, now)
        .step();
}

std::vector<unsigned char>
encode_layout(const rawstor::mdsserver::ObjectLayout& layout) {
    ResultWriter w;
    const rawstor::mdsserver::ObjectDescriptor& d = layout.descriptor;
    w.put(d.id)
        .put(d.logical_size)
        .put(d.chunk_size)
        .put(static_cast<uint64_t>(d.policy.width))
        .put(static_cast<uint64_t>(d.policy.failure_domain))
        .put(d.policy.stripe_width)
        .put(d.revision)
        .put(static_cast<uint64_t>(layout.chunks.size()));
    for (size_t i = 0; i < layout.chunks.size(); ++i) {
        const auto& slots = layout.chunks[i];
        const rawstor::mdsserver::ChunkMembership& m = layout.memberships[i];
        w.put(m.revision)
            .put(static_cast<uint64_t>(m.phase))
            .put(m.plan_id)
            .put(static_cast<uint64_t>(slots.size()));
        for (size_t j = 0; j < slots.size(); ++j) {
            w.put(slots[j].slot_index).put(slots[j].ost_id);
            const rawstor::mdsserver::MembershipSlot s =
                j < m.slots.size() ? m.slots[j]
                                   : rawstor::mdsserver::MembershipSlot{
                                         RAWSTOR_MEMBER_DATA, false, false
                                     };
            w.put(static_cast<uint64_t>(s.member_role))
                .put(static_cast<uint64_t>(s.voter))
                .put(static_cast<uint64_t>(s.prev_voter));
        }
    }
    return w.data();
}

rawstor::mdsserver::ObjectLayout
decode_layout(const std::vector<unsigned char>& data) {
    ResultReader r(data);
    rawstor::mdsserver::ObjectLayout layout{};
    rawstor::mdsserver::ObjectDescriptor& d = layout.descriptor;
    d.id = r.get<RawstdUUID>();
    d.logical_size = r.get<uint64_t>();
    d.chunk_size = r.get<uint64_t>();
    d.policy.width = static_cast<unsigned>(r.get<uint64_t>());
    d.policy.failure_domain =
        rawstor::mdsserver::level_of(static_cast<unsigned>(r.get<uint64_t>()));
    d.policy.stripe_width = r.get<uint64_t>();
    d.revision = r.get<uint64_t>();
    layout.chunks.resize(r.get<uint64_t>());
    layout.memberships.resize(layout.chunks.size());
    for (size_t i = 0; i < layout.chunks.size(); ++i) {
        auto& slots = layout.chunks[i];
        rawstor::mdsserver::ChunkMembership& m = layout.memberships[i];
        m.revision = r.get<RawstdUUID>();
        m.phase = static_cast<RawstorObjectMembershipPhase>(r.get<uint64_t>());
        m.plan_id = r.get<RawstdUUID>();
        slots.resize(r.get<uint64_t>());
        m.slots.resize(slots.size());
        for (size_t j = 0; j < slots.size(); ++j) {
            slots[j].slot_index = r.get<uint8_t>();
            slots[j].ost_id = r.get<RawstdUUID>();
            m.slots[j].member_role =
                static_cast<RawstorMemberRole>(r.get<uint64_t>());
            m.slots[j].voter = r.get<uint64_t>() != 0;
            m.slots[j].prev_voter = r.get<uint64_t>() != 0;
        }
    }
    return layout;
}

/* The bits of `osts.roles`. */
constexpr uint64_t role_data = 1;
constexpr uint64_t role_witness = 2;

std::set<rawstor::mdsserver::Role> roles_of(uint64_t bits) {
    std::set<rawstor::mdsserver::Role> roles;
    if (bits & role_data) {
        roles.insert(rawstor::mdsserver::Role::Data);
    }
    if (bits & role_witness) {
        roles.insert(rawstor::mdsserver::Role::Witness);
    }
    return roles;
}

rawstor::mdsserver::TopologyOST read_ost(Statement& row) {
    rawstor::mdsserver::TopologyOST ost{};
    row.column_uuid(0, &ost.id);
    ost.location = row.column_text(1);
    ost.weight = row.column_int64(2);
    ost.roles = roles_of(row.column_int64(3));
    std::string domain = row.column_text(4);
    if (!domain.empty()) {
        rawstor::split_domain(domain, ost.path);
    }
    return ost;
}

// A scan can recover a transitional membership without its plan row.
// Keep the same protection against removal, resize and snapshots.
bool plan_in_flight(Database& db, const RawstdUUID& object) {
    auto select = db.prepare(
        "SELECT 1 FROM plans WHERE object_id = ?"
        " AND state IN (1, 2) UNION ALL"
        " SELECT 1 FROM chunks WHERE object_id = ?"
        " AND published AND phase != ? LIMIT 1;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_blob(2, object.bytes, sizeof(object.bytes))
        .bind_int64(3, RAWSTOR_OBJECT_PHASE_SETTLED);
    return select->step();
}

/*
 * The rows of `slots s` that are in a layout: a version's, or those of the
 * record a live chunk has published. The records a plan keeps for its change
 * are not, until it publishes one.
 */
#define SQL_IN_LAYOUT                                                          \
    "(s.revision = zeroblob(16) OR EXISTS (SELECT 1 FROM chunks c"             \
    " WHERE c.object_id = s.object_id AND c.offset = s.offset"                 \
    " AND c.revision = s.revision AND c.published))"

std::unique_ptr<Statement>
select_members_on(Database& db, const RawstdUUID& ost) {
    auto select = db.prepare(
        "SELECT DISTINCT s.object_id, s.offset FROM slots s"
        " JOIN objects o ON o.id = s.object_id"
        " WHERE s.ost_id = ? AND o.origin_id IS NULL AND " SQL_IN_LAYOUT ";"
    );
    select->bind_blob(1, ost.bytes, sizeof(ost.bytes));
    return select;
}

/* The failure domain path of an entry, as it registered it. */
std::string domain_of(const rawstor::mdsserver::TopologyOST& ost) {
    std::string ret;
    for (const std::string& part : ost.path) {
        if (part.empty()) {
            continue;
        }
        if (!ret.empty()) {
            ret += '/';
        }
        ret += part;
    }
    return ret;
}

/*
 * One physical location URI: an entry is one placement slot, i.e. one member
 * with one vote in the mirror quorum (docs/mds.md). EINVAL otherwise.
 */
void check_location(const std::string& location) {
    bool valid = false;
    try {
        valid = !location.empty() &&
                rawstd::URI::uriv(location.c_str()).size() == 1 &&
                !rawstd::URI(location).scheme().empty() &&
                rawstd::URI(location).scheme() != "mds" &&
                rawstd::URI(location).userinfo().empty();
    } catch (const std::system_error&) {
    }
    if (!valid) {
        rawstd_error(
            "Expected a single physical location without user "
            "information: %s\n",
            rawstor::printable_location(location).c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
}

std::string key_of(const RawstdUUID& id) {
    return std::string(
        reinterpret_cast<const char*>(id.bytes), sizeof(id.bytes)
    );
}

} // namespace

namespace rawstor {
namespace mdsserver {

ObjectStore::ObjectStore(const std::string& uri, const Opts& opts) :
    _mutex(),
    _db(),
    _opts(opts),
    _lease(std::chrono::milliseconds(uint64_t{opts.heartbeat_interval} * 3)),
    _started(Clock::now()),
    _last_sweep(_started) {
    if (opts.heartbeat_interval == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    _db = Database::open(uri);
    Transaction tx(*_db);
    uint64_t version = _db->schema_version();
    if (version == 0) {
        _db->exec(SCHEMA);
        _db->set_schema_version(SCHEMA_VERSION);
    } else if (version != SCHEMA_VERSION) {
        rawstd_error("MDS store has an unsupported layout\n");
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    tx.commit();
}

ObjectStore::~ObjectStore() = default;

ObjectDescriptor
ObjectStore::_descriptor(const RawstdUUID& id, const RawstdUUID& version_id) {
    bool live = rawstd_uuid_is_nil(&version_id);
    const RawstdUUID& row_id = live ? id : version_id;
    auto select = _db->prepare(
        "SELECT logical_size, chunk_size, width, failure_domain,"
        " stripe_width, revision"
        " FROM objects WHERE id = ? AND NOT deleted"
        " AND CASE WHEN ? THEN origin_id IS NULL ELSE origin_id = ? END;"
    );
    select->bind_blob(1, row_id.bytes, sizeof(row_id.bytes))
        .bind_int64(2, live)
        .bind_blob(3, id.bytes, sizeof(id.bytes));

    if (!select->step()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    ObjectDescriptor ret{};
    // OSTs address the version under its origin's UUID.
    ret.id = id;
    ret.logical_size = select->column_int64(0);
    ret.chunk_size = select->column_int64(1);
    ret.policy.width = static_cast<unsigned>(select->column_int64(2));
    ret.policy.failure_domain =
        level_of(static_cast<unsigned>(select->column_int64(3)));
    ret.policy.stripe_width = select->column_int64(4);
    ret.revision = select->column_int64(5);
    return ret;
}

void ObjectStore::create_witness(
    const RawstdUUID& account, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& spec
) {
    if (rawstd_uuid_is_nil(&id) || spec.width == 0 ||
        spec.width > RAWSTOR_OBJECT_MAX_WIDTH ||
        (spec.chunk_size != 0 &&
         (spec.chunk_size & (spec.chunk_size - 1)) != 0)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstorObjectMeta meta{};
    memcpy(meta.account_id, account.bytes, sizeof(meta.account_id));
    meta.spec = spec;
    meta.member_role = RAWSTOR_MEMBER_WITNESS;
    meta.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    RawstorFrameMetaPayload record{};
    if (int error = rawstor_frame_meta_encode(&record, &meta)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    auto stmt = _db->prepare(
        "INSERT INTO witnesses(object_id,chunk_offset,record,account_id) "
        "VALUES(?,?,?,?)"
    );
    stmt->bind_blob(1, id.bytes, sizeof(id.bytes))
        .bind_int64(2, offset)
        .bind_blob(3, &record, sizeof(record))
        .bind_blob(4, account.bytes, sizeof(account.bytes))
        .step();
}

RawstorObjectMeta
ObjectStore::_load_witness(const RawstdUUID& id, uint64_t offset) {
    auto stmt = _db->prepare(
        "SELECT record FROM witnesses WHERE object_id=? AND chunk_offset=?"
    );
    stmt->bind_blob(1, id.bytes, sizeof(id.bytes)).bind_int64(2, offset);
    if (!stmt->step()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    auto bytes = stmt->column_blob(0);
    if (bytes.size() != sizeof(RawstorFrameMetaPayload)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    RawstorFrameMetaPayload record{};
    memcpy(&record, bytes.data(), sizeof(record));
    RawstorObjectMeta meta{};
    if (int error = rawstor_frame_meta_decode(&record, &meta)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    return meta;
}

void ObjectStore::_store_witness(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectMeta& meta
) {
    RawstorFrameMetaPayload record{};
    if (int error = rawstor_frame_meta_encode(&record, &meta)) {
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }
    auto update = _db->prepare(
        "UPDATE witnesses SET record=? WHERE object_id=? AND chunk_offset=?"
    );
    update->bind_blob(1, &record, sizeof(record))
        .bind_blob(2, id.bytes, sizeof(id.bytes))
        .bind_int64(3, offset)
        .step();
}

RawstorObjectMeta
ObjectStore::witness_meta(const RawstdUUID& id, uint64_t offset) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    return _load_witness(id, offset);
}

RawstorObjectMeta ObjectStore::sync_prepare(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot& ballot,
    bool& ok
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    RawstorObjectMeta meta = _load_witness(id, offset);
    rawstd::caspaxos::Acceptor<RawstorObjectConfig> state{
        {meta.promised.counter, meta.promised.proposer},
        {meta.accepted.counter, meta.accepted.proposer},
        meta.config
    };
    if (!state.within_jump({ballot.counter, ballot.proposer})) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    ok = state.prepare({ballot.counter, ballot.proposer});
    if (ok) {
        meta.promised = {state.promised().counter, state.promised().proposer};
        _store_witness(id, offset, meta);
    }
    tx.commit();
    return meta;
}

RawstorObjectMeta ObjectStore::sync_accept(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot& ballot,
    const RawstorObjectBallot& next, const RawstorObjectConfig& config, bool& ok
) {
    if ((unsigned int)config.role > RAWSTOR_OBJECT_MEMBER_HEALING) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    RawstorObjectMeta meta = _load_witness(id, offset);
    rawstd::caspaxos::Acceptor<RawstorObjectConfig> state{
        {meta.promised.counter, meta.promised.proposer},
        {meta.accepted.counter, meta.accepted.proposer},
        meta.config
    };
    if (!state.within_jump({ballot.counter, ballot.proposer}) ||
        !state.within_jump({next.counter, next.proposer})) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const auto role = config.role;
    // A new role, membership or user data takes a higher epoch.
    const bool same =
        role == meta.config.role &&
        rawstor_object_same_membership(&config, &meta.config, 1) &&
        memcmp(
            config.user_data, meta.config.user_data, sizeof(config.user_data)
        ) == 0;
    ok = config.epoch >= meta.config.epoch &&
         (same || config.epoch > meta.config.epoch) &&
         state.accept(
             {ballot.counter, ballot.proposer}, config,
             {next.counter, next.proposer}
         );
    if (ok) {
        meta.promised = {state.promised().counter, state.promised().proposer};
        meta.accepted = {state.accepted().counter, state.accepted().proposer};
        meta.config = state.value();
        meta.config.role = role;
        _store_witness(id, offset, meta);
    }
    tx.commit();
    return meta;
}

void ObjectStore::remove_witness(
    const RawstdUUID& id, uint64_t offset,
    const std::optional<RawstdUUID>& plan_id
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    if (plan_id) {
        const RawstorObjectConfig config = witness_meta(id, offset).config;
        if (config.epoch != 0 &&
            memcmp(config.plan_id, plan_id->bytes, sizeof(plan_id->bytes)) !=
                0) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
    }
    auto stmt = _db->prepare(
        "DELETE FROM witnesses WHERE object_id=? AND chunk_offset=?"
    );
    stmt->bind_blob(1, id.bytes, sizeof(id.bytes)).bind_int64(2, offset).step();
    if (_db->changes() == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
}

/* The owner of the object, none if there is no such object. */
static std::optional<RawstdUUID>
object_owner(Database& db, const RawstdUUID& id) {
    auto select = db.prepare(
        "SELECT account_id FROM objects WHERE id = ? AND origin_id IS NULL;"
    );
    select->bind_blob(1, id.bytes, sizeof(id.bytes));
    if (!select->step()) {
        return std::nullopt;
    }
    RawstdUUID ret{};
    select->column_uuid(0, &ret);
    return ret;
}

/* The owner of the object, ENOENT if there is no such object. */
static RawstdUUID existing_owner(Database& db, const RawstdUUID& id) {
    std::optional<RawstdUUID> owner = object_owner(db, id);
    if (!owner) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    return *owner;
}

ObjectStore::Access ObjectStore::authorize(
    const rawtls::SpiffeId* peer, RawstorCommandType command,
    const RawstdUUID& object, const std::optional<RawstdUUID>& account,
    const RawstdUUID& mutation,
    const std::optional<OperationType>& operation_type
) {
    Access result{
        std::unique_lock<std::recursive_mutex>(_mutex), RAWSTOR_PERM_ALL, {}
    };
    // The layout is being replaced: answered later. A control connection is
    // still acknowledged, so that an OST can connect to register.
    if (_reconstructing && command != RAWSTOR_CMD_SET_OBJECT) {
        RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
    }
    if (!peer) {
        return result;
    }
    if (peer->type() == rawtls::Type::admin) {
        switch (command) {
        case RAWSTOR_CMD_SET_OBJECT:
        case RAWSTOR_CMD_RESOLVE_OBJECT:
        case RAWSTOR_CMD_RESOLVE_MEMBERSHIP:
        case RAWSTOR_CMD_LIST:
        case RAWSTOR_CMD_LIST_VERSIONS:
        case RAWSTOR_CMD_OBJ_CREATE:
        case RAWSTOR_CMD_OBJ_REMOVE:
        case RAWSTOR_CMD_OBJ_BEGIN_VERSION:
        case RAWSTOR_CMD_OBJ_COMMIT_VERSION:
        case RAWSTOR_CMD_OBJ_REMOVE_VERSION:
        case RAWSTOR_CMD_OBJ_OPERATION_START:
        case RAWSTOR_CMD_OBJ_OPERATION_ABORT:
        case RAWSTOR_CMD_OBJ_OPERATION_FINISH:
        case RAWSTOR_CMD_OBJ_PLAN_CREATE:
        case RAWSTOR_CMD_OBJ_PLAN_RENEW:
        case RAWSTOR_CMD_OBJ_PLAN_PUBLISH:
        case RAWSTOR_CMD_OBJ_PLAN_CLOSE:
        case RAWSTOR_CMD_OBJ_PLAN_ABORT:
        case RAWSTOR_CMD_OBJ_PLAN_RELEASES:
        case RAWSTOR_CMD_OBJ_PLAN_RELEASED:
        case RAWSTOR_CMD_LOCATION_INFO:
        case RAWSTOR_CMD_LIST_LOCATIONS:
        case RAWSTOR_CMD_OBJ_TRANSFER:
        case RAWSTOR_CMD_SET_OWNER:
        case RAWSTOR_CMD_ALLOCATE:
        case RAWSTOR_CMD_RELEASE:
        case RAWSTOR_CMD_META:
            return result;
        default:
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
    }
    // An OST connects only to register (authorize_registration()): it gets the
    // control connection acknowledged and nothing else.
    if (peer->type() == rawtls::Type::ost &&
        command == RAWSTOR_CMD_SET_OBJECT && rawstd_uuid_is_nil(&object)) {
        result.permissions = 0;
        return result;
    }
    if (peer->type() != rawtls::Type::account) {
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
    result.account.emplace();
    rawstd_uuid_from_string(&*result.account, peer->cert_id().c_str());
    result.permissions = peer->permissions().mask(
        rawstd_uuid_is_nil(&object) ? nullptr : object.bytes
    );
    // SET_OBJECT only acknowledges an MDS control connection. A scoped client
    // can connect for its permitted objects without account-wide permissions.
    if (command == RAWSTOR_CMD_SET_OBJECT && rawstd_uuid_is_nil(&object)) {
        for (const auto& entry : peer->permissions().objects) {
            result.permissions |= entry.second;
        }
    }
    if (account && rawstd_uuid_cmp(&*account, &*result.account)) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (rawstd_uuid_is_nil(&object)) {
        switch (command) {
        case RAWSTOR_CMD_RESOLVE_OBJECT:
        case RAWSTOR_CMD_RESOLVE_MEMBERSHIP:
        case RAWSTOR_CMD_LIST_VERSIONS:
        case RAWSTOR_CMD_OBJ_REMOVE:
        case RAWSTOR_CMD_OBJ_BEGIN_VERSION:
        case RAWSTOR_CMD_OBJ_COMMIT_VERSION:
        case RAWSTOR_CMD_OBJ_REMOVE_VERSION:
        case RAWSTOR_CMD_OBJ_OPERATION_START:
        case RAWSTOR_CMD_OBJ_OPERATION_ABORT:
        case RAWSTOR_CMD_OBJ_OPERATION_FINISH:
        case RAWSTOR_CMD_OBJ_PLAN_CREATE:
        case RAWSTOR_CMD_OBJ_PLAN_RENEW:
        case RAWSTOR_CMD_OBJ_PLAN_PUBLISH:
        case RAWSTOR_CMD_OBJ_PLAN_CLOSE:
        case RAWSTOR_CMD_OBJ_PLAN_ABORT:
        case RAWSTOR_CMD_OBJ_PLAN_RELEASES:
        case RAWSTOR_CMD_OBJ_PLAN_RELEASED:
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        default:
            break;
        }
    }
    if (!rawstd_uuid_is_nil(&object)) {
        std::optional<RawstdUUID> owner = object_owner(*_db, object);
        bool new_object = false;
        if (command == RAWSTOR_CMD_OBJ_CREATE && !owner) {
            auto existing = _db->prepare("SELECT 1 FROM objects WHERE id=?;");
            existing->bind_blob(1, object.bytes, sizeof(object.bytes));
            new_object = !existing->step();
        }
        if (!owner && command == RAWSTOR_CMD_OBJ_REMOVE &&
            !rawstd_uuid_is_nil(&mutation)) {
            auto removed = _db->prepare(
                "SELECT account_id FROM removed_owners WHERE "
                "idempotency_key=? AND id=?;"
            );
            removed->bind_blob(1, mutation.bytes, sizeof(mutation.bytes))
                .bind_blob(2, object.bytes, sizeof(object.bytes));
            if (removed->step()) {
                owner.emplace();
                removed->column_uuid(0, &*owner);
            }
        }
        if (!new_object &&
            (!owner || rawstd_uuid_cmp(&*owner, &*result.account))) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
    }
    uint32_t required = 0;
    switch (command) {
    case RAWSTOR_CMD_SET_OBJECT:
        break;
    case RAWSTOR_CMD_LIST:
        required = RAWSTOR_PERM_READ;
        break;
    case RAWSTOR_CMD_RESOLVE_OBJECT:
    case RAWSTOR_CMD_RESOLVE_MEMBERSHIP:
        break;
    case RAWSTOR_CMD_LIST_VERSIONS:
        required = RAWSTOR_PERM_READ;
        break;
    case RAWSTOR_CMD_OBJ_CREATE:
    case RAWSTOR_CMD_OBJ_REMOVE:
    case RAWSTOR_CMD_OBJ_BEGIN_VERSION:
    case RAWSTOR_CMD_OBJ_COMMIT_VERSION:
    case RAWSTOR_CMD_OBJ_REMOVE_VERSION:
    case RAWSTOR_CMD_OBJ_OPERATION_START:
    case RAWSTOR_CMD_OBJ_OPERATION_ABORT:
    case RAWSTOR_CMD_OBJ_OPERATION_FINISH:
    case RAWSTOR_CMD_OBJ_PLAN_CREATE:
    case RAWSTOR_CMD_OBJ_PLAN_RENEW:
    case RAWSTOR_CMD_OBJ_PLAN_PUBLISH:
    case RAWSTOR_CMD_OBJ_PLAN_CLOSE:
    case RAWSTOR_CMD_OBJ_PLAN_ABORT:
    case RAWSTOR_CMD_OBJ_PLAN_RELEASES:
    case RAWSTOR_CMD_OBJ_PLAN_RELEASED:
        required = RAWSTOR_PERM_MANAGE;
        break;
    default:
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
    if (!result.permissions || (required && !(result.permissions & required))) {
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
    // Draining a location is the provider administrator's.
    if (command == RAWSTOR_CMD_OBJ_OPERATION_START &&
        (!operation_type || *operation_type == OperationType::drain)) {
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
    if (command == RAWSTOR_CMD_OBJ_OPERATION_ABORT ||
        command == RAWSTOR_CMD_OBJ_OPERATION_FINISH) {
        const std::optional<Operation> current = operation(object);
        if (current && current->type == OperationType::drain) {
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
    }
    return result;
}

ObjectStore::Access ObjectStore::authorize_witness(
    const rawtls::SpiffeId* peer, RawstorCommandType command,
    const RawstdUUID& object, uint64_t offset, const RawstdUUID& account
) {
    Access result{
        std::unique_lock<std::recursive_mutex>(_mutex), RAWSTOR_PERM_ALL, {}
    };
    if (!peer) {
        return result;
    }
    if (peer->type() != rawtls::Type::account) {
        if (!rawtls::provider_member(peer->type(), command)) {
            RAWSTD_THROW_SYSTEM_ERROR(EACCES);
        }
        return result;
    }
    result.account.emplace();
    rawstd_uuid_from_string(&*result.account, peer->cert_id().c_str());
    result.permissions = peer->permissions().mask(object.bytes);
    uint32_t required = rawtls::member_permission(command);
    if (!required || (result.permissions & required) != required) {
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
    if (command == RAWSTOR_CMD_ALLOCATE &&
        rawstd_uuid_cmp(&account, &*result.account)) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    RawstorObjectMeta meta{};
    try {
        meta = _load_witness(object, offset);
    } catch (const std::system_error& e) {
        if (command == RAWSTOR_CMD_ALLOCATE && e.code().value() == ENOENT) {
            return result;
        }
        throw;
    }
    if (memcmp(
            meta.account_id, result.account->bytes, sizeof(meta.account_id)
        )) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    return result;
}

namespace {

std::optional<Operation>
load_operation(Database& db, const RawstdUUID& object) {
    auto select = db.prepare(
        "SELECT p.operation_id, p.type, p.from_ost, p.to_ost, p.width,"
        " p.state, p.size, o.account_id"
        " FROM operations p JOIN objects o ON o.id = p.object_id"
        " WHERE p.object_id = ?;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes));
    if (!select->step()) {
        return std::nullopt;
    }
    Operation ret;
    select->column_uuid(0, &ret.id);
    ret.object = object;
    ret.type = static_cast<OperationType>(select->column_int64(1));
    select->column_uuid(2, &ret.from);
    select->column_uuid(3, &ret.to);
    ret.width = static_cast<unsigned>(select->column_int64(4));
    ret.state = static_cast<OperationState>(select->column_int64(5));
    ret.size = select->column_int64(6);
    select->column_uuid(7, &ret.account);
    return ret;
}

bool in_topology(Database& db, const RawstdUUID& ost) {
    auto select = db.prepare("SELECT 1 FROM osts WHERE id = ?;");
    select->bind_blob(1, ost.bytes, sizeof(ost.bytes));
    return select->step();
}

bool same_ask(const Operation& a, const Operation& b) {
    return a.type == b.type && rawstd_uuid_cmp(&a.from, &b.from) == 0 &&
           rawstd_uuid_cmp(&a.to, &b.to) == 0 && a.width == b.width &&
           a.size == b.size;
}

/* Whether `ask` fits its type: the fields a type does not use are nil or 0. */
bool well_formed(const Operation& ask) {
    const bool from = !rawstd_uuid_is_nil(&ask.from);
    const bool to = !rawstd_uuid_is_nil(&ask.to);
    if ((ask.type == OperationType::resize) != (ask.size != 0)) {
        return false;
    }
    switch (ask.type) {
    case OperationType::migrate:
        return from && ask.width == 0 &&
               !(to && rawstd_uuid_cmp(&ask.from, &ask.to) == 0);
    case OperationType::mirrors:
        return !from && !to && ask.width <= UINT8_MAX;
    case OperationType::drain:
        return from && !to && ask.width == 0;
    case OperationType::resize:
        return !from && !to && ask.width == 0;
    }
    return false;
}

uint64_t now_ms() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        )
            .count()
    );
}

// Whether the run the operation's id names still holds it.
bool operation_held(Database& db, const RawstdUUID& object) {
    auto select =
        db.prepare("SELECT lease_until FROM operations WHERE object_id = ?;");
    select->bind_blob(1, object.bytes, sizeof(object.bytes));
    return select->step() &&
           static_cast<uint64_t>(select->column_int64(0)) > now_ms();
}

void hold_operation(
    Database& db, const RawstdUUID& object, unsigned int lease
) {
    auto update = db.prepare(
        "UPDATE operations SET lease_until = ? WHERE object_id = ?;"
    );
    update->bind_int64(1, now_ms() + lease)
        .bind_blob(2, object.bytes, sizeof(object.bytes))
        .step();
}

// Passes the operation of the object to the run `operation_id`. Its plans pass
// along, under a generation the earlier run does not have, and held by no run
// until this one asks for them.
void pass_operation(
    Database& db, const RawstdUUID& object, const RawstdUUID& operation_id
) {
    auto update = db.prepare(
        "UPDATE operations SET operation_id = ? WHERE object_id = ?;"
    );
    update->bind_blob(1, operation_id.bytes, sizeof(operation_id.bytes))
        .bind_blob(2, object.bytes, sizeof(object.bytes))
        .step();
    auto fence = db.prepare(
        "UPDATE plans SET operation_id = ?,"
        " generation = generation + 1, lease_until = 0"
        " WHERE object_id = ? AND state IN (1, 2);"
    );
    fence->bind_blob(1, operation_id.bytes, sizeof(operation_id.bytes))
        .bind_blob(2, object.bytes, sizeof(object.bytes))
        .step();
}

// Extends the lease of the operation `operation_id`, if the object still has it
// under that id.
void renew_operation(
    Database& db, const RawstdUUID& object, const RawstdUUID& operation_id,
    unsigned int lease
) {
    const std::optional<Operation> current = load_operation(db, object);
    if (current && current->state != OperationState::done &&
        current->type != OperationType::resize &&
        rawstd_uuid_cmp(&current->id, &operation_id) == 0) {
        hold_operation(db, object, lease);
    }
}

// Whether every published chunk of the object has `width` DATA copies.
bool has_width(Database& db, const RawstdUUID& object, unsigned width) {
    auto other = db.prepare(
        "SELECT 1 FROM chunks c WHERE c.object_id = ? AND c.published"
        " AND (SELECT COUNT(*) FROM slots s"
        " WHERE s.object_id = c.object_id AND s.offset = c.offset"
        " AND s.revision = c.revision AND s.member_role = ?) != ?"
        " LIMIT 1;"
    );
    other->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, RAWSTOR_MEMBER_DATA)
        .bind_int64(3, width);
    return !other->step();
}

// Marks the operation, which has no plan in flight, done, with what that means
// for its object. A running MIRRORS takes its width: every chunk has it.
void finish_operation(Database& db, Operation& current) {
    const RawstdUUID& object = current.object;
    if (current.state == OperationState::running &&
        current.type == OperationType::mirrors) {
        // New chunks take the width once every chunk there is has it.
        auto update = db.prepare(
            "UPDATE objects SET width = ?, revision = revision + 1"
            " WHERE id = ?;"
        );
        update->bind_int64(1, current.width)
            .bind_blob(2, object.bytes, sizeof(object.bytes))
            .step();
    }
    if (current.type == OperationType::resize) {
        if (current.state == OperationState::running) {
            auto grow = db.prepare(
                "UPDATE objects SET logical_size = ?, revision = revision + 1"
                " WHERE id = ?;"
            );
            grow->bind_int64(1, current.size)
                .bind_blob(2, object.bytes, sizeof(object.bytes))
                .step();
        } else if (current.state == OperationState::aborting) {
            // What was reserved goes: the object keeps its size.
            for (const char* sql :
                 {"DELETE FROM slots WHERE object_id = ?1 AND offset >="
                  " (SELECT logical_size FROM objects WHERE id = ?1);",
                  "DELETE FROM chunks WHERE object_id = ?1 AND offset >="
                  " (SELECT logical_size FROM objects WHERE id = ?1);"}) {
                auto drop = db.prepare(sql);
                drop->bind_blob(1, object.bytes, sizeof(object.bytes)).step();
            }
        }
    }
    if (current.state != OperationState::done) {
        current.state = OperationState::done;
        auto update =
            db.prepare("UPDATE operations SET state = ? WHERE object_id = ?;");
        update->bind_int64(1, static_cast<uint64_t>(current.state))
            .bind_blob(2, object.bytes, sizeof(object.bytes))
            .step();
    }
}

// The operation `ender` holds is left to a run once no plan of it is worked on:
// those still in flight are the ones `ender` has let go of.
void let_go_of_operation(
    Database& db, const RawstdUUID& object, const RawstdUUID& ender
) {
    auto update = db.prepare(
        "UPDATE operations SET lease_until = 0 WHERE object_id = ?1"
        " AND operation_id = ?2 AND NOT EXISTS (SELECT 1 FROM plans"
        " WHERE object_id = ?1 AND state IN (1, 2) AND lease_until > ?3);"
    );
    update->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_blob(2, ender.bytes, sizeof(ender.bytes))
        .bind_int64(3, now_ms())
        .step();
}

// finish_operation() of one whose run is gone.
void finish_abandoned(Database& db, Operation& current) {
    // Given up with chunks left as they were: the width stays.
    if (current.state == OperationState::running &&
        current.type == OperationType::mirrors &&
        !has_width(db, current.object, current.width)) {
        current.state = OperationState::aborting;
    }
    finish_operation(db, current);
    RawstdUUIDString name;
    rawstd_uuid_to_string(&current.object, &name);
    rawstd_info("Finished the abandoned operation of object %s\n", name);
}

} // namespace

RawstdUUID ObjectStore::entry_at(
    const std::string& location, const RawstdUUID& object, bool from
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    std::string wanted;
    try {
        wanted = rawstd::URI(location).canonical();
    } catch (const std::system_error&) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstdUUID own{};
    if (std::optional<Operation> current = load_operation(*_db, object);
        current && current->state != OperationState::done) {
        own = from ? current->from : current->to;
    }
    std::optional<RawstdUUID> ret;
    bool several = false;
    const Topology topology = _load_topology();
    for (const TopologyOST& ost : topology.osts()) {
        if (rawstd::URI(ost.location).canonical() != wanted) {
            continue;
        }
        if (rawstd_uuid_cmp(&ost.id, &own) == 0) {
            return own;
        }
        several = several || ret.has_value();
        ret = ost.id;
    }
    if (several) {
        rawstd_error("Several entries of the topology are at a location\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (!ret) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    return *ret;
}

Operation ObjectStore::operation_start(
    const RawstdUUID& idempotency_key, const Operation& ask
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    if (std::optional<std::vector<unsigned char>> recorded = replay_mutation(
            *_db, idempotency_key, MutationType::operation_start, ask.object
        )) {
        // Not applied again: the operation the key was answered with, as it
        // is now.
        std::optional<Operation> current = load_operation(*_db, ask.object);
        if (!current) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        const RawstdUUID id = ResultReader(*recorded).get<RawstdUUID>();
        if (rawstd_uuid_cmp(&current->id, &id) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        return *current;
    }
    if (!well_formed(ask)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const ObjectDescriptor descriptor = _descriptor(ask.object);

    Operation ret = ask;
    // A change to the width the object has, taken here so that no other change
    // comes in between.
    if (ask.type == OperationType::mirrors && ask.width == 0) {
        ret.width = descriptor.policy.width;
    }
    const Operation asked = ret;
    // A resize adds whole chunks, and this object has no chunk size to add
    // them by: refused whatever the size asked.
    if (ask.type == OperationType::resize && descriptor.chunk_size == 0) {
        rawstd_error("A one-chunk object cannot be resized\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    // Nothing to add: no operation to run, or for anything to wait on.
    if (ask.type == OperationType::resize &&
        ask.size == descriptor.logical_size) {
        ret.state = OperationState::done;
        ret.account = existing_owner(*_db, ask.object);
        return ret;
    }
    ret.state = OperationState::running;
    if (std::optional<Operation> current = load_operation(*_db, ask.object);
        current && current->state != OperationState::done) {
        if (!same_ask(*current, asked)) {
            rawstd_error("The object has another operation\n");
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
        ret = *current;
        // A run of its own for every id: the operation passes to this one
        // only once the lease of the other has lapsed. A resize has no run
        // that renews a lease, and is shared by whoever asks for it.
        if (ask.type != OperationType::resize &&
            rawstd_uuid_cmp(&current->id, &ask.id) != 0) {
            if (operation_held(*_db, ask.object)) {
                RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
            }
            ret.id = ask.id;
            pass_operation(*_db, ask.object, ask.id);
        }
    } else {
        if (plan_in_flight(*_db, ask.object)) {
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
        for (const RawstdUUID* ost : {&ask.from, &ask.to}) {
            if (!rawstd_uuid_is_nil(ost) && !in_topology(*_db, *ost)) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
            }
        }
        if (ask.type == OperationType::resize) {
            validate_geometry(ask.size, descriptor.chunk_size);
            /* Grow-only in v1: shrink interacts with GC and versions. */
            if (ask.size < descriptor.logical_size) {
                rawstd_error("Object shrink is not supported\n");
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            // The chunks are placed now and published by the finish.
            insert_chunks(
                *_db, _available_topology(), descriptor,
                nchunks_of(descriptor.logical_size, descriptor.chunk_size),
                nchunks_of(ask.size, descriptor.chunk_size), ask.id
            );
        }
        ret.account = existing_owner(*_db, ask.object);
        auto insert = _db->prepare(
            "INSERT OR REPLACE INTO operations"
            " (object_id, operation_id, type, from_ost, to_ost, width, state,"
            " size)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?);"
        );
        insert->bind_blob(1, ask.object.bytes, sizeof(ask.object.bytes))
            .bind_blob(2, ask.id.bytes, sizeof(ask.id.bytes))
            .bind_int64(3, static_cast<uint64_t>(ask.type))
            .bind_blob(4, ask.from.bytes, sizeof(ask.from.bytes))
            .bind_blob(5, ask.to.bytes, sizeof(ask.to.bytes))
            .bind_int64(6, asked.width)
            .bind_int64(7, static_cast<uint64_t>(ret.state))
            .bind_int64(8, ask.size)
            .step();
    }
    if (ret.type != OperationType::resize) {
        hold_operation(*_db, ask.object, _opts.plan_lease);
    }
    record_mutation(
        *_db, idempotency_key, MutationType::operation_start, ask.object,
        ResultWriter().put(ret.id).data()
    );
    tx.commit();
    return ret;
}

Operation ObjectStore::operation_abort(
    const RawstdUUID& idempotency_key, const RawstdUUID& object,
    const RawstdUUID& operation_id
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Operation> current = load_operation(*_db, object);
    if (!current) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (rawstd_uuid_cmp(&current->id, &operation_id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    if (replay_mutation(
            *_db, idempotency_key, MutationType::operation_abort, object
        )) {
        return *current;
    }
    if (current->state == OperationState::running) {
        current->state = OperationState::aborting;
        auto update = _db->prepare(
            "UPDATE operations SET state = ? WHERE object_id = ?;"
        );
        update->bind_int64(1, static_cast<uint64_t>(current->state))
            .bind_blob(2, object.bytes, sizeof(object.bytes))
            .step();
    }
    record_mutation(
        *_db, idempotency_key, MutationType::operation_abort, object, {}
    );
    tx.commit();
    return *current;
}

Operation ObjectStore::operation_finish(
    const RawstdUUID& idempotency_key, const RawstdUUID& object,
    const RawstdUUID& operation_id
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Operation> current = load_operation(*_db, object);
    if (!current) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (rawstd_uuid_cmp(&current->id, &operation_id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    if (replay_mutation(
            *_db, idempotency_key, MutationType::operation_finish, object
        )) {
        return *current;
    }
    if (plan_in_flight(*_db, object)) {
        RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
    }
    if (current->state == OperationState::running &&
        current->type == OperationType::mirrors &&
        !has_width(*_db, object, current->width)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    finish_operation(*_db, *current);
    record_mutation(
        *_db, idempotency_key, MutationType::operation_finish, object, {}
    );
    tx.commit();
    return *current;
}

std::optional<Operation> ObjectStore::operation(const RawstdUUID& object) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    std::optional<Operation> ret = load_operation(*_db, object);
    tx.commit();
    return ret;
}

namespace {

/*
 * The rows of `plan_changes c JOIN plans r` whose copy an ended
 * plan left behind and nobody released yet: the members that left a closed
 * plan, the ones an aborted one added.
 */
#define SQL_RELEASE_PENDING                                                    \
    "NOT c.released AND ((r.state = 3 AND c.added = 0)"                        \
    " OR (r.state = 4 AND c.added = 1))"

std::vector<RawstdUUID>
releases_of_chunk(Database& db, const RawstdUUID& object, uint64_t offset) {
    auto select = db.prepare(
        "SELECT c.ost_id FROM plan_changes c"
        " JOIN plans r ON r.plan_id = c.plan_id"
        " WHERE r.object_id = ? AND r.offset = ? AND " SQL_RELEASE_PENDING ";"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset);
    std::vector<RawstdUUID> ret;
    while (select->step()) {
        RawstdUUID ost;
        select->column_uuid(0, &ost);
        ret.push_back(ost);
    }
    return ret;
}

/*
 * Whether some version of the object has all of its copies of this chunk on
 * the OSTs of `gone`.
 */
bool version_left_without_copy(
    Database& db, const RawstdUUID& object, uint64_t offset,
    const std::vector<RawstdUUID>& gone
) {
    auto select = db.prepare(
        "SELECT o.id, s.ost_id FROM slots s JOIN objects o"
        " ON o.id = s.object_id WHERE o.origin_id = ? AND NOT o.deleted"
        " AND s.offset = ?;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset);
    std::map<std::string, bool> kept;
    while (select->step()) {
        RawstdUUID version_id;
        RawstdUUID ost;
        select->column_uuid(0, &version_id);
        select->column_uuid(1, &ost);
        bool& stays = kept[key_of(version_id)];
        stays =
            stays ||
            std::none_of(gone.begin(), gone.end(), [&](const RawstdUUID& g) {
                return rawstd_uuid_cmp(&g, &ost) == 0;
            });
    }
    return std::any_of(kept.begin(), kept.end(), [](const auto& version) {
        return !version.second;
    });
}

/*
 * Drops the OST from the layouts of the object's versions of this chunk; the
 * slots left keep their order, numbered from 0.
 */
void drop_version_copies(
    Database& db, const RawstdUUID& object, uint64_t offset,
    const RawstdUUID& ost
) {
    auto select = db.prepare(
        "SELECT s.object_id, s.slot_index, s.ost_id FROM slots s"
        " JOIN objects o ON o.id = s.object_id"
        " WHERE o.origin_id = ? AND NOT o.deleted AND s.offset = ?"
        " ORDER BY s.object_id, s.slot_index;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset);
    struct Slot {
        RawstdUUID version_id;
        uint64_t index;
        bool drop;
    };
    std::vector<Slot> slots;
    while (select->step()) {
        Slot slot{};
        RawstdUUID held;
        select->column_uuid(0, &slot.version_id);
        slot.index = select->column_int64(1);
        select->column_uuid(2, &held);
        slot.drop = rawstd_uuid_cmp(&held, &ost) == 0;
        slots.push_back(slot);
    }
    select.reset();

    auto remove = db.prepare(
        "DELETE FROM slots WHERE object_id = ? AND offset = ?"
        " AND slot_index = ?;"
    );
    auto renumber = db.prepare(
        "UPDATE slots SET slot_index = ? WHERE object_id = ? AND offset = ?"
        " AND slot_index = ?;"
    );
    RawstdUUID version_id{};
    uint64_t next = 0;
    for (const Slot& slot : slots) {
        if (rawstd_uuid_cmp(&slot.version_id, &version_id) != 0) {
            version_id = slot.version_id;
            next = 0;
        }
        if (slot.drop) {
            remove->reset();
            remove->bind_blob(1, version_id.bytes, sizeof(version_id.bytes))
                .bind_int64(2, offset)
                .bind_int64(3, slot.index)
                .step();
            continue;
        }
        if (slot.index != next) {
            renumber->reset();
            renumber->bind_int64(1, next)
                .bind_blob(2, version_id.bytes, sizeof(version_id.bytes))
                .bind_int64(3, offset)
                .bind_int64(4, slot.index)
                .step();
        }
        ++next;
    }
}

/* The OSTs the plan adds, or those whose members leave with it. */
std::vector<RawstdUUID>
plan_osts(Database& db, const RawstdUUID& plan_id, bool added) {
    auto select = db.prepare(
        "SELECT ost_id FROM plan_changes WHERE plan_id = ? AND added = ?;"
    );
    select->bind_blob(1, plan_id.bytes, sizeof(plan_id.bytes))
        .bind_int64(2, added ? 1 : 0);
    std::vector<RawstdUUID> ret;
    while (select->step()) {
        RawstdUUID ost;
        select->column_uuid(0, &ost);
        ret.push_back(ost);
    }
    return ret;
}

/* The OSTs the plan adds a data copy on. */
std::vector<RawstdUUID> added_data(Database& db, const Plan& plan) {
    auto select = db.prepare(
        "SELECT s.ost_id FROM slots s JOIN plan_changes c"
        " ON c.ost_id = s.ost_id WHERE c.plan_id = ? AND c.added"
        " AND s.object_id = ? AND s.offset = ? AND s.revision = ?"
        " AND s.member_role = ?;"
    );
    select->bind_blob(1, plan.plan_id.bytes, sizeof(plan.plan_id.bytes))
        .bind_blob(2, plan.object.bytes, sizeof(plan.object.bytes))
        .bind_int64(3, plan.offset)
        .bind_blob(4, plan.settled.bytes, sizeof(plan.settled.bytes))
        .bind_int64(5, RAWSTOR_MEMBER_DATA);
    std::vector<RawstdUUID> ret;
    while (select->step()) {
        RawstdUUID ost;
        select->column_uuid(0, &ost);
        ret.push_back(ost);
    }
    return ret;
}

/* Adds the OST to the layout of every version of this chunk of the object. */
void add_version_copies(
    Database& db, const RawstdUUID& object, uint64_t offset,
    const RawstdUUID& ost
) {
    auto select = db.prepare(
        "SELECT s.object_id, s.ost_id, s.slot_index FROM slots s"
        " JOIN objects o ON o.id = s.object_id"
        " WHERE o.origin_id = ? AND NOT o.deleted AND s.offset = ?;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset);
    struct Layout {
        RawstdUUID version_id{};
        uint64_t next = 0;
        bool holds = false;
    };
    std::map<std::string, Layout> versions;
    while (select->step()) {
        RawstdUUID version_id;
        RawstdUUID held;
        select->column_uuid(0, &version_id);
        select->column_uuid(1, &held);
        Layout& layout = versions[key_of(version_id)];
        layout.version_id = version_id;
        layout.next =
            std::max<uint64_t>(layout.next, select->column_int64(2) + 1);
        layout.holds = layout.holds || rawstd_uuid_cmp(&held, &ost) == 0;
    }
    select.reset();

    auto insert = db.prepare(
        "INSERT INTO slots (object_id, offset, slot_index, ost_id)"
        " VALUES (?, ?, ?, ?);"
    );
    for (const auto& [key, layout] : versions) {
        if (layout.holds) {
            continue;
        }
        if (layout.next > UINT8_MAX) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        insert->reset();
        insert
            ->bind_blob(
                1, layout.version_id.bytes, sizeof(layout.version_id.bytes)
            )
            .bind_int64(2, offset)
            .bind_int64(3, layout.next)
            .bind_blob(4, ost.bytes, sizeof(ost.bytes))
            .step();
    }
}

/* The size a resize that is not done grows the object to. */
std::optional<uint64_t> resize_size(Database& db, const RawstdUUID& object) {
    const std::optional<Operation> operation = load_operation(db, object);
    if (!operation || operation->type != OperationType::resize ||
        operation->state == OperationState::done) {
        return std::nullopt;
    }
    return operation->size;
}

RawstdUUID draw_uuid() {
    RawstdUUID ret{};
    if (rawstd_uuid7_init(&ret) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    return ret;
}

/*
 * One member of a chunk while a plan is made: where it is in the settled
 * membership the chunk starts from (`source`) and in the one it ends at
 * (`target`), and its slot in that one.
 */
struct Entry {
    RawstdUUID ost;
    RawstorMemberRole role;
    bool source;
    bool target;
    uint8_t final_index;
};

/*
 * Records a membership of the chunk: the slots in `entries`
 * in the order given, each with the votes `voter` and `prev_voter` tell.
 */
void insert_record(
    Database& db, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& revision, RawstorObjectMembershipPhase phase,
    const RawstdUUID& plan_id, const std::vector<const Entry*>& entries,
    const std::function<bool(const Entry&)>& voter,
    const std::function<bool(const Entry&)>& prev_voter, bool published = false
) {
    auto record = db.prepare(
        "INSERT INTO chunks"
        " (object_id, offset, revision, phase, plan_id, published)"
        " VALUES (?, ?, ?, ?, ?, ?);"
    );
    record->bind_blob(1, id.bytes, sizeof(id.bytes))
        .bind_int64(2, offset)
        .bind_blob(3, revision.bytes, sizeof(revision.bytes))
        .bind_int64(4, phase)
        .bind_blob(5, plan_id.bytes, sizeof(plan_id.bytes))
        .bind_int64(6, published)
        .step();

    auto insert = db.prepare(
        "INSERT INTO slots"
        " (object_id, offset, revision, slot_index, ost_id, member_role,"
        " voter, prev_voter)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?);"
    );
    for (size_t i = 0; i < entries.size(); ++i) {
        insert->reset();
        insert->bind_blob(1, id.bytes, sizeof(id.bytes))
            .bind_int64(2, offset)
            .bind_blob(3, revision.bytes, sizeof(revision.bytes))
            .bind_int64(4, i)
            .bind_blob(5, entries[i]->ost.bytes, sizeof(entries[i]->ost.bytes))
            .bind_int64(6, entries[i]->role)
            .bind_int64(7, voter(*entries[i]) ? 1 : 0)
            .bind_int64(8, prev_voter(*entries[i]) ? 1 : 0)
            .step();
    }
}

#define SQL_PLAN_COLUMNS                                                       \
    "SELECT plan_id, object_id, offset, operation_id, owner, generation,"      \
    " state, source_revision, add_revision, joint_revision, settled_revision," \
    " abort_revision, lease_until FROM plans"

Plan read_plan(Statement& select, uint64_t* lease_until = nullptr) {
    Plan ret;
    select.column_uuid(0, &ret.plan_id);
    select.column_uuid(1, &ret.object);
    ret.offset = select.column_int64(2);
    select.column_uuid(3, &ret.operation);
    select.column_uuid(4, &ret.owner);
    ret.generation = select.column_int64(5);
    ret.state = static_cast<PlanState>(select.column_int64(6));
    select.column_uuid(7, &ret.source);
    select.column_uuid(8, &ret.add);
    select.column_uuid(9, &ret.joint);
    select.column_uuid(10, &ret.settled);
    select.column_uuid(11, &ret.abort);
    if (lease_until != nullptr) {
        *lease_until = select.column_int64(12);
    }
    return ret;
}

std::optional<Plan> load_plan(
    Database& db, const RawstdUUID& plan_id, uint64_t* lease_until = nullptr
) {
    auto select = db.prepare(SQL_PLAN_COLUMNS " WHERE plan_id = ?;");
    select->bind_blob(1, plan_id.bytes, sizeof(plan_id.bytes));
    if (!select->step()) {
        return std::nullopt;
    }
    return read_plan(*select, lease_until);
}

std::optional<Plan>
load_chunk_plan(Database& db, const RawstdUUID& object, uint64_t offset) {
    auto select = db.prepare(
        SQL_PLAN_COLUMNS
        " WHERE object_id = ? AND offset = ? AND state IN (1, 2);"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset);
    if (!select->step()) {
        return std::nullopt;
    }
    return read_plan(*select);
}

bool in_flight(const Plan& plan) {
    return plan.state == PlanState::created ||
           plan.state == PlanState::published;
}

RawstdUUID
published_revision(Database& db, const RawstdUUID& object, uint64_t offset) {
    auto select = db.prepare(
        "SELECT revision FROM chunks"
        " WHERE object_id = ? AND offset = ? AND published;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset);
    if (!select->step()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    RawstdUUID ret;
    select->column_uuid(0, &ret);
    return ret;
}

/* Drops the membership records of the chunk with these revisions. */
void retire(
    Database& db, const RawstdUUID& object, uint64_t offset,
    const std::vector<RawstdUUID>& revisions
) {
    auto drop_record = db.prepare(
        "DELETE FROM chunks WHERE object_id = ? AND offset = ?"
        " AND revision = ? AND NOT published;"
    );
    auto drop_slots = db.prepare(
        "DELETE FROM slots WHERE object_id = ? AND offset = ?"
        " AND revision = ?;"
    );
    for (const RawstdUUID& revision : revisions) {
        for (Statement* drop : {drop_record.get(), drop_slots.get()}) {
            drop->reset();
            drop->bind_blob(1, object.bytes, sizeof(object.bytes))
                .bind_int64(2, offset)
                .bind_blob(3, revision.bytes, sizeof(revision.bytes))
                .step();
        }
    }
}

/*
 * Makes the record with this revision the one the chunk publishes, and moves
 * the object's revision on so that cached layouts are refreshed.
 */
void publish(
    Database& db, const RawstdUUID& object, uint64_t offset,
    const RawstdUUID& revision
) {
    auto unpublish = db.prepare(
        "UPDATE chunks SET published = 0 WHERE object_id = ? AND offset = ?;"
    );
    unpublish->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset)
        .step();
    auto set = db.prepare(
        "UPDATE chunks SET published = 1"
        " WHERE object_id = ? AND offset = ? AND revision = ?;"
    );
    set->bind_blob(1, object.bytes, sizeof(object.bytes))
        .bind_int64(2, offset)
        .bind_blob(3, revision.bytes, sizeof(revision.bytes))
        .step();
    auto bump =
        db.prepare("UPDATE objects SET revision = revision + 1 WHERE id = ?;");
    bump->bind_blob(1, object.bytes, sizeof(object.bytes)).step();
}

void set_plan_state(Database& db, const RawstdUUID& plan_id, PlanState state) {
    const bool ended =
        state == PlanState::closed || state == PlanState::aborted;
    auto update = db.prepare(
        "UPDATE plans SET state = ?, ended_at = ? WHERE plan_id = ?;"
    );
    update->bind_int64(1, static_cast<uint64_t>(state))
        .bind_int64(2, ended ? static_cast<uint64_t>(time(nullptr)) : 0)
        .bind_blob(3, plan_id.bytes, sizeof(plan_id.bytes))
        .step();
}

// Drops the plans that ended long ago and left nothing to be released. The age
// covers a request without a key and the record of a plan_create(), which names
// its object; the records naming a plan, a repeat made long after its end.
void drop_old_plans(Database& db) {
    const uint64_t now = static_cast<uint64_t>(time(nullptr));
    auto drop = db.prepare(
        "DELETE FROM plans WHERE state IN (3, 4) AND ended_at < ?"
        " AND plan_id NOT IN (SELECT id FROM applied_mutations)"
        " AND plan_id NOT IN (SELECT c.plan_id FROM plan_changes c"
        " JOIN plans r ON r.plan_id = c.plan_id"
        " WHERE " SQL_RELEASE_PENDING ");"
    );
    drop->bind_int64(
            1, now > mutation_record_ttl_seconds
                   ? now - mutation_record_ttl_seconds
                   : 0
    )
        .step();
}

} // namespace

Plan ObjectStore::plan_create(
    const RawstdUUID& idempotency_key, const RawstdUUID& object,
    uint64_t offset, const RawstdUUID& operation_id, const RawstdUUID& owner
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    {
        // On its own: the run is alive whatever the chunk answers it, a
        // refusal included.
        Transaction renewal(*_db);
        renew_operation(*_db, object, operation_id, _opts.plan_lease);
        renewal.commit();
    }
    Transaction tx(*_db);
    if (std::optional<std::vector<unsigned char>> recorded = replay_mutation(
            *_db, idempotency_key, MutationType::plan_create, object
        )) {
        // The plan this key was answered with, whatever became of it, unless
        // the object has another operation or the plan another generation by
        // now: the reply carries the generation its caller may act under.
        const std::optional<Operation> current = load_operation(*_db, object);
        if (current && rawstd_uuid_cmp(&current->id, &operation_id) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        ResultReader result(*recorded);
        const std::optional<Plan> plan =
            load_plan(*_db, result.get<RawstdUUID>());
        if (!plan) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        if (plan->offset != offset) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        if (plan->generation != result.get<uint64_t>()) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        return *plan;
    }

    // Here, where the plans grow in number.
    drop_old_plans(*_db);

    const ObjectDescriptor descriptor = _descriptor(object);
    if (!chunk_boundary(offset, descriptor.chunk_size) ||
        offset >= descriptor.logical_size) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    const std::optional<Operation> operation = load_operation(*_db, object);
    if (!operation) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (rawstd_uuid_cmp(&operation->id, &operation_id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    // Answered in an aborting operation too: the plan is there to be aborted,
    // and this is how an executor that did not make it learns of it.
    if (std::optional<Plan> current = load_chunk_plan(*_db, object, offset)) {
        // One owner at a time: the plan of another run is not shared while its
        // lease holds, and a run that finds the lease lapsed owns it from
        // here on, under the next generation.
        if (rawstd_uuid_cmp(&current->owner, &owner) != 0) {
            uint64_t lease_until = 0;
            load_plan(*_db, current->plan_id, &lease_until);
            const uint64_t now = now_ms();
            if (lease_until > now) {
                RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
            }
            current->owner = owner;
            ++current->generation;
            auto update = _db->prepare(
                "UPDATE plans SET owner = ?, generation = ?,"
                " lease_until = ? WHERE plan_id = ?;"
            );
            update
                ->bind_blob(
                    1, current->owner.bytes, sizeof(current->owner.bytes)
                )
                .bind_int64(2, current->generation)
                .bind_int64(3, now + _opts.plan_lease)
                .bind_blob(
                    4, current->plan_id.bytes, sizeof(current->plan_id.bytes)
                )
                .step();
        }
        record_mutation(
            *_db, idempotency_key, MutationType::plan_create, object,
            ResultWriter()
                .put(current->plan_id)
                .put(static_cast<uint64_t>(current->generation))
                .data()
        );
        tx.commit();
        return *current;
    }
    if (operation->state != OperationState::running) {
        RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
    }
    // A resize moves no member.
    if (operation->type == OperationType::resize) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    const RawstdUUID published = published_revision(*_db, object, offset);
    const MembershipRecord source = _record(object, offset, published);
    if (source.membership.phase != RAWSTOR_OBJECT_PHASE_SETTLED) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // The members of the chunk, DATA first, and who leaves.
    std::vector<Entry> members;
    unsigned data_width = 0;
    for (size_t i = 0; i < source.slots.size(); ++i) {
        const RawstorMemberRole role = source.membership.slots[i].member_role;
        members.push_back(Entry{source.slots[i].ost_id, role, true, true, 0});
        data_width += role == RAWSTOR_MEMBER_DATA ? 1 : 0;
    }
    const bool has_witness = data_width != members.size();

    unsigned width = data_width;
    std::vector<bool> leaving(members.size(), false);
    if (operation->type == OperationType::mirrors) {
        width = operation->width;
        // The witness follows the parity of the width.
        if (has_witness && width % 2 != 0) {
            for (size_t i = 0; i < members.size(); ++i) {
                leaving[i] = members[i].role == RAWSTOR_MEMBER_WITNESS;
            }
        }
        // Members of weight 0 go first, then the fullest, the last placed
        // before the first.
        std::vector<size_t> order;
        for (size_t i = 0; i < data_width; ++i) {
            if (!rawstd_uuid_is_nil(&members[i].ost)) {
                order.push_back(i);
            }
        }
        if (order.size() > width) {
            const Topology topology = _load_topology();
            std::map<std::string, std::pair<bool, double>> rank;
            for (size_t i : order) {
                auto select =
                    _db->prepare("SELECT used, total FROM osts WHERE id = ?;");
                select->bind_blob(
                    1, members[i].ost.bytes, sizeof(members[i].ost.bytes)
                );
                double fullness = 0;
                if (select->step() && select->column_int64(1) != 0) {
                    fullness = static_cast<double>(select->column_int64(0)) /
                               static_cast<double>(select->column_int64(1));
                }
                bool closed = false;
                for (const TopologyOST& ost : topology.osts()) {
                    if (rawstd_uuid_cmp(&ost.id, &members[i].ost) == 0) {
                        closed = ost.weight == 0;
                    }
                }
                rank[key_of(members[i].ost)] = {closed, fullness};
            }
            std::stable_sort(
                order.begin(), order.end(), [&](size_t a, size_t b) {
                    const auto& ra = rank[key_of(members[a].ost)];
                    const auto& rb = rank[key_of(members[b].ost)];
                    if (ra.first != rb.first) {
                        return ra.first;
                    }
                    if (ra.second != rb.second) {
                        return ra.second > rb.second;
                    }
                    return a > b;
                }
            );
            for (size_t n = 0; n < order.size() - width; ++n) {
                leaving[order[n]] = true;
            }
        }
    } else {
        for (size_t i = 0; i < members.size(); ++i) {
            leaving[i] =
                rawstd_uuid_cmp(&members[i].ost, &operation->from) == 0;
        }
    }
    if (std::find(leaving.begin(), leaving.end(), true) == leaving.end() &&
        operation->type != OperationType::mirrors) {
        RAWSTD_THROW_SYSTEM_ERROR(ENODATA);
    }

    // Missing voters keep their source votes, but occupy no domain in
    // the target. Place replacements for any slots the target still needs.
    bool missing = false;
    for (size_t i = 0; i < members.size(); ++i) {
        if (rawstd_uuid_is_nil(&members[i].ost)) {
            leaving[i] = true;
            missing = true;
            continue;
        }
    }

    // The members that stay, in the slots of the chunk they end as.
    std::vector<PlacementSlot> kept;
    unsigned kept_data = 0;
    for (size_t i = 0; i < members.size(); ++i) {
        members[i].target = !leaving[i];
        if (leaving[i]) {
            continue;
        }
        members[i].final_index = static_cast<uint8_t>(
            members[i].role == RAWSTOR_MEMBER_DATA ? kept_data++ : width
        );
        kept.push_back(PlacementSlot{members[i].final_index, members[i].ost});
    }
    if (kept_data > width) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // The slots that are added: the destination the operation names, or the
    // placement of a new chunk around the members that stay. An OST is placed
    // on only if it is available and has no copy of the chunk to give up: not
    // one that holds a member that leaves, nor one where a release is pending.
    // A chunk tells its members apart by their location, so another entry at
    // the location of a member is none either.
    PlacementPolicy policy = descriptor.policy;
    policy.width = width;
    const Topology loaded = _load_topology();
    const Clock::time_point now = Clock::now();
    const std::vector<RawstdUUID> pending =
        releases_of_chunk(*_db, object, offset);
    std::set<std::string> member_locations;
    for (const TopologyOST& ost : loaded.osts()) {
        for (const Entry& member : members) {
            if (rawstd_uuid_cmp(&member.ost, &ost.id) == 0) {
                member_locations.insert(rawstd::URI(ost.location).canonical());
            }
        }
    }
    std::vector<RawstdUUID> pool_ids;
    for (const TopologyOST& ost : loaded.osts()) {
        bool leaves = false;
        bool stays = false;
        for (size_t i = 0; i < members.size(); ++i) {
            if (rawstd_uuid_cmp(&members[i].ost, &ost.id) == 0) {
                leaves = leaving[i];
                stays = !leaving[i];
            }
        }
        const bool releasing = std::any_of(
            pending.begin(), pending.end(), [&](const RawstdUUID& id) {
                return rawstd_uuid_cmp(&id, &ost.id) == 0;
            }
        );
        const bool shares =
            !stays &&
            member_locations.contains(rawstd::URI(ost.location).canonical());
        if (!leaves && !releasing && !shares &&
            (stays || _alive(ost.id, now))) {
            pool_ids.push_back(ost.id);
        }
    }
    const Topology pool = loaded.select(pool_ids);
    std::vector<PlacementSlot> added;
    if (operation->type == OperationType::migrate &&
        !rawstd_uuid_is_nil(&operation->to)) {
        const TopologyOST* to = nullptr;
        for (const TopologyOST& ost : pool.osts()) {
            if (rawstd_uuid_cmp(&ost.id, &operation->to) == 0) {
                to = &ost;
            }
        }
        size_t gone = 0;
        for (size_t i = 0; i < members.size(); ++i) {
            if (rawstd_uuid_cmp(&members[i].ost, &operation->from) == 0) {
                gone = i;
                break;
            }
        }
        const Role role = members[gone].role == RAWSTOR_MEMBER_DATA
                              ? Role::Data
                              : Role::Witness;
        if (to == nullptr || to->weight == 0 || !to->supports(role) ||
            !_alive(to->id, now)) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        for (const PlacementSlot& slot : kept) {
            for (const TopologyOST& ost : pool.osts()) {
                if (rawstd_uuid_cmp(&ost.id, &slot.ost_id) == 0 &&
                    ost.domain(policy.failure_domain) ==
                        to->domain(policy.failure_domain)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
            }
        }
        added.push_back(
            PlacementSlot{
                static_cast<uint8_t>(role == Role::Data ? kept_data : width),
                to->id
            }
        );
    }
    if (added.empty() || missing) {
        // Reserve an explicit migration destination before filling gaps.
        kept.insert(kept.end(), added.begin(), added.end());
        auto placed = place_chunk(
            pool, object, chunk_index_of(offset, descriptor.chunk_size), policy,
            kept
        );
        added.insert(added.end(), placed.begin(), placed.end());
    }
    if (added.empty() &&
        std::find(leaving.begin(), leaving.end(), true) == leaving.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENODATA);
    }
    // The versions are copied to the data members a plan adds. Without one, a
    // version must keep a copy on the members that stay.
    if (std::none_of(
            added.begin(), added.end(),
            [&](const PlacementSlot& slot) { return slot.slot_index < width; }
        )) {
        std::vector<RawstdUUID> gone;
        for (size_t i = 0; i < members.size(); ++i) {
            if (leaving[i]) {
                gone.push_back(members[i].ost);
            }
        }
        if (version_left_without_copy(*_db, object, offset, gone)) {
            rawstd_error("A version would be left without a copy\n");
            RAWSTD_THROW_SYSTEM_ERROR(ETXTBSY);
        }
    }
    for (const PlacementSlot& slot : added) {
        members.push_back(
            Entry{
                slot.ost_id,
                slot.slot_index < width ? RAWSTOR_MEMBER_DATA
                                        : RAWSTOR_MEMBER_WITNESS,
                false, true, slot.slot_index
            }
        );
    }

    // The add and joint records list both memberships at once.
    if (members.size() > RAWSTOR_OBJECT_MAX_WIDTH) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // The add and joint records list every member, DATA first; the settled
    // one the members that stay and the added, in their slots.
    std::vector<const Entry*> all;
    std::vector<const Entry*> final_members;
    std::vector<const Entry*> before;
    for (RawstorMemberRole role :
         {RAWSTOR_MEMBER_DATA, RAWSTOR_MEMBER_WITNESS}) {
        for (const Entry& member : members) {
            if (member.role == role) {
                all.push_back(&member);
                if (member.target) {
                    final_members.push_back(&member);
                }
                if (member.source) {
                    before.push_back(&member);
                }
            }
        }
    }
    std::sort(
        final_members.begin(), final_members.end(),
        [](const Entry* a, const Entry* b) {
            return a->final_index < b->final_index;
        }
    );

    Plan plan;
    plan.plan_id = draw_uuid();
    plan.object = object;
    plan.offset = offset;
    plan.operation = operation->id;
    plan.owner = owner;
    plan.generation = 1;
    plan.state = PlanState::created;
    plan.source = published;
    plan.add = draw_uuid();
    plan.joint = draw_uuid();
    plan.settled = draw_uuid();
    plan.abort = draw_uuid();

    auto source_voter = [](const Entry& e) { return e.source; };
    auto target_voter = [](const Entry& e) { return e.target; };
    auto always = [](const Entry&) { return true; };
    auto never = [](const Entry&) { return false; };
    insert_record(
        *_db, object, offset, plan.add, RAWSTOR_OBJECT_PHASE_ADD, plan.plan_id,
        all, source_voter, never
    );
    insert_record(
        *_db, object, offset, plan.joint, RAWSTOR_OBJECT_PHASE_JOINT,
        plan.plan_id, all, target_voter, source_voter
    );
    insert_record(
        *_db, object, offset, plan.settled, RAWSTOR_OBJECT_PHASE_SETTLED,
        plan.plan_id, final_members, always, never
    );
    insert_record(
        *_db, object, offset, plan.abort, RAWSTOR_OBJECT_PHASE_SETTLED,
        plan.plan_id, before, always, never
    );

    {
        auto insert = _db->prepare(
            "INSERT INTO plans (plan_id, object_id, offset,"
            " operation_id, owner, generation, lease_until, state,"
            " source_revision, add_revision, joint_revision,"
            " settled_revision, abort_revision)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);"
        );
        insert->bind_blob(1, plan.plan_id.bytes, sizeof(plan.plan_id.bytes))
            .bind_blob(2, object.bytes, sizeof(object.bytes))
            .bind_int64(3, offset)
            .bind_blob(4, plan.operation.bytes, sizeof(plan.operation.bytes))
            .bind_blob(5, owner.bytes, sizeof(owner.bytes))
            .bind_int64(6, plan.generation)
            .bind_int64(7, now_ms() + _opts.plan_lease)
            .bind_int64(8, static_cast<uint64_t>(plan.state))
            .bind_blob(9, plan.source.bytes, sizeof(plan.source.bytes))
            .bind_blob(10, plan.add.bytes, sizeof(plan.add.bytes))
            .bind_blob(11, plan.joint.bytes, sizeof(plan.joint.bytes))
            .bind_blob(12, plan.settled.bytes, sizeof(plan.settled.bytes))
            .bind_blob(13, plan.abort.bytes, sizeof(plan.abort.bytes))
            .step();
    }
    {
        auto insert = _db->prepare(
            "INSERT INTO plan_changes (plan_id, ost_id, added)"
            " VALUES (?, ?, ?);"
        );
        for (const Entry& member : members) {
            if (member.source == member.target ||
                rawstd_uuid_is_nil(&member.ost)) {
                continue;
            }
            insert->reset();
            insert->bind_blob(1, plan.plan_id.bytes, sizeof(plan.plan_id.bytes))
                .bind_blob(2, member.ost.bytes, sizeof(member.ost.bytes))
                .bind_int64(3, member.target ? 1 : 0)
                .step();
        }
    }

    record_mutation(
        *_db, idempotency_key, MutationType::plan_create, object,
        ResultWriter()
            .put(plan.plan_id)
            .put(static_cast<uint64_t>(plan.generation))
            .data()
    );
    tx.commit();
    return plan;
}

OperationState
ObjectStore::plan_renew(const RawstdUUID& plan_id, uint64_t generation) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Plan> plan = load_plan(*_db, plan_id);
    if (!plan) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (!in_flight(*plan) || plan->generation != generation) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    auto update =
        _db->prepare("UPDATE plans SET lease_until = ? WHERE plan_id = ?;");
    update->bind_int64(1, now_ms() + _opts.plan_lease)
        .bind_blob(2, plan_id.bytes, sizeof(plan_id.bytes))
        .step();
    renew_operation(*_db, plan->object, plan->operation, _opts.plan_lease);
    std::optional<Operation> operation = load_operation(*_db, plan->object);
    tx.commit();
    return operation ? operation->state : OperationState::done;
}

Plan ObjectStore::plan_publish(
    const RawstdUUID& idempotency_key, const RawstdUUID& plan_id,
    uint64_t generation
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Plan> plan = load_plan(*_db, plan_id);
    if (!plan) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (plan->generation != generation) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    renew_operation(*_db, plan->object, plan->operation, _opts.plan_lease);
    if (replay_mutation(
            *_db, idempotency_key, MutationType::plan_publish, plan_id
        )) {
        return *plan;
    }
    if (plan->state == PlanState::aborted) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (plan->state == PlanState::created) {
        // The members that leave go from the versions' layouts with the
        // chunk's: their copies are released with them.
        const std::vector<RawstdUUID> gone = plan_osts(*_db, plan_id, false);
        // Every data member added has been given every version of the chunk:
        // none is created or removed while the plan is in flight.
        for (const RawstdUUID& ost : added_data(*_db, *plan)) {
            add_version_copies(*_db, plan->object, plan->offset, ost);
        }
        if (version_left_without_copy(*_db, plan->object, plan->offset, gone)) {
            RAWSTD_THROW_SYSTEM_ERROR(ETXTBSY);
        }
        for (const RawstdUUID& ost : gone) {
            drop_version_copies(*_db, plan->object, plan->offset, ost);
        }
        publish(*_db, plan->object, plan->offset, plan->settled);
        set_plan_state(*_db, plan_id, PlanState::published);
        plan->state = PlanState::published;
    }
    record_mutation(
        *_db, idempotency_key, MutationType::plan_publish, plan_id, {}
    );
    tx.commit();
    return *plan;
}

Plan ObjectStore::plan_close(
    const RawstdUUID& idempotency_key, const RawstdUUID& plan_id,
    uint64_t generation
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Plan> plan = load_plan(*_db, plan_id);
    if (!plan) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (plan->generation != generation) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    renew_operation(*_db, plan->object, plan->operation, _opts.plan_lease);
    if (replay_mutation(
            *_db, idempotency_key, MutationType::plan_close, plan_id
        )) {
        return *plan;
    }
    if (plan->state == PlanState::created ||
        plan->state == PlanState::aborted) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (plan->state == PlanState::published) {
        retire(
            *_db, plan->object, plan->offset,
            {plan->source, plan->add, plan->joint, plan->abort}
        );
        set_plan_state(*_db, plan_id, PlanState::closed);
        plan->state = PlanState::closed;
    }
    record_mutation(
        *_db, idempotency_key, MutationType::plan_close, plan_id, {}
    );
    tx.commit();
    return *plan;
}

Plan ObjectStore::plan_abort(
    const RawstdUUID& idempotency_key, const RawstdUUID& plan_id,
    uint64_t generation
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Plan> plan = load_plan(*_db, plan_id);
    if (!plan) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (plan->generation != generation) {
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    renew_operation(*_db, plan->object, plan->operation, _opts.plan_lease);
    if (replay_mutation(
            *_db, idempotency_key, MutationType::plan_abort, plan_id
        )) {
        return *plan;
    }
    if (plan->state == PlanState::published ||
        plan->state == PlanState::closed) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (plan->state == PlanState::created) {
        publish(*_db, plan->object, plan->offset, plan->abort);
        retire(
            *_db, plan->object, plan->offset,
            {plan->source, plan->add, plan->joint, plan->settled}
        );
        set_plan_state(*_db, plan_id, PlanState::aborted);
        plan->state = PlanState::aborted;
    }
    record_mutation(
        *_db, idempotency_key, MutationType::plan_abort, plan_id, {}
    );
    tx.commit();
    return *plan;
}

std::vector<PendingRelease>
ObjectStore::pending_releases(const RawstdUUID& object) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    auto select = _db->prepare(
        "SELECT r.plan_id, r.offset, c.ost_id, IFNULL(o.location, '')"
        " FROM plan_changes c JOIN plans r ON r.plan_id = c.plan_id"
        " LEFT JOIN osts o ON o.id = c.ost_id"
        " WHERE r.object_id = ? AND " SQL_RELEASE_PENDING
        " ORDER BY r.offset, r.plan_id, c.ost_id;"
    );
    select->bind_blob(1, object.bytes, sizeof(object.bytes));
    std::vector<PendingRelease> ret;
    while (select->step()) {
        PendingRelease release;
        select->column_uuid(0, &release.plan_id);
        release.offset = select->column_int64(1);
        select->column_uuid(2, &release.ost);
        release.location = select->column_text(3);
        ret.push_back(release);
    }
    return ret;
}

void ObjectStore::plan_released(
    const RawstdUUID& plan_id, const RawstdUUID& ost
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    const std::optional<Plan> plan = load_plan(*_db, plan_id);
    if (!plan) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    // Which copies a plan leaves is known by its end only.
    if (in_flight(*plan)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    auto update = _db->prepare(
        "UPDATE plan_changes SET released = 1"
        " WHERE plan_id = ? AND ost_id = ? AND added = ?;"
    );
    update->bind_blob(1, plan_id.bytes, sizeof(plan_id.bytes))
        .bind_blob(2, ost.bytes, sizeof(ost.bytes))
        .bind_int64(3, plan->state == PlanState::aborted ? 1 : 0)
        .step();
    tx.commit();
}

std::vector<OstRelease> ObjectStore::ost_releases(
    const RawstdUUID& ost, const RawstdUUID& plan_id, bool one,
    unsigned int limit
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    // Not of the database that is being replaced.
    if (_reconstructing) {
        return {};
    }
    auto select = _db->prepare(
        one ? "SELECT r.plan_id, r.object_id, r.offset FROM plan_changes c"
              " JOIN plans r ON r.plan_id = c.plan_id"
              " WHERE c.ost_id = ? AND r.plan_id = ? AND " SQL_RELEASE_PENDING
              " LIMIT ?;"
            : "SELECT r.plan_id, r.object_id, r.offset FROM plan_changes c"
              " JOIN plans r ON r.plan_id = c.plan_id"
              " WHERE c.ost_id = ? AND r.plan_id > ? AND " SQL_RELEASE_PENDING
              " ORDER BY r.plan_id LIMIT ?;"
    );
    select->bind_blob(1, ost.bytes, sizeof(ost.bytes))
        .bind_blob(2, plan_id.bytes, sizeof(plan_id.bytes))
        .bind_int64(3, limit);
    std::vector<OstRelease> ret;
    while (select->step()) {
        OstRelease release;
        select->column_uuid(0, &release.plan_id);
        select->column_uuid(1, &release.id);
        release.offset = select->column_int64(2);
        ret.push_back(release);
    }
    return ret;
}

void ObjectStore::clean_up() {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    if (_reconstructing) {
        return;
    }

    // The MDS's own witness is its OST, and nobody else releases for it. No
    // copy of the chunk is placed here while its release is pending.
    std::vector<OstRelease> own;
    if (!rawstd_uuid_is_nil(&_local_witness)) {
        own = ost_releases(_local_witness, RawstdUUID{}, false, clean_up_batch);
    }
    if (!own.empty()) {
        Transaction tx(*_db);
        for (const OstRelease& release : own) {
            auto remove = _db->prepare(
                "DELETE FROM witnesses WHERE object_id = ?"
                " AND chunk_offset = ?;"
            );
            remove->bind_blob(1, release.id.bytes, sizeof(release.id.bytes))
                .bind_int64(2, release.offset)
                .step();
            auto released = _db->prepare(
                "UPDATE plan_changes SET released = 1"
                " WHERE plan_id = ? AND ost_id = ?;"
            );
            released
                ->bind_blob(
                    1, release.plan_id.bytes, sizeof(release.plan_id.bytes)
                )
                .bind_blob(
                    2, _local_witness.bytes, sizeof(_local_witness.bytes)
                )
                .step();
        }
        tx.commit();
    }

    // The leases are kept across a restart, the renewals the MDS missed while
    // it was down are not: every run gets a lease to show itself first.
    const std::chrono::milliseconds lease(_opts.plan_lease);
    if (Clock::now() - _started < lease) {
        return;
    }
    // A resize has no run that holds a lease, so none that can be told dead.
    std::vector<RawstdUUID> lapsed;
    {
        Transaction tx(*_db, db::TransactionMode::read);
        auto select = _db->prepare(
            "SELECT object_id FROM operations WHERE state != ? AND type != ?"
            " AND lease_until + ? <= ?;"
        );
        select->bind_int64(1, static_cast<uint64_t>(OperationState::done))
            .bind_int64(2, static_cast<uint64_t>(OperationType::resize))
            .bind_int64(3, _opts.plan_lease)
            .bind_int64(4, now_ms());
        while (select->step()) {
            RawstdUUID object;
            select->column_uuid(0, &object);
            if (!plan_in_flight(*_db, object)) {
                lapsed.push_back(object);
            }
        }
        tx.commit();
    }
    if (lapsed.empty()) {
        return;
    }
    Transaction tx(*_db);
    for (const RawstdUUID& object : lapsed) {
        std::optional<Operation> current = load_operation(*_db, object);
        if (!current || current->state == OperationState::done ||
            plan_in_flight(*_db, object)) {
            continue;
        }
        finish_abandoned(*_db, *current);
    }
    tx.commit();
}

std::vector<Plan> ObjectStore::abandoned_plans(const RawstdUUID& ender) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    const std::chrono::milliseconds lease(_opts.plan_lease);
    if (_reconstructing || Clock::now() - _started < lease) {
        return {};
    }
    Transaction tx(*_db, db::TransactionMode::read);
    std::vector<RawstdUUID> ids;
    {
        auto select = _db->prepare(
            "SELECT p.plan_id FROM plans p JOIN operations o"
            " ON o.object_id = p.object_id"
            " WHERE p.state IN (1, 2) AND o.state != ?"
            " AND (o.operation_id = ? OR o.lease_until + ? <= ?);"
        );
        select->bind_int64(1, static_cast<uint64_t>(OperationState::done))
            .bind_blob(2, ender.bytes, sizeof(ender.bytes))
            .bind_int64(3, _opts.plan_lease)
            .bind_int64(4, now_ms());
        while (select->step()) {
            select->column_uuid(0, &ids.emplace_back());
        }
    }
    std::vector<Plan> ret;
    for (const RawstdUUID& id : ids) {
        if (std::optional<Plan> plan = load_plan(*_db, id)) {
            ret.push_back(*plan);
        }
    }
    tx.commit();
    return ret;
}

std::optional<Plan>
ObjectStore::take_plan(const RawstdUUID& plan_id, const RawstdUUID& ender) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Plan> plan = load_plan(*_db, plan_id);
    if (!plan || !in_flight(*plan)) {
        return std::nullopt;
    }
    const std::optional<Operation> operation =
        load_operation(*_db, plan->object);
    if (!operation || operation->state == OperationState::done) {
        return std::nullopt;
    }
    if (rawstd_uuid_cmp(&operation->id, &ender) != 0) {
        auto select = _db->prepare(
            "SELECT 1 FROM operations WHERE object_id = ?"
            " AND lease_until + ? <= ?;"
        );
        select->bind_blob(1, plan->object.bytes, sizeof(plan->object.bytes))
            .bind_int64(2, _opts.plan_lease)
            .bind_int64(3, now_ms());
        if (!select->step()) {
            return std::nullopt;
        }
        pass_operation(*_db, plan->object, ender);
    }
    {
        auto update = _db->prepare(
            "UPDATE plans SET owner = ?, lease_until = ? WHERE plan_id = ?;"
        );
        update->bind_blob(1, ender.bytes, sizeof(ender.bytes))
            .bind_int64(2, now_ms() + _opts.plan_lease)
            .bind_blob(3, plan_id.bytes, sizeof(plan_id.bytes))
            .step();
    }
    hold_operation(*_db, plan->object, _opts.plan_lease);
    plan = load_plan(*_db, plan_id);
    tx.commit();
    return plan;
}

void ObjectStore::leave_plan(const Plan& plan, const RawstdUUID& ender) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    {
        auto update = _db->prepare(
            "UPDATE plans SET lease_until = 0"
            " WHERE plan_id = ? AND generation = ?;"
        );
        update->bind_blob(1, plan.plan_id.bytes, sizeof(plan.plan_id.bytes))
            .bind_int64(2, plan.generation)
            .step();
    }
    let_go_of_operation(*_db, plan.object, ender);
    tx.commit();
}

void ObjectStore::finish_taken(
    const RawstdUUID& object, const RawstdUUID& ender
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    std::optional<Operation> current = load_operation(*_db, object);
    if (current && current->state != OperationState::done &&
        rawstd_uuid_cmp(&current->id, &ender) == 0) {
        if (plan_in_flight(*_db, object)) {
            let_go_of_operation(*_db, object, ender);
        } else {
            finish_abandoned(*_db, *current);
        }
    }
    tx.commit();
}

std::optional<Plan> ObjectStore::find_plan(const RawstdUUID& plan_id) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    return load_plan(*_db, plan_id);
}

std::optional<Plan>
ObjectStore::chunk_plan(const RawstdUUID& object, uint64_t offset) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    std::optional<Plan> ret = load_chunk_plan(*_db, object, offset);
    tx.commit();
    return ret;
}

void ObjectStore::set_witness_owner(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& account
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    RawstorObjectMeta meta = _load_witness(id, offset);
    memcpy(meta.account_id, account.bytes, sizeof(meta.account_id));
    _store_witness(id, offset, meta);
    auto update = _db->prepare(
        "UPDATE witnesses SET account_id=? WHERE object_id=? AND chunk_offset=?"
    );
    update->bind_blob(1, account.bytes, sizeof(account.bytes))
        .bind_blob(2, id.bytes, sizeof(id.bytes))
        .bind_int64(3, offset)
        .step();
    tx.commit();
}

std::vector<ChunkEntry> ObjectStore::list_chunks(
    const std::optional<RawstdUUID>& account, RawstdUUID& token,
    unsigned int limit, const std::string& held_by
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    /* The objects an account owns, the nil UUID being one; none lists all. */
    const bool all = !account;
    /* The entries of the topology at the location, normally one. */
    std::vector<RawstdUUID> holders;
    if (!held_by.empty()) {
        std::string wanted;
        try {
            wanted = rawstd::URI(held_by).canonical();
        } catch (const std::system_error&) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        const Topology topology = _load_topology();
        for (const TopologyOST& ost : topology.osts()) {
            if (rawstd::URI(ost.location).canonical() == wanted) {
                holders.push_back(ost.id);
            }
        }
        if (holders.empty()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
    }
    /* The objects with a slot or a version member on one of them. */
    const bool held = !holders.empty();
    if (!held) {
        holders.push_back(RawstdUUID{});
    }
    std::string in = "?";
    for (size_t i = 1; i < holders.size(); ++i) {
        in += ",?";
    }
    const std::string sql =
        "WITH entries AS ("
        "SELECT object_id AS id,chunk_offset,1 AS type,account_id "
        "FROM witnesses WHERE ?=0 "
        "UNION ALL SELECT id,0,2,account_id FROM objects "
        "WHERE origin_id IS NULL AND (?=0 OR id IN ("
        "SELECT COALESCE(o.origin_id,o.id) FROM slots s "
        "JOIN objects o ON o.id = s.object_id WHERE s.ost_id IN (" +
        in +
        ") AND " SQL_IN_LAYOUT "))) "
        "SELECT id,chunk_offset,type,account_id FROM entries WHERE id>? AND "
        "(?=1 OR account_id=?) "
        "ORDER BY id,type DESC,chunk_offset";
    auto stmt = _db->prepare(sql.c_str());
    int position = 1;
    stmt->bind_int64(position++, held ? 1 : 0);
    stmt->bind_int64(position++, held ? 1 : 0);
    for (const RawstdUUID& holder : holders) {
        stmt->bind_blob(position++, holder.bytes, sizeof(holder.bytes));
    }
    RawstdUUID after = token;
    stmt->bind_blob(position++, after.bytes, sizeof(after.bytes));
    stmt->bind_int64(position++, all ? 1 : 0);
    const RawstdUUID owner = account.value_or(RawstdUUID{});
    stmt->bind_blob(position++, owner.bytes, sizeof(owner.bytes));
    std::vector<ChunkEntry> entries;
    RawstdUUID last{};
    unsigned int groups = 0;
    token = {};
    while (stmt->step()) {
        ChunkEntry entry{};
        stmt->column_uuid(0, &entry.id);
        entry.offset = stmt->column_int64(1);
        entry.type = static_cast<RawstorListEntryType>(stmt->column_int64(2));
        stmt->column_uuid(3, &entry.account);
        if (rawstd_uuid_cmp(&entry.id, &last) != 0) {
            if (limit != 0 && groups == limit) {
                token = last;
                break;
            }
            ++groups;
            last = entry.id;
        }
        entries.push_back(entry);
    }
    std::sort(
        entries.begin(), entries.end(),
        [](const ChunkEntry& a, const ChunkEntry& b) {
            int order = rawstd_uuid_cmp(&a.id, &b.id);
            if (order != 0) {
                return order < 0;
            }
            if (a.type != b.type) {
                return a.type > b.type;
            }
            return a.offset < b.offset;
        }
    );
    tx.commit();
    return entries;
}

std::vector<TopologyOST>
ObjectStore::list_locations(RawstdUUID& token, unsigned int limit) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    auto select = _db->prepare(
        "SELECT id, location, weight, roles, domain FROM osts"
        " WHERE id > ? ORDER BY id LIMIT CASE WHEN ? = 0 THEN -1 ELSE ? END;"
    );
    select->bind_blob(1, token.bytes, sizeof(token.bytes))
        .bind_int64(2, limit)
        .bind_int64(3, uint64_t{limit} + 1);
    std::vector<TopologyOST> page;
    while (select->step()) {
        if (limit != 0 && page.size() == limit) {
            token = page.back().id;
            return page;
        }
        page.push_back(read_ost(*select));
    }
    token = {};
    return page;
}

std::shared_ptr<const Topology> ObjectStore::topology() {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    return std::make_shared<const Topology>(_load_topology());
}

Topology ObjectStore::_load_topology() {
    auto select =
        _db->prepare("SELECT id, location, weight, roles, domain FROM osts;");
    Topology topology;
    while (select->step()) {
        topology.add(read_ost(*select));
    }
    return topology;
}

bool ObjectStore::_alive(const RawstdUUID& id, Clock::time_point now) const {
    if (!rawstd_uuid_is_nil(&_local_witness) &&
        rawstd_uuid_cmp(&id, &_local_witness) == 0) {
        return true;
    }
    auto it = _seen.find(key_of(id));
    return it != _seen.end() && !it->second.leaving &&
           now - it->second.at < _lease;
}

void ObjectStore::authorize_registration(
    const rawtls::SpiffeId* peer, const RawstdUUID& id
) {
    if (!peer) {
        return;
    }
    if (peer->type() != rawtls::Type::ost) {
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
    RawstdUUID named{};
    if (rawstd_uuid_from_string(&named, peer->cert_id().c_str()) < 0 ||
        rawstd_uuid_cmp(&named, &id) != 0) {
        RawstdUUIDString claimed;
        rawstd_uuid_to_string(&id, &claimed);
        rawstd_error(
            "OST %s registered as %s\n", peer->cert_id().c_str(), claimed
        );
        RAWSTD_THROW_SYSTEM_ERROR(EPERM);
    }
}

void ObjectStore::set_local_witness(const TopologyOST& witness) {
    check_location(witness.location);
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    auto upsert = _db->prepare(
        "INSERT INTO osts (id, location, weight, roles, domain)"
        " VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET"
        " location = excluded.location, weight = excluded.weight,"
        " roles = excluded.roles, domain = excluded.domain;"
    );
    upsert->bind_blob(1, witness.id.bytes, sizeof(witness.id.bytes))
        .bind_text(2, witness.location)
        .bind_int64(3, witness.weight)
        .bind_int64(4, role_witness)
        .bind_text(5, domain_of(witness))
        .step();
    _local_witness = witness.id;
}

void ObjectStore::register_ost(const OstRegistration& registration) {
    TopologyOST ost{};
    ost.id = registration.id;
    if (rawstd_uuid_is_nil(&ost.id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    check_location(registration.location);
    ost.location = registration.location;
    ost.weight = registration.weight;
    split_domain(registration.domain, ost.path);
    const std::string domain = domain_of(ost);

    std::lock_guard<std::recursive_mutex> lock(_mutex);
    if (!rawstd_uuid_is_nil(&_local_witness) &&
        rawstd_uuid_cmp(&ost.id, &_local_witness) == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }
    const Clock::time_point now = Clock::now();
    RawstdUUIDString name;
    rawstd_uuid_to_string(&ost.id, &name);

    struct Entry {
        std::string location;
        std::string domain;
        uint64_t weight;
        uint64_t roles;
        uint64_t used;
        uint64_t total;
        MemberDigest members;
    };
    auto read_entry = [&]() -> std::optional<Entry> {
        auto select = _db->prepare(
            "SELECT location, weight, roles, domain, used, total, members,"
            " members_hash FROM osts WHERE id = ?;"
        );
        select->bind_blob(1, ost.id.bytes, sizeof(ost.id.bytes));
        if (!select->step()) {
            return std::nullopt;
        }
        return Entry{
            select->column_text(0),
            select->column_text(3),
            select->column_int64(1),
            select->column_int64(2),
            select->column_int64(4),
            select->column_int64(5),
            {select->column_int64(6), select->column_int64(7)}
        };
    };
    auto topology_changed = [&](const std::optional<Entry>& entry) {
        return !entry || entry->location != ost.location ||
               entry->weight != ost.weight ||
               entry->roles != (role_data | role_witness) ||
               entry->domain != domain;
    };
    auto sample_changed = [&](const std::optional<Entry>& entry) {
        return registration.sampled &&
               (!entry || entry->used != registration.info.used ||
                entry->total != registration.info.total ||
                entry->members != registration.members);
    };

    auto entry = read_entry();
    if (topology_changed(entry) || sample_changed(entry)) {
        Transaction tx(*_db);
        entry = read_entry();
        // One id, one OST: another process with the same identity is refused
        // for as long as the first one keeps registering.
        if (entry && entry->location != ost.location && _alive(ost.id, now)) {
            rawstd_error(
                "OST %s registered at %s while it is registered at %s\n", name,
                printable_location(ost.location).c_str(),
                printable_location(entry->location).c_str()
            );
            RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
        }

        if (!entry) {
            rawstd_info(
                "OST %s registered at %s in %s\n", name,
                printable_location(ost.location).c_str(), domain.c_str()
            );
        } else {
            if (entry->location != ost.location) {
                rawstd_info(
                    "OST %s moved from %s to %s\n", name,
                    printable_location(entry->location).c_str(),
                    printable_location(ost.location).c_str()
                );
            }
            // A domain or weight is the OST's own setting. The chunks placed
            // under the old one stay where they are, even where two copies of a
            // chunk now share a domain.
            if (!entry->domain.empty() && entry->domain != domain) {
                rawstd_warning(
                    "OST %s moved from failure domain %s to %s; chunks placed "
                    "on "
                    "it stay where they are\n",
                    name, entry->domain.c_str(), domain.c_str()
                );
            }
            if (!entry->domain.empty() && entry->weight != ost.weight) {
                rawstd_warning(
                    "OST %s changed its weight from %llu to %llu\n", name,
                    (unsigned long long)entry->weight,
                    (unsigned long long)ost.weight
                );
            }
        }

        const bool resampled = sample_changed(entry);
        if (topology_changed(entry)) {
            auto upsert = _db->prepare(
                "INSERT INTO osts (id, location, weight, roles, domain)"
                " VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET"
                " location = excluded.location, weight = excluded.weight,"
                " roles = excluded.roles, domain = excluded.domain;"
            );
            upsert->bind_blob(1, ost.id.bytes, sizeof(ost.id.bytes))
                .bind_text(2, ost.location)
                .bind_int64(3, ost.weight)
                .bind_int64(4, role_data | role_witness)
                .bind_text(5, domain)
                .step();
        }
        if (resampled) {
            auto update = _db->prepare(
                "UPDATE osts SET used = ?, total = ?, members = ?,"
                " members_hash = ? WHERE id = ?;"
            );
            update->bind_int64(1, registration.info.used)
                .bind_int64(2, registration.info.total)
                .bind_int64(3, registration.members.count)
                .bind_int64(4, registration.members.hash)
                .bind_blob(5, ost.id.bytes, sizeof(ost.id.bytes))
                .step();
        }
        tx.commit();
    }

    // Not with a layout that is being replaced.
    if (registration.sampled && !registration.leaving && !_reconstructing) {
        _check_members(ost, registration.members, now);
    }
    const bool was_alive = _alive(ost.id, now);
    _seen[key_of(ost.id)] = Seen{now, registration.leaving};
    if (registration.leaving) {
        rawstd_info("OST %s is leaving\n", name);
    } else if (!was_alive && entry) {
        rawstd_info("OST %s is available\n", name);
    }
    // Until publication there are no slot rows to pin scanned OSTs.
    if (!_reconstructing) {
        _sweep(now, registration.leaving);
    }
}

/*
 * Drops the entries of the OSTs that are unavailable and hold nothing: they
 * take no chunks and no chunk refers to them, and an OST that comes back
 * registers again. One that has not registered since the MDS started gets a
 * lease to do so first. Runs at most once a lease, or at once for an OST that
 * has just left.
 */
void ObjectStore::_sweep(Clock::time_point now, bool force) {
    if (!force && now - _last_sweep < _lease) {
        return;
    }
    auto find_gone = [&]() {
        // A slot of any kind holds an OST, the records of a plan included,
        // and so do a copy that is still to be released there and an
        // unfinished operation that names it: a repeated run asks for it.
        auto held = _db->prepare(
            "SELECT 1 WHERE EXISTS"
            " (SELECT 1 FROM slots WHERE ost_id = ?1)"
            " OR EXISTS (SELECT 1 FROM plan_changes c"
            " JOIN plans r ON r.plan_id = c.plan_id"
            " WHERE c.ost_id = ?1 AND " SQL_RELEASE_PENDING ")"
            " OR EXISTS (SELECT 1 FROM operations"
            " WHERE (from_ost = ?1 OR to_ost = ?1) AND state != 3);"
        );
        std::vector<RawstdUUID> gone;
        const Topology topology = _load_topology();
        for (const TopologyOST& ost : topology.osts()) {
            if (_alive(ost.id, now)) {
                continue;
            }
            auto seen = _seen.find(key_of(ost.id));
            if (seen == _seen.end() && now - _started < _lease) {
                continue;
            }
            held->reset();
            held->bind_blob(1, ost.id.bytes, sizeof(ost.id.bytes));
            if (held->step()) {
                continue;
            }
            gone.push_back(ost.id);
        }
        return gone;
    };
    std::vector<RawstdUUID> gone;
    {
        Transaction tx(*_db, db::TransactionMode::read);
        gone = find_gone();
        tx.commit();
    }
    if (gone.empty()) {
        _last_sweep = now;
        return;
    }
    Transaction tx(*_db);
    gone = find_gone();
    auto del = _db->prepare("DELETE FROM osts WHERE id = ?;");
    for (const RawstdUUID& id : gone) {
        del->reset();
        del->bind_blob(1, id.bytes, sizeof(id.bytes)).step();
    }
    tx.commit();
    _last_sweep = now;
    for (const RawstdUUID& id : gone) {
        _seen.erase(key_of(id));
        RawstdUUIDString name;
        rawstd_uuid_to_string(&id, &name);
        rawstd_info("OST %s left the topology\n", name);
    }
}

bool ObjectStore::backend_available(const RawstdUUID& id) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    if (!_alive(id, Clock::now())) {
        return false;
    }
    auto select = _db->prepare("SELECT 1 FROM osts WHERE id = ?;");
    select->bind_blob(1, id.bytes, sizeof(id.bytes));
    return select->step();
}

std::vector<TopologyOST> ObjectStore::available_osts() {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    std::vector<TopologyOST> ret;
    const Clock::time_point now = Clock::now();
    const Topology topology = _load_topology();
    for (const TopologyOST& ost : topology.osts()) {
        if (rawstd_uuid_cmp(&ost.id, &_local_witness) != 0 &&
            _alive(ost.id, now)) {
            ret.push_back(ost);
        }
    }
    return ret;
}

void ObjectStore::set_reconstructing(bool reconstructing) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    _reconstructing = reconstructing;
}

std::vector<Member> ObjectStore::members_on(const RawstdUUID& ost) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    auto select = select_members_on(*_db, ost);
    std::vector<Member> ret;
    while (select->step()) {
        Member member{};
        select->column_uuid(0, &member.id);
        member.offset = select->column_int64(1);
        ret.push_back(member);
    }
    return ret;
}

void ObjectStore::set_disagreement_listener(
    std::function<void(const TopologyOST&)> listener
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    _on_disagreement = std::move(listener);
}

/*
 * A disagreement is given a lease to go away before it is reported: between
 * a create's reply and the client creating the chunks, the layout places
 * members the OST does not have yet, until its next sample.
 */
void ObjectStore::_check_members(
    const TopologyOST& ost, const MemberDigest& reported, Clock::time_point now
) {
    const std::string key = key_of(ost.id);
    Digests& digests = _digests[key];
    MemberDigest expected;
    auto select = select_members_on(*_db, ost.id);
    while (select->step()) {
        RawstdUUID id;
        select->column_uuid(0, &id);
        expected.add(id, select->column_int64(1));
    }
    if (!digests.checked || digests.reported != reported ||
        digests.expected != expected) {
        digests.reported = reported;
        digests.expected = expected;
        digests.checked = true;
        if (reported == expected) {
            if (digests.reported_disagreement) {
                RawstdUUIDString name;
                rawstd_uuid_to_string(&ost.id, &name);
                rawstd_info("OST %s agrees with the layout again\n", name);
            }
            digests.disagreeing.reset();
            digests.reported_disagreement = false;
        } else {
            digests.disagreeing = now;
            digests.reported_disagreement = false;
        }
    }
    if (digests.disagreeing && !digests.reported_disagreement &&
        now - *digests.disagreeing >= _lease) {
        digests.reported_disagreement = true;
        RawstdUUIDString name;
        rawstd_uuid_to_string(&ost.id, &name);
        rawstd_warning(
            "OST %s disagrees with the layout: it holds %llu member(s), the "
            "layout places %llu on it; listing it\n",
            name, (unsigned long long)digests.reported.count,
            (unsigned long long)digests.expected.count
        );
        if (_on_disagreement) {
            _on_disagreement(ost);
        }
    }
}

RawstorLocationInfo ObjectStore::info() {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    RawstorLocationInfo result{};
    // A witness holds no data: the MDS's own counts no storage.
    auto select = _db->prepare("SELECT used, total FROM osts WHERE roles & ?;");
    select->bind_int64(1, role_data);
    while (select->step()) {
        uint64_t used = select->column_int64(0);
        uint64_t total = select->column_int64(1);
        if (used > UINT64_MAX - result.used ||
            total > UINT64_MAX - result.total) {
            RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
        }
        result.used += used;
        result.total += total;
    }
    return result;
}

Topology ObjectStore::_available_topology() {
    const Clock::time_point now = Clock::now();
    std::vector<RawstdUUID> ids;
    const Topology topology = _load_topology();
    for (const TopologyOST& ost : topology.osts()) {
        if (_alive(ost.id, now)) {
            ids.push_back(ost.id);
        }
    }
    return topology.select(ids);
}

ObjectDescriptor ObjectStore::create(
    const RawstdUUID& account, const RawstdUUID& idempotency_key,
    const RawstdUUID& id, uint64_t logical_size, uint64_t chunk_size,
    const PlacementPolicy& policy
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    validate_geometry(logical_size, chunk_size);
    Transaction tx(*_db);

    if (replay_mutation(*_db, idempotency_key, MutationType::create, id)) {
        try {
            return _descriptor(id);
        } catch (const std::system_error& e) {
            if (e.code().value() != ENOENT) {
                throw;
            }
            // Created, then removed again by the caller's own rollback:
            // this retry creates it afresh (record_mutation() below replaces
            // the stale record).
        }
    }

    // The copies an object of this id left behind have the names the new
    // one's chunks would take.
    {
        auto pending = _db->prepare(
            "SELECT 1 FROM plan_changes c"
            " JOIN plans r ON r.plan_id = c.plan_id"
            " WHERE r.object_id = ? AND " SQL_RELEASE_PENDING " LIMIT 1;"
        );
        pending->bind_blob(1, id.bytes, sizeof(id.bytes));
        if (pending->step()) {
            rawstd_error("Copies of this object are still to be released\n");
            RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
        }
    }

    ObjectDescriptor ret{};
    ret.id = id;
    ret.logical_size = logical_size;
    ret.chunk_size = chunk_size;
    ret.policy = policy;
    ret.revision = 1;

    uint64_t nchunks = nchunks_of(logical_size, chunk_size);

    /* Hard-fails on an unsatisfiable topology before anything lands. */
    Topology available = _available_topology();
    place_chunk(available, ret.id, 0, policy);

    {
        auto insert = _db->prepare(
            "INSERT INTO objects"
            " (id, account_id, logical_size, chunk_size, width,"
            " failure_domain, stripe_width, revision)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?);"
        );
        insert->bind_blob(1, ret.id.bytes, sizeof(ret.id.bytes))
            .bind_blob(2, account.bytes, sizeof(account.bytes))
            .bind_int64(3, logical_size)
            .bind_int64(4, chunk_size)
            .bind_int64(5, policy.width)
            .bind_int64(6, static_cast<uint64_t>(policy.failure_domain))
            .bind_int64(7, policy.stripe_width)
            .bind_int64(8, ret.revision)
            .step();
    }

    insert_chunks(*_db, available, ret, 0, nchunks);

    record_mutation(*_db, idempotency_key, MutationType::create, id, {});

    tx.commit();

    return ret;
}

ObjectLayout ObjectStore::open(
    const RawstdUUID& id, const RawstdUUID& version_id, bool resizing
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    ObjectLayout layout = _open_layout(id, version_id, resizing);
    tx.commit();
    return layout;
}

ObjectLayout ObjectStore::_open_layout(
    const RawstdUUID& id, const RawstdUUID& version_id, bool resizing
) {
    ObjectLayout ret{};
    ret.descriptor = _descriptor(id, version_id);
    bool live = rawstd_uuid_is_nil(&version_id);
    const RawstdUUID& row_id = live ? id : version_id;
    if (live && resizing) {
        ret.descriptor.logical_size =
            resize_size(*_db, id).value_or(ret.descriptor.logical_size);
    }

    uint64_t chunk_size = ret.descriptor.chunk_size;
    uint64_t nchunks = nchunks_of(ret.descriptor.logical_size, chunk_size);
    ret.chunks.resize(nchunks);
    ret.memberships.resize(nchunks);

    // A live chunk's slots are those of its published membership record; a
    // version's layout has no record (a nil revision).
    auto select = _db->prepare(
        live ? "SELECT s.offset, s.slot_index, s.ost_id, s.member_role,"
               " s.voter, s.prev_voter, m.revision, m.phase, m.plan_id"
               " FROM slots s JOIN chunks m"
               " ON m.object_id = s.object_id AND m.offset = s.offset"
               " AND m.revision = s.revision"
               " WHERE s.object_id = ? AND m.published AND s.offset < ?"
               " ORDER BY s.offset, s.slot_index;"
             : "SELECT offset, slot_index, ost_id, member_role, voter,"
               " prev_voter, zeroblob(16), 0, zeroblob(16) FROM slots"
               " WHERE object_id = ? AND revision = zeroblob(16)"
               " ORDER BY offset, slot_index;"
    );
    select->bind_blob(1, row_id.bytes, sizeof(row_id.bytes));
    if (live) {
        // Past the size are the chunks a resize has reserved.
        select->bind_int64(
            2,
            chunk_size == 0 ? ret.descriptor.logical_size : nchunks * chunk_size
        );
    }

    while (select->step()) {
        uint64_t offset = select->column_int64(0);
        uint64_t index = chunk_index_of(offset, chunk_size);
        if (index >= nchunks || !chunk_boundary(offset, chunk_size)) {
            rawstd_error("MDS store: invalid chunk offset\n");
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        PlacementSlot slot{};
        slot.slot_index = static_cast<uint8_t>(select->column_int64(1));
        select->column_uuid(2, &slot.ost_id);
        ret.chunks[index].push_back(slot);
        ChunkMembership& membership = ret.memberships[index];
        membership.slots.push_back(
            MembershipSlot{
                static_cast<RawstorMemberRole>(select->column_int64(3)),
                select->column_int64(4) != 0,
                select->column_int64(5) != 0,
            }
        );
        select->column_uuid(6, &membership.revision);
        membership.phase =
            static_cast<RawstorObjectMembershipPhase>(select->column_int64(7));
        select->column_uuid(8, &membership.plan_id);
    }

    /*
     * A chunk with no slots at all is unroutable: hard error. Fewer slots
     * than the policy width is a degraded but usable layout (a reconstruct
     * scan that could not find every copy); the mirror layer handles the
     * reduced redundancy.
     */
    for (size_t index = 0; index < ret.chunks.size(); ++index) {
        if (ret.chunks[index].empty()) {
            rawstd_error("MDS store: chunk layout is missing a chunk\n");
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        const auto width = ret.descriptor.policy.width;
        const auto expected = width + (width % 2 == 0 ? 1u : 0u);
        if (live && ret.chunks[index].size() != expected) {
            rawstd_warning(
                "MDS store: chunk %zu has %zu of %u slots\n", index,
                ret.chunks[index].size(), expected
            );
        }
    }

    return ret;
}

MembershipRecord ObjectStore::membership(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    ObjectDescriptor descriptor = _descriptor(id);
    if (!chunk_boundary(offset, descriptor.chunk_size) ||
        offset >= descriptor.logical_size) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    MembershipRecord ret = _record(id, offset, revision);
    tx.commit();
    return ret;
}

MembershipRecord ObjectStore::_record(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
) {
    MembershipRecord ret{};
    {
        auto record = _db->prepare(
            "SELECT phase, plan_id FROM chunks"
            " WHERE object_id = ? AND offset = ? AND revision = ?;"
        );
        record->bind_blob(1, id.bytes, sizeof(id.bytes))
            .bind_int64(2, offset)
            .bind_blob(3, revision.bytes, sizeof(revision.bytes));
        if (!record->step()) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        ret.membership.revision = revision;
        ret.membership.phase =
            static_cast<RawstorObjectMembershipPhase>(record->column_int64(0));
        record->column_uuid(1, &ret.membership.plan_id);
    }

    auto select = _db->prepare(
        "SELECT slot_index, ost_id, member_role, voter, prev_voter FROM slots"
        " WHERE object_id = ? AND offset = ? AND revision = ?"
        " ORDER BY slot_index;"
    );
    select->bind_blob(1, id.bytes, sizeof(id.bytes))
        .bind_int64(2, offset)
        .bind_blob(3, revision.bytes, sizeof(revision.bytes));
    while (select->step()) {
        PlacementSlot slot{};
        slot.slot_index = static_cast<uint8_t>(select->column_int64(0));
        select->column_uuid(1, &slot.ost_id);
        ret.slots.push_back(slot);
        ret.membership.slots.push_back(
            MembershipSlot{
                static_cast<RawstorMemberRole>(select->column_int64(2)),
                select->column_int64(3) != 0,
                select->column_int64(4) != 0,
            }
        );
    }
    return ret;
}

// What the database has of a version id of an object.
struct SavedVersion {
    bool committed = false;
    // Removed, as opposed to reserved by a creation or not confirmed by an
    // earlier scan.
    bool removed = false;
    RawstdUUID account;
    uint64_t logical_size = 0;
    uint64_t chunk_size = 0;
    unsigned int width = 0;
    uint64_t failure_domain = 0;
    uint64_t stripe_width = 0;
    uint64_t revision = 0;
    std::map<uint64_t, std::vector<RawstdUUID>> slots;
};

// The copies of a version the scan has found, by chunk offset.
struct ScannedVersion {
    struct Copy {
        RawstdUUID ost;
        bool registered;
    };
    // The size the marks record; 0 with none.
    uint64_t size = 0;
    std::map<uint64_t, std::vector<Copy>> chunks;

    bool registered() const {
        return std::any_of(chunks.begin(), chunks.end(), [](const auto& chunk) {
            return std::any_of(
                chunk.second.begin(), chunk.second.end(),
                [](const Copy& c) { return c.registered; }
            );
        });
    }
};

namespace {

// A set keeps its name across phases. An older copy can still identify
// its vote, but says nothing about a set it has never seen.
bool belongs(
    const RawstorObjectConfig& config, const RawstorObjectVoterSet& set
) {
    if (rawstor_object_voter_set_empty(&set)) {
        return false;
    }
    for (const auto* own : {&config.source, &config.target}) {
        if (memcmp(own->revision, set.revision, 16) == 0) {
            if (own->data != set.data || own->witnesses != set.witnesses) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
            }
            return own->member;
        }
    }
    return false;
}

struct ScannedChunk;

// A membership record the database that is being replaced has.
struct SavedRecord {
    RawstdUUID revision;
    RawstorObjectMembershipPhase phase;
    RawstdUUID plan_id;
    bool published;
    // `source` is the record's voter, `target` its prev_voter.
    std::vector<Entry> members;

    bool complete() const {
        return std::none_of(members.begin(), members.end(), [](const Entry& e) {
            return rawstd_uuid_is_nil(&e.ost);
        });
    }

    bool has(const RawstdUUID& ost) const {
        return std::any_of(members.begin(), members.end(), [&](const Entry& e) {
            return rawstd_uuid_cmp(&e.ost, &ost) == 0;
        });
    }

    void restore(Database& db, const RawstdUUID& id, uint64_t offset) const {
        std::vector<const Entry*> ordered;
        for (const Entry& member : members) {
            ordered.push_back(&member);
        }
        insert_record(
            db, id, offset, revision, phase, plan_id, ordered,
            [](const Entry& e) { return e.source; },
            [](const Entry& e) { return e.target; }, true
        );
    }
};

// What the database has of an object.
struct SavedObject {
    RawstdUUID account;
    uint64_t logical_size;
    uint64_t chunk_size;
    unsigned int width;
    uint64_t failure_domain;
    uint64_t stripe_width;
    uint64_t revision;
    std::map<uint64_t, std::vector<SavedRecord>> chunks;

    // The record that names every member of the chunk the scan has found: the
    // one of the revision the copies have accepted, or the published one for
    // a chunk whose copies have accepted none. A record that misses a member
    // itself adds nothing to the scan. With no `chunk`, the scan has found no
    // copy, and it is the published record.
    const SavedRecord* find(uint64_t offset, const ScannedChunk* chunk) const;
};

struct ScannedChunk {
    std::vector<const ScanRecord*> copies;
    const RawstorObjectMeta* latest = nullptr;

    std::vector<Entry> members;
    bool valid = false;

    // Validate before writing any rows so that a bad summary leaves only
    // this offset unpublished. Storage errors still abort the transaction.
    void prepare() {
        auto ballot = [](const auto& meta) {
            return std::pair(meta.accepted.counter, meta.accepted.proposer);
        };
        for (const auto* copy : copies) {
            const auto& m = copy->meta;
            if ((m.member_role != RAWSTOR_MEMBER_DATA &&
                 m.member_role != RAWSTOR_MEMBER_WITNESS) ||
                !rawstor_object_membership_valid(&m.config)) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
            }
            if (!rawstor_object_uuid_nil(m.config.revision) &&
                (!latest || ballot(m) > ballot(*latest))) {
                latest = &m;
            }
        }
        if (!latest) {
            if (copies.size() > RAWSTOR_OBJECT_MAX_WIDTH) {
                RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
            }
            return;
        }

        // Rebuild the observed record, even when only one copy accepted
        // it. Only a register proposer can establish a decision.
        const auto& c = latest->config;

        for (auto* copy : copies) {
            const auto& m = copy->meta;
            if (m.accepted.counter == latest->accepted.counter &&
                m.accepted.proposer == latest->accepted.proposer &&
                !rawstor_object_same_membership(&m.config, &c, 0)) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
            }
            bool source = belongs(m.config, c.source);
            bool target = belongs(m.config, c.target);
            if (source || target) {
                members.push_back(
                    {copy->ost_id, m.member_role, source, target, 0}
                );
            }
        }
        // Missing votes may overlap, but a scan cannot infer that two
        // missing votes belong to the same OST.
        for (bool source : {true, false}) {
            const auto& set = source ? c.source : c.target;
            if (rawstor_object_voter_set_empty(&set)) {
                continue;
            }
            if (!set.data || set.witnesses > 1) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
            }
            for (auto role : {RAWSTOR_MEMBER_DATA, RAWSTOR_MEMBER_WITNESS}) {
                int missing =
                    role == RAWSTOR_MEMBER_DATA ? set.data : set.witnesses;
                for (const auto& e : members) {
                    if (e.role == role && (source ? e.source : e.target)) {
                        --missing;
                    }
                }
                if (missing < 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
                }
                while (missing-- > 0) {
                    members.push_back({{}, role, source, !source, 0});
                }
            }
        }
        if (members.size() > RAWSTOR_OBJECT_MAX_WIDTH) {
            RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
        }
    }

    void restore(Database& db, const RawstdUUID& id, uint64_t offset) const {
        if (!latest) {
            std::vector<PlacementSlot> slots;
            for (auto* copy : copies) {
                slots.push_back(
                    {static_cast<uint8_t>(slots.size()), copy->ost_id}
                );
            }
            publish_settled(db, id, offset, slots, slots.size(), {});
            return;
        }

        const auto& c = latest->config;
        const bool joint = c.phase == RAWSTOR_OBJECT_PHASE_JOINT;
        std::vector<const Entry*> ordered;
        for (auto role : {RAWSTOR_MEMBER_DATA, RAWSTOR_MEMBER_WITNESS}) {
            for (const auto& member : members) {
                if (member.role == role) {
                    ordered.push_back(&member);
                }
            }
        }
        RawstdUUID revision, plan;
        memcpy(revision.bytes, c.revision, 16);
        memcpy(plan.bytes, c.plan_id, 16);
        insert_record(
            db, id, offset, revision, c.phase, plan, ordered,
            [joint](const Entry& e) { return joint ? e.target : e.source; },
            [joint](const Entry& e) { return joint && e.source; }, true
        );
    }
};

struct StoredPolicy {
    uint64_t failure_domain;
    uint64_t stripe_width;
};

// The policy most copies of the object carry. Every copy is allocated under
// the one of its object, so they disagree only if one is damaged.
StoredPolicy
scanned_policy(const std::map<uint64_t, ScannedChunk>& chunks, const char* id) {
    std::map<std::pair<unsigned int, uint64_t>, size_t> votes;
    for (const auto& [offset, chunk] : chunks) {
        for (const auto* copy : chunk.copies) {
            const RawstorObjectSpec& spec = copy->meta.spec;
            if (spec.failure_domain >= RAWSTOR_OBJ_DOMAIN_OST &&
                spec.failure_domain <= RAWSTOR_OBJ_DOMAIN_DC) {
                ++votes[{spec.failure_domain, spec.stripe_width}];
            }
        }
    }
    if (votes.empty()) {
        return {
            static_cast<uint64_t>(rawstor::mdsserver::Level::OST), STRIPE_ALL
        };
    }
    if (votes.size() > 1) {
        rawstd_warning(
            "reconstruct: %s: the copies differ in the placement policy\n", id
        );
    }
    const auto best = std::max_element(
        votes.begin(), votes.end(),
        [](const auto& a, const auto& b) { return a.second < b.second; }
    );
    return {best->first.first, best->first.second};
}

// The origin's id and the version's.
using VersionKey = std::pair<std::string, std::string>;

bool uuid_in(const std::vector<RawstdUUID>& ids, const RawstdUUID& id) {
    return std::any_of(ids.begin(), ids.end(), [&](const RawstdUUID& other) {
        return rawstd_uuid_cmp(&other, &id) == 0;
    });
}

/*
 * The members of one chunk of a version that is to be registered. A mark
 * tells a copy of the version from one a chunk move failed to make, so only
 * marked copies join it: a chunk with neither a mark nor a member of the
 * database's is left without members. The database's members stand, unless a
 * marked copy shows it is behind: then those the scan has not seen to be
 * without a copy stay. `read` are the OSTs that would have shown one.
 */
std::vector<RawstdUUID> version_members(
    const std::vector<RawstdUUID>& saved,
    const std::vector<ScannedVersion::Copy>& scanned,
    const std::vector<RawstdUUID>& read
) {
    std::vector<RawstdUUID> marked;
    std::vector<RawstdUUID> all;
    for (const ScannedVersion::Copy& copy : scanned) {
        all.push_back(copy.ost);
        if (copy.registered) {
            marked.push_back(copy.ost);
        }
    }
    if (saved.empty()) {
        return marked;
    }
    if (std::all_of(marked.begin(), marked.end(), [&](const RawstdUUID& ost) {
            return uuid_in(saved, ost);
        })) {
        return saved;
    }
    for (const RawstdUUID& ost : saved) {
        if (!uuid_in(marked, ost) &&
            (uuid_in(all, ost) || !uuid_in(read, ost))) {
            marked.push_back(ost);
        }
    }
    return marked;
}

const SavedRecord*
SavedObject::find(uint64_t offset, const ScannedChunk* chunk) const {
    const auto records = chunks.find(offset);
    if (records == chunks.end()) {
        return nullptr;
    }
    for (const SavedRecord& record : records->second) {
        // With no copy found, the published record is all there is.
        if (!chunk) {
            if (record.published) {
                return &record;
            }
            continue;
        }
        if (!record.complete()) {
            continue;
        }
        if (chunk->latest) {
            const auto& c = chunk->latest->config;
            if (memcmp(record.revision.bytes, c.revision, 16) != 0 ||
                record.phase != c.phase ||
                !std::all_of(
                    chunk->members.begin(), chunk->members.end(),
                    [&](const Entry& e) {
                        return rawstd_uuid_is_nil(&e.ost) || record.has(e.ost);
                    }
                )) {
                continue;
            }
        } else if (!record.published ||
                   !std::all_of(
                       chunk->copies.begin(), chunk->copies.end(),
                       [&](const ScanRecord* r) {
                           return record.has(r->ost_id);
                       }
                   )) {
            continue;
        }
        return &record;
    }
    return nullptr;
}
} // namespace

void ObjectStore::reconstruct(
    const std::vector<ScanRecord>& records,
    const std::vector<ScanFailure>& failures
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    struct Object {
        uint64_t chunk_size;
        // The size of the object, for a chunk_size of 0: its copies' size.
        uint64_t size;
        unsigned width = 0;
        std::map<uint64_t, ScannedChunk> chunks;
    };

    std::map<std::string, Object> objects;

    const auto key_of_id = [](const RawstdUUID& id) {
        return std::string(
            reinterpret_cast<const char*>(id.bytes), sizeof(id.bytes)
        );
    };

    // What is left of the database. The scan has the last word, and the
    // database fills what the scan cannot tell; a part of it that cannot be
    // read is left out.
    std::map<std::string, SavedObject> saved;
    try {
        auto select = _db->prepare(
            "SELECT id, account_id, logical_size, chunk_size, width,"
            " failure_domain, stripe_width, revision"
            " FROM objects WHERE origin_id IS NULL;"
        );
        while (select->step()) {
            RawstdUUID id{};
            SavedObject o{};
            select->column_uuid(0, &id);
            select->column_uuid(1, &o.account);
            o.logical_size = select->column_int64(2);
            o.chunk_size = select->column_int64(3);
            o.width = static_cast<unsigned>(select->column_int64(4));
            o.failure_domain = select->column_int64(5);
            o.stripe_width = select->column_int64(6);
            o.revision = select->column_int64(7);
            saved.emplace(key_of_id(id), std::move(o));
        }
    } catch (const std::exception& e) {
        rawstd_warning(
            "reconstruct: the objects of the database: %s\n", e.what()
        );
    }
    for (auto& [key, o] : saved) {
        RawstdUUID id;
        memcpy(id.bytes, key.data(), sizeof(id.bytes));
        try {
            auto select = _db->prepare(
                "SELECT offset, revision, published FROM chunks"
                " WHERE object_id = ?;"
            );
            select->bind_blob(1, id.bytes, sizeof(id.bytes));
            while (select->step()) {
                const uint64_t offset = select->column_int64(0);
                RawstdUUID revision{};
                select->column_uuid(1, &revision);
                const MembershipRecord record = _record(id, offset, revision);
                SavedRecord r{
                    revision,
                    record.membership.phase,
                    record.membership.plan_id,
                    select->column_int64(2) != 0,
                    {}
                };
                for (size_t i = 0; i < record.slots.size(); ++i) {
                    const MembershipSlot& slot = record.membership.slots[i];
                    r.members.push_back(
                        {record.slots[i].ost_id, slot.member_role, slot.voter,
                         slot.prev_voter, 0}
                    );
                }
                o.chunks[offset].push_back(std::move(r));
            }
        } catch (const std::exception& e) {
            rawstd_warning(
                "reconstruct: the chunks of the database: %s\n", e.what()
            );
        }
    }

    // The MDS's own witness is in the database, not on an OST to scan.
    std::vector<ScanRecord> scanned = records;
    if (!rawstd_uuid_is_nil(&_local_witness)) {
        std::set<std::pair<std::string, uint64_t>> data;
        for (const ScanRecord& r : records) {
            if (r.meta.member_role == RAWSTOR_MEMBER_DATA) {
                data.emplace(key_of_id(r.obj_id), r.offset);
            }
        }
        for (const auto& [key, offset] : data) {
            ScanRecord r{};
            r.ost_id = _local_witness;
            memcpy(r.obj_id.bytes, key.data(), sizeof(r.obj_id.bytes));
            r.offset = offset;
            try {
                r.meta = _load_witness(r.obj_id, offset);
            } catch (const std::system_error& e) {
                if (e.code().value() != ENOENT) {
                    rawstd_warning(
                        "reconstruct: a witness of the database: %s\n", e.what()
                    );
                }
                continue;
            }
            scanned.push_back(r);
        }
    }

    for (const ScanRecord& r : scanned) {
        if (r.meta.member_role != RAWSTOR_MEMBER_DATA &&
            rawstor_object_uuid_nil(r.meta.config.revision)) {
            continue;
        }

        RawstdUUIDString obj_str;
        rawstd_uuid_to_string(&r.obj_id, &obj_str);

        // `r.obj_id` is the whole object's own id directly (docs/mds.md,
        // "Chunk identity": obj_id = id) -- including for a standalone
        // object, which reconstructs as an "object" of a single chunk,
        // byte-for-byte compatible with a plain object.
        std::string key(
            reinterpret_cast<const char*>(r.obj_id.bytes),
            sizeof(r.obj_id.bytes)
        );

        auto [it, fresh] = objects.try_emplace(key);
        Object& o = it->second;
        if (fresh) {
            o.chunk_size = r.meta.spec.chunk_size;
            o.size = r.meta.spec.size;
            if (!chunk_size_valid(o.chunk_size) ||
                (o.chunk_size == 0 && o.size == 0) || r.meta.spec.width == 0) {
                rawstd_error(
                    "reconstruct: %s: malformed stored identity\n", obj_str
                );
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
        } else if (o.chunk_size != r.meta.spec.chunk_size ||
                   (o.chunk_size == 0 && o.size != r.meta.spec.size)) {
            rawstd_error(
                "reconstruct: %s: identity conflicts with its object\n", obj_str
            );
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }

        // Allocations from different stages of a width change can
        // disagree. Only plain objects rely on the allocation width.
        if (rawstor_object_uuid_nil(r.meta.config.revision)) {
            if (!r.meta.spec.width ||
                (o.width && o.width != r.meta.spec.width)) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            o.width = r.meta.spec.width;
        }

        if (!chunk_boundary(r.offset, o.chunk_size) ||
            r.offset > UINT64_MAX - o.chunk_size) {
            rawstd_error("reconstruct: %s: invalid chunk offset\n", obj_str);
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }

        auto& c = o.chunks[r.offset];

        bool duplicate = false;
        for (auto* copy : c.copies) {
            const auto& ost = copy->ost_id;
            if (memcmp(ost.bytes, r.ost_id.bytes, sizeof(ost.bytes)) == 0) {
                duplicate = true;
                break;
            }
        }
        if (duplicate) {
            rawstd_warning(
                "reconstruct: %s: duplicate record skipped\n", obj_str
            );
            continue;
        }

        c.copies.push_back(&r);
    }

    // A resize makes the copies of the chunks it has reserved before the size
    // takes them in. No writer opens a chunk past the size: a copy there that
    // has accepted a configuration is of a resize that has ended since the
    // database was written.
    for (auto it = objects.begin(); it != objects.end();) {
        auto& [key, o] = *it;
        const auto found = saved.find(key);
        if (found == saved.end() || found->second.chunk_size != o.chunk_size) {
            ++it;
            continue;
        }
        const SavedObject& known = found->second;
        const auto past = o.chunks.lower_bound(known.logical_size);
        const bool opened =
            std::any_of(past, o.chunks.end(), [](const auto& chunk) {
                return std::any_of(
                    chunk.second.copies.begin(), chunk.second.copies.end(),
                    [](const ScanRecord* r) {
                        return !rawstor_object_uuid_nil(
                            r->meta.config.revision
                        );
                    }
                );
            });
        if (!opened) {
            std::erase_if(o.chunks, [&](const auto& chunk) {
                return chunk.first >= known.logical_size &&
                       known.chunks.contains(chunk.first);
            });
        }
        it = o.chunks.empty() ? objects.erase(it) : std::next(it);
    }

    Transaction tx(*_db);

    // Every version id the database or the scan knows stays used: there may
    // be copies under it on the OSTs, whatever becomes of its version.
    std::map<VersionKey, SavedVersion> saved_versions;
    {
        auto select = _db->prepare(
            "SELECT origin_id, id, deleted, creation_key IS NULL, account_id,"
            " logical_size, chunk_size, width, failure_domain, stripe_width,"
            " revision FROM objects WHERE origin_id IS NOT NULL;"
        );
        while (select->step()) {
            RawstdUUID origin{};
            RawstdUUID id{};
            SavedVersion v{};
            select->column_uuid(0, &origin);
            select->column_uuid(1, &id);
            v.committed = !select->column_int64(2);
            v.removed = !v.committed && select->column_int64(3);
            select->column_uuid(4, &v.account);
            v.logical_size = select->column_int64(5);
            v.chunk_size = select->column_int64(6);
            v.width = static_cast<unsigned>(select->column_int64(7));
            v.failure_domain = select->column_int64(8);
            v.stripe_width = select->column_int64(9);
            v.revision = select->column_int64(10);
            saved_versions.emplace(
                VersionKey{key_of_id(origin), key_of_id(id)}, std::move(v)
            );
        }
    }
    for (auto& [key, v] : saved_versions) {
        if (!v.committed) {
            continue;
        }
        RawstdUUID id;
        memcpy(id.bytes, key.second.data(), sizeof(id.bytes));
        try {
            auto select = _db->prepare(
                "SELECT offset, ost_id FROM slots WHERE object_id = ?"
                " ORDER BY offset, slot_index;"
            );
            select->bind_blob(1, id.bytes, sizeof(id.bytes));
            while (select->step()) {
                RawstdUUID ost{};
                const uint64_t offset = select->column_int64(0);
                select->column_uuid(1, &ost);
                v.slots[offset].push_back(ost);
            }
        } catch (const std::exception& e) {
            rawstd_warning(
                "reconstruct: a version of the database: %s\n", e.what()
            );
            v.slots.clear();
        }
    }

    std::map<VersionKey, ScannedVersion> scanned_versions;
    for (const auto& [key, o] : objects) {
        for (const auto& [offset, chunk] : o.chunks) {
            for (const ScanRecord* r : chunk.copies) {
                for (const ScanRecord::Version& v : r->versions) {
                    ScannedVersion& found =
                        scanned_versions[{key, key_of_id(v.id)}];
                    found.chunks[offset].push_back({r->ost_id, v.size != 0});
                    found.size = std::max(found.size, v.size);
                }
            }
        }
    }
    std::vector<RawstdUUID> answered;
    for (const ScanRecord& r : records) {
        if (!uuid_in(answered, r.ost_id)) {
            answered.push_back(r.ost_id);
        }
    }

    _db->exec(
        "DELETE FROM objects WHERE origin_id IS NOT NULL;"
        "DELETE FROM objects;"
        // A plan does not cascade with its object, and what one of the
        // replaced database left to release may be a member of this one.
        "DELETE FROM plans;"
    );

    size_t rebuilt = 0;
    for (auto& [key, o] : objects) {
        RawstdUUID id;
        memcpy(id.bytes, key.data(), sizeof(id.bytes));
        RawstdUUIDString id_str;
        rawstd_uuid_to_string(&id, &id_str);

        const SavedObject* known = nullptr;
        if (const auto it = saved.find(key); it != saved.end()) {
            if (it->second.chunk_size == o.chunk_size) {
                known = &it->second;
            } else {
                rawstd_warning(
                    "reconstruct: %s: the database has another chunk size\n",
                    id_str
                );
            }
        }

        uint64_t logical_size = o.chunk_size == 0
                                    ? o.size
                                    : o.chunks.rbegin()->first + o.chunk_size;
        if (known) {
            logical_size = std::max(logical_size, known->logical_size);
        }
        uint64_t nchunks = nchunks_of(logical_size, o.chunk_size);
        if (o.chunks.size() < nchunks) {
            rawstd_error(
                "reconstruct: %s: no surviving copy of %llu of %llu "
                "chunks\n",
                id_str,
                static_cast<unsigned long long>(nchunks - o.chunks.size()),
                static_cast<unsigned long long>(nchunks)
            );
        }

        // Transfer updates the current members. Retired copies can still
        // carry the old account and must not determine the live owner.
        const uint8_t* account = nullptr;
        bool conflict = false;
        // An invalid chunk has no published members. If all chunks are
        // invalid, unanimous metadata can still identify the owner of the
        // unavailable object.
        const uint8_t* fallback = nullptr;
        bool ambiguous = false;
        for (auto& [offset, chunk] : o.chunks) {
            try {
                chunk.prepare();
                chunk.valid = true;
            } catch (const std::system_error& error) {
                if (error.code().value() != ENOTRECOVERABLE &&
                    error.code().value() != EOVERFLOW) {
                    throw;
                }
                rawstd_error(
                    "reconstruct: %s/%llx: invalid membership: %s\n", id_str,
                    (unsigned long long)offset, error.what()
                );
                for (const auto* copy : chunk.copies) {
                    const auto* owner = copy->meta.account_id;
                    if (fallback && memcmp(fallback, owner, 16) != 0) {
                        ambiguous = true;
                    }
                    fallback = owner;
                }
                continue;
            }
            for (const auto* copy : chunk.copies) {
                const auto& meta = copy->meta;
                if (chunk.latest &&
                    !belongs(meta.config, chunk.latest->config.source) &&
                    !belongs(meta.config, chunk.latest->config.target)) {
                    continue;
                }
                if (account && memcmp(account, meta.account_id, 16) != 0) {
                    conflict = true;
                }
                account = meta.account_id;
            }
        }
        if (!account && !ambiguous) {
            account = known ? known->account.bytes : fallback;
        }
        if (!account || conflict) {
            rawstd_error(
                "reconstruct: %s: no unambiguous owner, skipping object\n",
                id_str
            );
            continue;
        }
        ++rebuilt;
        const auto& first = o.chunks.begin()->second;
        // The width every chunk of the scan agrees on. Chunks that differ are
        // of a change of the width that has not ended, and the object has
        // the one the database has for it.
        std::set<unsigned int> widths;
        for (const auto& [offset, chunk] : o.chunks) {
            if (chunk.valid && chunk.latest) {
                widths.insert(chunk.latest->config.source.data);
            }
        }
        if (o.width != 0) {
            widths.insert(o.width);
        }
        const unsigned width = widths.size() == 1 ? *widths.begin()
                               : known            ? known->width
                               : first.valid && first.latest
                                   ? first.latest->config.source.data
                                   : first.copies.front()->meta.spec.width;

        /*
         * The policy is the database's, and for an object it does not have
         * the one its copies were allocated under. With neither, the weakest
         * domain, so a reduced post-disaster topology never fails validation.
         */
        const StoredPolicy policy =
            known ? StoredPolicy{known->failure_domain, known->stripe_width}
                  : scanned_policy(o.chunks, id_str);
        {
            auto insert = _db->prepare(
                "INSERT INTO objects"
                " (id, account_id, logical_size, chunk_size, width,"
                " failure_domain, stripe_width, revision)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?);"
            );
            insert->bind_blob(1, id.bytes, sizeof(id.bytes))
                .bind_blob(2, account, 16)
                .bind_int64(3, logical_size)
                .bind_int64(4, o.chunk_size)
                .bind_int64(5, width)
                .bind_int64(6, policy.failure_domain)
                .bind_int64(7, policy.stripe_width)
                .bind_int64(8, known ? known->revision : 1)
                .step();
        }

        for (const auto& [offset, chunk] : o.chunks) {
            if (!chunk.valid) {
                continue;
            }
            if (const SavedRecord* record =
                    known ? known->find(offset, &chunk) : nullptr) {
                record->restore(*_db, id, offset);
            } else {
                chunk.restore(*_db, id, offset);
            }
        }
        if (known) {
            for (const auto& [offset, records_of_chunk] : known->chunks) {
                // Past the size are the chunks a resize that has not ended
                // reserved: the next one places them anew.
                if (o.chunks.contains(offset) || offset >= logical_size) {
                    continue;
                }
                if (const SavedRecord* record = known->find(offset, nullptr)) {
                    record->restore(*_db, id, offset);
                }
            }
        }
    }

    // An object the scan has no copy of stays as the database has it.
    for (const auto& [key, o] : saved) {
        if (objects.contains(key)) {
            continue;
        }
        RawstdUUID id;
        memcpy(id.bytes, key.data(), sizeof(id.bytes));
        RawstdUUIDString id_str;
        rawstd_uuid_to_string(&id, &id_str);
        rawstd_warning(
            "reconstruct: %s: no copy found, kept as the database has it\n",
            id_str
        );
        auto insert = _db->prepare(
            "INSERT INTO objects"
            " (id, account_id, logical_size, chunk_size, width,"
            " failure_domain, stripe_width, revision)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?);"
        );
        insert->bind_blob(1, id.bytes, sizeof(id.bytes))
            .bind_blob(2, o.account.bytes, sizeof(o.account.bytes))
            .bind_int64(3, o.logical_size)
            .bind_int64(4, o.chunk_size)
            .bind_int64(5, o.width)
            .bind_int64(6, o.failure_domain)
            .bind_int64(7, o.stripe_width)
            .bind_int64(8, o.revision)
            .step();
        for (const auto& [offset, records_of_chunk] : o.chunks) {
            if (offset >= o.logical_size) {
                continue;
            }
            if (const SavedRecord* record = o.find(offset, nullptr)) {
                record->restore(*_db, id, offset);
            }
        }
    }

    // Nothing is inserted for a version of an object that was not rebuilt, or
    // for an id that a rebuilt object has, which keeps it used by itself.
    std::set<VersionKey> ids;
    for (const auto& [key, v] : saved_versions) {
        ids.insert(key);
    }
    for (const auto& [key, v] : scanned_versions) {
        ids.insert(key);
    }
    // A version id is one for the whole store, but a copy may bear any: whose
    // it is, the database says for a version committed or removed, then the
    // marks, then what the database has reserved. An unmarked copy under
    // another object takes nothing from them.
    std::map<std::string, std::string> decided;
    std::map<std::string, std::set<std::string>> marked;
    std::map<std::string, std::string> reserved;
    for (const auto& [key, v] : saved_versions) {
        if (v.committed || v.removed) {
            decided.emplace(key.second, key.first);
        } else {
            reserved.emplace(key.second, key.first);
        }
    }
    for (const auto& [key, v] : scanned_versions) {
        if (v.registered()) {
            marked[key.second].insert(key.first);
        }
    }

    // The id of a hold that may yet be confirmed: no creation draws it.
    const RawstdUUID unconfirmed{};
    for (const VersionKey& key : ids) {
        RawstdUUID origin;
        RawstdUUID id;
        memcpy(origin.bytes, key.first.data(), sizeof(origin.bytes));
        memcpy(id.bytes, key.second.data(), sizeof(id.bytes));

        const auto saved_it = saved_versions.find(key);
        const SavedVersion* known =
            saved_it == saved_versions.end() ? nullptr : &saved_it->second;
        const auto scanned_it = scanned_versions.find(key);
        const ScannedVersion* found = scanned_it == scanned_versions.end()
                                          ? nullptr
                                          : &scanned_it->second;

        const auto marks = marked.find(key.second);
        if (const auto it = decided.find(key.second); it != decided.end()) {
            if (it->second != key.first) {
                continue;
            }
        } else if (marks != marked.end()) {
            if (marks->second.size() > 1) {
                // No telling which of them the id was drawn for.
                rawstd_warning(
                    "reconstruct: a version id is marked under two objects\n"
                );
                _insert_version_hold(origin, id, &unconfirmed);
                continue;
            }
            if (*marks->second.begin() != key.first) {
                continue;
            }
        } else if (const auto it2 = reserved.find(key.second);
                   it2 != reserved.end() && it2->second != key.first) {
            continue;
        }

        if (known && known->removed) {
            _insert_version_hold(origin, id, nullptr);
            continue;
        }
        const bool committed = known && known->committed;
        if (!committed && !(found && found->registered())) {
            _insert_version_hold(origin, id, &unconfirmed);
            continue;
        }
        _restore_version(
            origin, id, committed ? known : nullptr, found, answered, failures
        );
    }

    tx.commit();
    _digests.clear();

    rawstd_info(
        "reconstruct: %zu objects rebuilt from %zu records\n", rebuilt,
        records.size()
    );
}

ObjectLayout
ObjectStore::remove(const RawstdUUID& idempotency_key, const RawstdUUID& id) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db);
    if (std::optional<std::vector<unsigned char>> recorded =
            replay_mutation(*_db, idempotency_key, MutationType::remove, id)) {
        return decode_layout(*recorded);
    }

    if (plan_in_flight(*_db, id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
    }

    {
        /* An object with versions must not silently disappear. */
        auto busy = _db->prepare(
            "SELECT 1 FROM objects WHERE origin_id = ? AND NOT deleted LIMIT 1;"
        );
        busy->bind_blob(1, id.bytes, sizeof(id.bytes));
        if (busy->step()) {
            rawstd_error("Object has versions; remove them first\n");
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
    }

    // ENOENT if there is no such object.
    ObjectLayout ret = _open_layout(id, {}, true);
    RawstdUUID owner = existing_owner(*_db, id);

    // The used version ids go first: a row referencing the object keeps it.
    for (const char* sql :
         {"DELETE FROM objects WHERE origin_id = ?;",
          "DELETE FROM objects WHERE id = ?;"}) {
        auto del = _db->prepare(sql);
        del->bind_blob(1, id.bytes, sizeof(id.bytes)).step();
    }

    record_mutation(
        *_db, idempotency_key, MutationType::remove, id, encode_layout(ret)
    );
    if (!rawstd_uuid_is_nil(&idempotency_key)) {
        auto saved = _db->prepare(
            "INSERT INTO removed_owners(idempotency_key,id,account_id) "
            "VALUES(?,?,?);"
        );
        saved
            ->bind_blob(1, idempotency_key.bytes, sizeof(idempotency_key.bytes))
            .bind_blob(2, id.bytes, sizeof(id.bytes))
            .bind_blob(3, owner.bytes, sizeof(owner.bytes))
            .step();
    }

    tx.commit();
    return ret;
}

RawstdUUID ObjectStore::transfer(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& account
) {
    std::lock_guard<std::recursive_mutex> guard(_mutex);
    Transaction tx(*_db);
    if (replay_mutation(*_db, idempotency_key, MutationType::transfer, id)) {
        // Not applied again: the owner is whoever has it now, ENOENT if the
        // object is gone.
        return existing_owner(*_db, id);
    }
    // The chunk copies an operation is making are written for the owner it was
    // told, and are not in the layout a transfer writes the owner to.
    if (const std::optional<Operation> operation = load_operation(*_db, id);
        operation && operation->state != OperationState::done) {
        RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
    }
    auto update = _db->prepare(
        "UPDATE objects SET account_id = ?"
        " WHERE (id = ? AND origin_id IS NULL) OR origin_id = ?;"
    );
    update->bind_blob(1, account.bytes, sizeof(account.bytes))
        .bind_blob(2, id.bytes, sizeof(id.bytes))
        .bind_blob(3, id.bytes, sizeof(id.bytes))
        .step();
    if (_db->changes() == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    record_mutation(*_db, idempotency_key, MutationType::transfer, id, {});
    tx.commit();
    return account;
}

std::vector<RawstdUUID> ObjectStore::list_versions(const RawstdUUID& id) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db, db::TransactionMode::read);
    _descriptor(id);

    auto select = _db->prepare(
        "SELECT id FROM objects WHERE origin_id = ? AND NOT deleted"
        " ORDER BY id;"
    );
    select->bind_blob(1, id.bytes, sizeof(id.bytes));
    std::vector<RawstdUUID> ret;
    while (select->step()) {
        RawstdUUID version_id;
        select->column_uuid(0, &version_id);
        ret.push_back(version_id);
    }
    tx.commit();
    return ret;
}

void ObjectStore::_restore_version(
    const RawstdUUID& origin, const RawstdUUID& id, const SavedVersion* known,
    const ScannedVersion* found, const std::vector<RawstdUUID>& answered,
    const std::vector<ScanFailure>& failures
) {
    SavedVersion row{};
    {
        auto select = _db->prepare(
            "SELECT account_id, logical_size, chunk_size, width,"
            " failure_domain, stripe_width, revision FROM objects"
            " WHERE id = ?1 AND origin_id IS NULL"
            " AND NOT EXISTS (SELECT 1 FROM objects WHERE id = ?2);"
        );
        select->bind_blob(1, origin.bytes, sizeof(origin.bytes))
            .bind_blob(2, id.bytes, sizeof(id.bytes));
        if (!select->step()) {
            return;
        }
        select->column_uuid(0, &row.account);
        row.logical_size = select->column_int64(1);
        row.chunk_size = select->column_int64(2);
        row.width = static_cast<unsigned>(select->column_int64(3));
        row.failure_domain = select->column_int64(4);
        row.stripe_width = select->column_int64(5);
        row.revision = select->column_int64(6);
    }

    const bool database = known && known->chunk_size == row.chunk_size;
    // An object only grows, so no version of it is larger. A mark that says
    // otherwise is wrong, or chunks of the object itself are lost: the size
    // of the version is not known, and a later scan may register it.
    if (!database && found && found->size > row.logical_size) {
        rawstd_warning(
            "reconstruct: a version marked larger than its object\n"
        );
        const RawstdUUID unconfirmed{};
        _insert_version_hold(origin, id, &unconfirmed);
        return;
    }

    std::set<uint64_t> offsets;
    if (database) {
        row = *known;
        for (const auto& [offset, slots] : known->slots) {
            offsets.insert(offset);
        }
    } else if (found && found->size != 0) {
        // Whatever the object has grown to since, and whichever of the
        // version's chunks are found.
        row.logical_size = found->size;
    }
    if (found) {
        for (const auto& [offset, copies] : found->chunks) {
            if (offset < row.logical_size) {
                offsets.insert(offset);
            }
        }
    }

    {
        auto insert = _db->prepare(
            "INSERT INTO objects"
            " (id, origin_id, account_id, logical_size, chunk_size, width,"
            " failure_domain, stripe_width, revision)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);"
        );
        insert->bind_blob(1, id.bytes, sizeof(id.bytes))
            .bind_blob(2, origin.bytes, sizeof(origin.bytes))
            .bind_blob(3, row.account.bytes, sizeof(row.account.bytes))
            .bind_int64(4, row.logical_size)
            .bind_int64(5, row.chunk_size)
            .bind_int64(6, row.width)
            .bind_int64(7, row.failure_domain)
            .bind_int64(8, row.stripe_width)
            .bind_int64(9, row.revision)
            .step();
    }

    auto insert = _db->prepare(
        "INSERT INTO slots (object_id, offset, slot_index, ost_id)"
        " VALUES (?, ?, ?, ?);"
    );
    for (uint64_t offset : offsets) {
        std::vector<RawstdUUID> saved_slots;
        if (known) {
            if (const auto it = known->slots.find(offset);
                it != known->slots.end()) {
                saved_slots = it->second;
            }
        }
        std::vector<ScannedVersion::Copy> copies;
        if (found) {
            if (const auto it = found->chunks.find(offset);
                it != found->chunks.end()) {
                copies = it->second;
            }
        }
        // The OSTs that would have shown a copy of this chunk.
        std::vector<RawstdUUID> read = answered;
        std::erase_if(read, [&](const RawstdUUID& ost) {
            return std::any_of(
                failures.begin(), failures.end(), [&](const ScanFailure& f) {
                    return (!f.offset || *f.offset == offset) &&
                           rawstd_uuid_cmp(&f.obj_id, &origin) == 0 &&
                           rawstd_uuid_cmp(&f.ost_id, &ost) == 0;
                }
            );
        });
        std::vector<RawstdUUID> members =
            version_members(saved_slots, copies, read);
        std::sort(
            members.begin(), members.end(),
            [](const RawstdUUID& a, const RawstdUUID& b) {
                return rawstd_uuid_cmp(&a, &b) < 0;
            }
        );
        for (size_t i = 0; i < members.size() && i <= UINT8_MAX; ++i) {
            insert->reset();
            insert->bind_blob(1, id.bytes, sizeof(id.bytes))
                .bind_int64(2, offset)
                .bind_int64(3, i)
                .bind_blob(4, members[i].bytes, sizeof(members[i].bytes))
                .step();
        }
    }
}

void ObjectStore::_insert_version_hold(
    const RawstdUUID& id, const RawstdUUID& version_id,
    const RawstdUUID* creation_key
) {
    auto insert = _db->prepare(
        "INSERT INTO objects"
        " (id, origin_id, account_id, logical_size, chunk_size, width,"
        " failure_domain, stripe_width, revision, deleted,"
        " creation_key)"
        " SELECT ?1, id, account_id, 0, chunk_size, width, failure_domain,"
        " stripe_width, 0, 1, ?3 FROM objects WHERE id = ?2"
        " AND NOT EXISTS (SELECT 1 FROM objects WHERE id = ?1);"
    );
    insert->bind_blob(1, version_id.bytes, sizeof(version_id.bytes))
        .bind_blob(2, id.bytes, sizeof(id.bytes));
    // A parameter left unbound is NULL.
    if (creation_key) {
        insert->bind_blob(3, creation_key->bytes, sizeof(creation_key->bytes));
    }
    insert->step();
}

void ObjectStore::begin_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db);
    if (rawstd_uuid_is_nil(&version_id) ||
        rawstd_uuid_is_nil(&idempotency_key)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    _descriptor(id);
    auto taken = _db->prepare("SELECT deleted FROM objects WHERE id = ?;");
    taken->bind_blob(1, version_id.bytes, sizeof(version_id.bytes));
    if (taken->step()) {
        // A repeat of the request that holds it is answered as the first was.
        if (_holds_version(idempotency_key, id, version_id)) {
            return;
        }
        // EEXIST only for what is there: an id that names nothing is not to
        // be taken for a version made earlier.
        if (taken->column_int64(0)) {
            RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
        }
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }
    _insert_version_hold(id, version_id, &idempotency_key);
    tx.commit();
}

bool ObjectStore::_holds_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&idempotency_key)) {
        return false;
    }
    auto select = _db->prepare(
        "SELECT 1 FROM objects"
        " WHERE id = ? AND origin_id = ? AND deleted AND creation_key = ?;"
    );
    select->bind_blob(1, version_id.bytes, sizeof(version_id.bytes))
        .bind_blob(2, id.bytes, sizeof(id.bytes))
        .bind_blob(3, idempotency_key.bytes, sizeof(idempotency_key.bytes));
    return select->step();
}

uint64_t ObjectStore::commit_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id, const std::vector<VersionMember>& members
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db);
    if (std::optional<std::vector<unsigned char>> recorded = replay_mutation(
            *_db, idempotency_key, MutationType::commit_version, id
        )) {
        return ResultReader(*recorded).get<uint64_t>();
    }

    if (rawstd_uuid_is_nil(&version_id)) {
        rawstd_error("A nil version_id is the live version\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    /* Only the creation that holds the id registers it. */
    if (!_holds_version(idempotency_key, id, version_id)) {
        auto registered =
            _db->prepare("SELECT 1 FROM objects WHERE id = ? AND NOT deleted;");
        registered->bind_blob(1, version_id.bytes, sizeof(version_id.bytes));
        if (registered->step()) {
            RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
        }
        RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
    }

    if (plan_in_flight(*_db, id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
    }

    ObjectDescriptor descriptor = _descriptor(id);
    uint64_t nchunks =
        nchunks_of(descriptor.logical_size, descriptor.chunk_size);

    /*
     * Every chunk must be covered: an unreadable version is never
     * registered. (A degraded object legitimately registers fewer members
     * per chunk than the policy width — recorded, not repaired.)
     */
    std::vector<bool> covered(nchunks, false);
    for (const VersionMember& m : members) {
        if (m.logical_index >= nchunks) {
            rawstd_error("Version member out of object bounds\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        covered[m.logical_index] = true;
    }
    for (bool c : covered) {
        if (!c) {
            rawstd_error("Version does not cover every chunk\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }

    // A copy is registered only under the published record it was taken under:
    // a member that left since has released the chunk, even if it is back.
    {
        auto member = _db->prepare(
            "SELECT 1 FROM slots s WHERE s.object_id = ? AND s.offset = ?"
            " AND s.ost_id = ? AND s.revision = ? AND " SQL_IN_LAYOUT
            " LIMIT 1;"
        );
        for (const VersionMember& m : members) {
            member->reset();
            member->bind_blob(1, id.bytes, sizeof(id.bytes))
                .bind_int64(2, m.logical_index * descriptor.chunk_size)
                .bind_blob(3, m.ost_id.bytes, sizeof(m.ost_id.bytes))
                .bind_blob(4, m.revision.bytes, sizeof(m.revision.bytes));
            if (!member->step()) {
                rawstd_error("A version member is not in its chunk\n");
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
        }
    }

    uint64_t revision = descriptor.revision + 1;

    {
        // The size and the policy are the object's as they are now.
        auto update = _db->prepare(
            "UPDATE objects SET (account_id, logical_size, chunk_size, width,"
            " failure_domain, stripe_width, revision, deleted,"
            " creation_key) = (SELECT account_id, logical_size, chunk_size, "
            "width,"
            " failure_domain, stripe_width, ?2, 0, NULL"
            " FROM objects WHERE id = ?3) WHERE id = ?1;"
        );
        update->bind_blob(1, version_id.bytes, sizeof(version_id.bytes))
            .bind_int64(2, revision)
            .bind_blob(3, id.bytes, sizeof(id.bytes))
            .step();
    }

    {
        auto insert = _db->prepare(
            "INSERT INTO slots (object_id, offset, slot_index, ost_id)"
            " VALUES (?, ?, ?, ?);"
        );
        std::vector<VersionMember> ordered = members;
        std::sort(
            ordered.begin(), ordered.end(),
            [](const VersionMember& a, const VersionMember& b) {
                if (a.logical_index != b.logical_index) {
                    return a.logical_index < b.logical_index;
                }
                return rawstd_uuid_cmp(&a.ost_id, &b.ost_id) < 0;
            }
        );
        const VersionMember* previous = nullptr;
        unsigned int slot_index = 0;
        for (const VersionMember& member : ordered) {
            if (previous && previous->logical_index == member.logical_index) {
                if (rawstd_uuid_cmp(&previous->ost_id, &member.ost_id) == 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
                }
                if (++slot_index > UINT8_MAX) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
            } else {
                slot_index = 0;
            }

            insert->reset();
            insert->bind_blob(1, version_id.bytes, sizeof(version_id.bytes))
                .bind_int64(2, member.logical_index * descriptor.chunk_size)
                .bind_int64(3, slot_index)
                .bind_blob(4, member.ost_id.bytes, sizeof(member.ost_id.bytes))
                .step();
            previous = &member;
        }
    }

    {
        auto update =
            _db->prepare("UPDATE objects SET revision = ? WHERE id = ?;");
        update->bind_int64(1, revision)
            .bind_blob(2, id.bytes, sizeof(id.bytes))
            .step();
    }

    record_mutation(
        *_db, idempotency_key, MutationType::commit_version, id,
        ResultWriter().put(revision).data()
    );

    tx.commit();

    return revision;
}

std::vector<VersionMember> ObjectStore::remove_version(
    const RawstdUUID& idempotency_key, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    std::lock_guard<std::recursive_mutex> lock(_mutex);
    Transaction tx(*_db);
    std::vector<VersionMember> ret;
    if (std::optional<std::vector<unsigned char>> recorded = replay_mutation(
            *_db, idempotency_key, MutationType::remove_version, id
        )) {
        ResultReader r(*recorded);
        ret.resize(r.get<uint64_t>());
        for (VersionMember& m : ret) {
            m.logical_index = r.get<uint64_t>();
            m.ost_id = r.get<RawstdUUID>();
        }
        return ret;
    }
    // The removal of an object takes its versions first, so it is refused
    // here, before anything is destroyed.
    if (plan_in_flight(*_db, id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
    }

    if (rawstd_uuid_is_nil(&version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    const ObjectDescriptor descriptor = _descriptor(id, version_id);
    {
        auto select = _db->prepare(
            "SELECT offset, ost_id FROM slots WHERE object_id = ?"
            " ORDER BY offset, slot_index;"
        );
        select->bind_blob(1, version_id.bytes, sizeof(version_id.bytes));
        while (select->step()) {
            VersionMember member{};
            member.logical_index =
                chunk_index_of(select->column_int64(0), descriptor.chunk_size);
            select->column_uuid(1, &member.ost_id);
            ret.push_back(member);
        }
    }

    // The row stays: a copy the fan-out destroy does not reach must not be
    // taken by another creation under the same id.
    for (const char* sql :
         {"DELETE FROM slots WHERE object_id = ?;",
          "UPDATE objects SET deleted = 1 WHERE id = ?;"}) {
        auto stmt = _db->prepare(sql);
        stmt->bind_blob(1, version_id.bytes, sizeof(version_id.bytes)).step();
    }

    ResultWriter w;
    w.put(static_cast<uint64_t>(ret.size()));
    for (const VersionMember& m : ret) {
        w.put(m.logical_index).put(m.ost_id);
    }
    record_mutation(
        *_db, idempotency_key, MutationType::remove_version, id, w.data()
    );

    tx.commit();

    return ret;
}

} // namespace mdsserver
} // namespace rawstor
