#include "sqlite_database.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>

#include <sqlite3.h>

#include <memory>
#include <string>
#include <vector>

#include <cerrno>

namespace {

[[noreturn]] void throw_sqlite(sqlite3* db, const char* what) {
    if (sqlite3_errcode(db) == SQLITE_BUSY) {
        RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
    }
    rawstd_error("%s: %s\n", what, sqlite3_errmsg(db));
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

} // namespace

namespace rawstor {
namespace mdsserver {
namespace db {

SqliteStatement::SqliteStatement(sqlite3* db, const char* sql) :
    _db(db),
    _stmt(nullptr) {
    if (sqlite3_prepare_v2(db, sql, -1, &_stmt, nullptr) != SQLITE_OK) {
        throw_sqlite(db, "sqlite prepare");
    }
}

SqliteStatement::~SqliteStatement() {
    sqlite3_finalize(_stmt);
}

Statement& SqliteStatement::bind_blob(int pos, const void* data, size_t size) {
    // A null pointer would bind NULL, not an empty blob.
    if (size == 0) {
        data = "";
    }
    if (sqlite3_bind_blob(_stmt, pos, data, size, SQLITE_STATIC) != SQLITE_OK) {
        throw_sqlite(_db, "sqlite bind");
    }
    return *this;
}

Statement& SqliteStatement::bind_int64(int pos, uint64_t value) {
    if (sqlite3_bind_int64(_stmt, pos, static_cast<sqlite3_int64>(value)) !=
        SQLITE_OK) {
        throw_sqlite(_db, "sqlite bind");
    }
    return *this;
}

Statement& SqliteStatement::bind_text(int pos, const std::string& value) {
    if (sqlite3_bind_text(_stmt, pos, value.c_str(), -1, SQLITE_TRANSIENT) !=
        SQLITE_OK) {
        throw_sqlite(_db, "sqlite bind");
    }
    return *this;
}

void SqliteStatement::reset() {
    if (sqlite3_reset(_stmt) != SQLITE_OK) {
        throw_sqlite(_db, "sqlite reset");
    }
}

bool SqliteStatement::step() {
    int res = sqlite3_step(_stmt);
    if (res == SQLITE_ROW) {
        return true;
    }
    if (res == SQLITE_DONE) {
        return false;
    }
    if (res == SQLITE_CONSTRAINT) {
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }
    throw_sqlite(_db, "sqlite step");
}

uint64_t SqliteStatement::column_int64(int pos) {
    return static_cast<uint64_t>(sqlite3_column_int64(_stmt, pos));
}

std::string SqliteStatement::column_text(int pos) {
    const unsigned char* text = sqlite3_column_text(_stmt, pos);
    return text == nullptr ? std::string()
                           : std::string(reinterpret_cast<const char*>(text));
}

std::vector<unsigned char> SqliteStatement::column_blob(int pos) {
    const unsigned char* data =
        static_cast<const unsigned char*>(sqlite3_column_blob(_stmt, pos));
    int size = sqlite3_column_bytes(_stmt, pos);
    return std::vector<unsigned char>(data, data + size);
}

SqliteDatabase::SqliteDatabase(const std::string& path) : _db(nullptr) {
    int res = sqlite3_open_v2(
        path.c_str(), &_db,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
        nullptr
    );
    if (res != SQLITE_OK) {
        rawstd_error(
            "Failed to open MDS store %s: %s\n", path.c_str(),
            _db != nullptr ? sqlite3_errmsg(_db) : "?"
        );
        sqlite3_close(_db);
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    try {
        /*
         * WAL + synchronous=FULL: every committed mutation is durable —
         * required for witness votes and object-layout mutations.
         */
        exec("PRAGMA journal_mode=WAL;");
        exec("PRAGMA synchronous=FULL;");
        exec("PRAGMA foreign_keys=ON;");
    } catch (...) {
        sqlite3_close(_db);
        throw;
    }
}

SqliteDatabase::~SqliteDatabase() {
    sqlite3_close(_db);
}

void SqliteDatabase::exec(const char* sql) {
    if (sqlite3_exec(_db, sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
        throw_sqlite(_db, "sqlite exec");
    }
}

void SqliteDatabase::init_schema() {
    static constexpr const char* SCHEMA_SQL =
        "CREATE TABLE IF NOT EXISTS witnesses ("
        " object_id BLOB NOT NULL, chunk_offset INTEGER NOT NULL,"
        " record BLOB NOT NULL, account_id BLOB NOT NULL,"
        " PRIMARY KEY(object_id, chunk_offset)"
        ") WITHOUT ROWID;"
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
        "  deleted INTEGER NOT NULL DEFAULT 0,"
        "  creation_key BLOB"
        ");"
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
        " ON chunks(object_id, offset) WHERE published <> 0;"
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
        "CREATE INDEX IF NOT EXISTS objects_by_origin ON objects(origin_id, "
        "id);"
        "CREATE INDEX IF NOT EXISTS slots_by_ost ON slots(ost_id, object_id);"
        "CREATE TABLE IF NOT EXISTS applied_mutations ("
        "  idempotency_key BLOB PRIMARY KEY,"
        "  type INTEGER NOT NULL,"
        "  id BLOB NOT NULL,"
        "  result BLOB NOT NULL,"
        "  created_at INTEGER NOT NULL"
        ") WITHOUT ROWID;"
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
        "  ended_at INTEGER NOT NULL DEFAULT 0"
        ") WITHOUT ROWID;"
        "CREATE UNIQUE INDEX IF NOT EXISTS plans_in_flight"
        " ON plans(object_id, offset) WHERE state IN (1, 2);"
        "CREATE INDEX IF NOT EXISTS plans_by_chunk"
        " ON plans(object_id, offset, state);"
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
    exec(SCHEMA_SQL);
}

std::unique_ptr<Statement> SqliteDatabase::prepare(const char* sql) {
    return std::make_unique<SqliteStatement>(_db, sql);
}

void SqliteDatabase::begin(TransactionMode mode) {
    exec(mode == TransactionMode::write ? "BEGIN IMMEDIATE;" : "BEGIN;");
}

void SqliteDatabase::commit() {
    exec("COMMIT;");
}

void SqliteDatabase::rollback() noexcept {
    sqlite3_exec(_db, "ROLLBACK;", nullptr, nullptr, nullptr);
}

uint64_t SqliteDatabase::changes() {
    return static_cast<uint64_t>(sqlite3_changes(_db));
}

uint64_t SqliteDatabase::schema_version() {
    SqliteStatement version(_db, "PRAGMA user_version;");
    if (!version.step()) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    return version.column_int64(0);
}

void SqliteDatabase::set_schema_version(uint64_t version) {
    // PRAGMA takes no parameters.
    exec(("PRAGMA user_version=" + std::to_string(version) + ";").c_str());
}

} // namespace db
} // namespace mdsserver
} // namespace rawstor
