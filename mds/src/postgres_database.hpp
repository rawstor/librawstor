#ifndef RAWSTOR_MDS_POSTGRES_DATABASE_HPP
#define RAWSTOR_MDS_POSTGRES_DATABASE_HPP

#include "database.hpp"

#include <libpq-fe.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace rawstor {
namespace mdsserver {
namespace db {

class PostgresDatabase;

class PostgresStatement final : public Statement {
private:
    struct Param {
        Oid oid = 0;
        int format = 1;
        bool bound = false;
        const void* blob_ptr = nullptr;
        size_t blob_len = 0;
        uint64_t int64_be = 0;
        std::string text;
    };

    PostgresDatabase& _db;
    const std::string& _sql;
    size_t _num_params;
    std::vector<Param> _params;
    PGresult* _res;
    int _row;
    int _nrows;

    void _clear_result() noexcept;
    void _ensure_param(int pos);

public:
    PostgresStatement(
        PostgresDatabase& db, const std::string& sql, size_t num_params
    );
    ~PostgresStatement() override;

    Statement& bind_blob(int pos, const void* data, size_t size) override;
    Statement& bind_int64(int pos, uint64_t value) override;
    Statement& bind_text(int pos, const std::string& value) override;

    void reset() override;
    bool step() override;

    uint64_t column_int64(int pos) override;
    std::string column_text(int pos) override;
    std::vector<unsigned char> column_blob(int pos) override;
};

/*
 * A PostgreSQL / PolarDB connection backed by libpq (binary protocol).
 * Uses synchronous_commit=on for witness and layout durability, and stores
 * the schema version in the `mds_meta` table.
 */
class PostgresDatabase final : public Database {
private:
    struct TranslatedSql {
        std::string sql;
        size_t num_params = 0;
    };

    PGconn* _conn;
    uint64_t _last_changes;
    uint64_t _next_stmt_id;
    bool _has_advisory_lock;
    int64_t _advisory_lock_key;
    uint64_t _leader_epoch;
    mutable bool _alive_query_pending = false;
    std::unordered_map<std::string, TranslatedSql> _translated_cache;
    std::unordered_map<std::string, std::string> _prepared_cache;

public:
    explicit PostgresDatabase(const std::string& uri);
    ~PostgresDatabase() override;

    static void validate_uri(const std::string& uri);
    static std::string prepare_conninfo(const std::string& uri);

    PGconn* conn() const noexcept { return _conn; }
    void set_last_changes(uint64_t n) noexcept { _last_changes = n; }

    // Returns a cached server-side prepared statement name for (sql, oids).
    const std::string&
    ensure_prepared(const std::string& sql, const Oid* oids, size_t noids);

    void exec(const char* sql) override;
    void init_schema() override;
    bool try_advisory_lock(int64_t key) override;
    bool acquire_store_lock() override;
    bool alive() const noexcept override;
    bool alive(
        int timeout_ms, const std::atomic<bool>* stop
    ) const noexcept override;
    uint64_t advance_leader_epoch() override;
    void set_leader_epoch(uint64_t epoch) noexcept override {
        _leader_epoch = epoch;
    }
    bool ok() const noexcept override;
    bool connection_broken() const noexcept override;
    bool supports_concurrency() const noexcept override { return true; }
    std::unique_ptr<Statement> prepare(const char* sql) override;

    void begin(TransactionMode mode) override;
    void commit() override;
    void rollback() noexcept override;

    uint64_t changes() override;

    uint64_t schema_version() override;
    void set_schema_version(uint64_t version) override;
};

} // namespace db
} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_POSTGRES_DATABASE_HPP
