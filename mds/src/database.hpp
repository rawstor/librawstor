#ifndef RAWSTOR_MDS_DATABASE_HPP
#define RAWSTOR_MDS_DATABASE_HPP

#include <rawstd/uuid.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace rawstor {
namespace mdsserver {
namespace db {

/*
 * A prepared statement. Parameters are numbered from 1, columns from 0.
 *
 * Errors are thrown as std::system_error: EEXIST for a statement that
 * violates a constraint, EAGAIN for database write contention, and EIO
 * for other database failures.
 */
class Statement {
public:
    Statement() = default;
    Statement(const Statement&) = delete;
    Statement(Statement&&) = delete;
    virtual ~Statement() = default;

    Statement& operator=(const Statement&) = delete;
    Statement& operator=(Statement&&) = delete;

    // A blob is not copied: `data` must stay valid until the statement is
    // reset or destroyed. Text is copied.
    virtual Statement& bind_blob(int pos, const void* data, size_t size) = 0;
    virtual Statement& bind_int64(int pos, uint64_t value) = 0;
    virtual Statement& bind_text(int pos, const std::string& value) = 0;

    // Rewinds the statement to run it again; the bindings stay.
    virtual void reset() = 0;

    // True on a row, false on done.
    virtual bool step() = 0;

    virtual uint64_t column_int64(int pos) = 0;
    virtual std::string column_text(int pos) = 0;
    virtual std::vector<unsigned char> column_blob(int pos) = 0;

    // EIO unless the column is a blob of exactly a UUID's size.
    void column_uuid(int pos, RawstdUUID* out);
};

enum class TransactionMode { read, write };

/*
 * One connection to the database the MDS store keeps its layout in. It is not
 * thread-safe: the caller serializes every call on it.
 *
 * A committed transaction is durable before commit() returns.
 *
 * Errors are thrown as std::system_error like Statement's.
 */
class Database {
public:
    /*
     * Opens the database a connection string names, creating it if missing.
     * The scheme picks the database: `sqlite:///path/to/file` is an SQLite
     * file. EINVAL for a malformed connection string or another scheme.
     */
    static std::unique_ptr<Database> open(const std::string& uri);

    /* EINVAL unless open() takes the connection string; opens nothing. */
    static void validate(const std::string& uri);

    Database() = default;
    Database(const Database&) = delete;
    Database(Database&&) = delete;
    virtual ~Database() = default;

    Database& operator=(const Database&) = delete;
    Database& operator=(Database&&) = delete;

    // Runs one or more statements that take no parameters and return no
    // rows.
    virtual void exec(const char* sql) = 0;

    // Creates the MDS tables and indexes if they do not exist yet.
    virtual void init_schema() = 0;

    // Session-level advisory lock for Active-Passive MDS leader election.
    // Returns true if acquired (always true for single-process SQLite).
    virtual bool try_advisory_lock(int64_t key) {
        (void)key;
        return true;
    }

    // Acquires an exclusive session-level advisory lock scoped to this store's
    // database and schema so only one active MDS owns it at a time.
    virtual bool acquire_store_lock() { return true; }

    // Whether the database connection is still alive (for standby/leader
    // health).
    virtual bool alive() const noexcept { return true; }

    // Deadline-bounded, interruptible liveness check for HA leader watchdogs.
    virtual bool
    alive(int timeout_ms, const std::atomic<bool>* stop) const noexcept {
        (void)timeout_ms;
        (void)stop;
        return alive();
    }

    // Atomically advances and returns the monotonic leader epoch in storage
    // (0 on single-process backends without HA leader fencing).
    virtual uint64_t advance_leader_epoch() { return 0; }

    // Configures the expected leader epoch fenced on every write transaction.
    virtual void set_leader_epoch(uint64_t epoch) noexcept { (void)epoch; }

    // Fast local check (no network RTT) that connection is healthy & idle
    // before returning it to a connection pool.
    virtual bool ok() const noexcept { return true; }

    // True when the underlying transport/connection is broken (needs
    // reconnect), distinct from transient query/transaction errors.
    virtual bool connection_broken() const noexcept { return false; }

    // True when multiple independent connections may execute concurrently
    // against this database (PostgreSQL / PolarDB). False for single-file
    // SQLite.
    virtual bool supports_concurrency() const noexcept { return false; }

    // Auth-scoped write transaction helpers: authorize() opens a write
    // transaction and locks the target row (SELECT ... FOR UPDATE); the
    // subsequent store mutation's Transaction adopts and commits it, or
    // ~Access() rolls it back if an error occurs before the mutation runs.
    void begin_auth_tx();
    bool in_auth_tx() const noexcept { return _in_auth_tx; }
    bool auth_tx_owned() const noexcept { return _auth_tx_owned; }
    void adopt_auth_tx() noexcept { _auth_tx_owned = true; }
    void finish_auth_tx() noexcept {
        _in_auth_tx = false;
        _auth_tx_owned = false;
    }
    void rollback_auth_tx() noexcept;

    // Thread-local flag distinguishing transient DB contention errors (PG
    // 40001/40P01) from non-retryable EAGAIN (e.g., reconstructing or
    // queue-full backpressure).
    static void mark_retryable_error() noexcept;
    static void clear_retryable_error() noexcept;
    static bool consume_retryable_error() noexcept;

    virtual std::unique_ptr<Statement> prepare(const char* sql) = 0;

    // A write transaction reserves the write lock before reading state.
    virtual void begin(TransactionMode mode) = 0;
    virtual void commit() = 0;
    virtual void rollback() noexcept = 0;

    // Rows inserted, updated or deleted by the last statement that ran.
    virtual uint64_t changes() = 0;

    // The layout version the store recorded; 0 for none.
    virtual uint64_t schema_version() = 0;
    virtual void set_schema_version(uint64_t version) = 0;

private:
    bool _in_auth_tx = false;
    bool _auth_tx_owned = false;
};

/* Scoped transaction: rolls back unless committed. */
class Transaction final {
private:
    Database& _db;
    bool _committed;
    bool _nested;
    bool _owns_auth_tx;

public:
    explicit Transaction(
        Database& db, TransactionMode mode = TransactionMode::write
    );
    Transaction(const Transaction&) = delete;
    Transaction(Transaction&&) = delete;
    ~Transaction();

    Transaction& operator=(const Transaction&) = delete;
    Transaction& operator=(Transaction&&) = delete;

    void commit();
};

} // namespace db
} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_DATABASE_HPP
