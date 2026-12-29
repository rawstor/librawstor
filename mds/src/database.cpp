#include "database.hpp"

#include "config.h"

#ifdef RAWSTOR_WITH_LIBPQ
#include "postgres_database.hpp"
#endif
#include "sqlite_database.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/uri.hpp>

#include <memory>
#include <string>
#include <vector>

#include <cerrno>
#include <cstring>

namespace {

thread_local bool tl_retryable_db_error = false;

bool is_postgres_scheme(const std::string& scheme) {
    return scheme == "postgres" || scheme == "postgresql";
}

// The SQLite file a `sqlite:///path` connection string names; EINVAL for any
// other form of it. A query or a fragment is refused rather than taken as
// part of the file name.
std::string sqlite_path(const rawstd::URI& uri) {
    const std::string& path = uri.path().str();
    if (!uri.authority().empty() || uri.path().filename().empty() ||
        uri.str().find_first_of("?#") != std::string::npos) {
        rawstd_error(
            "Invalid SQLite connection string %s: expected "
            "sqlite:///path/to/file\n",
            uri.str().c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return path;
}

void check_scheme(const rawstd::URI& uri) {
    if (uri.scheme() == "sqlite" || is_postgres_scheme(uri.scheme())) {
        return;
    }
    if (uri.scheme().empty()) {
        rawstd_error(
            "Invalid database connection string %s: no scheme, expected "
            "sqlite:///path/to/file or postgres://...\n",
            uri.str().c_str()
        );
    } else {
        rawstd_error(
            "Unsupported database %s: expected sqlite:///path/to/file or "
            "postgres://...\n",
            uri.str().c_str()
        );
    }
    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
}

} // namespace

namespace rawstor {
namespace mdsserver {
namespace db {

void Statement::column_uuid(int pos, RawstdUUID* out) {
    std::vector<unsigned char> blob = column_blob(pos);
    if (blob.size() != sizeof(out->bytes)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    memcpy(out->bytes, blob.data(), sizeof(out->bytes));
}

void Database::validate(const std::string& uri) {
    rawstd::URI parsed(uri);
    check_scheme(parsed);
    if (parsed.scheme() == "sqlite") {
        sqlite_path(parsed);
        return;
    }
#ifdef RAWSTOR_WITH_LIBPQ
    char* errmsg = nullptr;
    PQconninfoOption* opts = PQconninfoParse(uri.c_str(), &errmsg);
    if (opts == nullptr) {
        // Never log the raw connection string or libpq parser text: either may
        // carry embedded credentials.
        rawstd_error("Invalid PostgreSQL connection string\n");
        if (errmsg != nullptr) {
            PQfreemem(errmsg);
        }
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    bool bad_port = false;
    for (PQconninfoOption* opt = opts; opt->keyword != nullptr; ++opt) {
        if (strcmp(opt->keyword, "port") == 0 && opt->val != nullptr &&
            opt->val[0] != '\0') {
            const char* p = opt->val;
            while (*p != '\0') {
                if (*p == ',') {
                    ++p;
                    continue;
                }
                char* end = nullptr;
                errno = 0;
                unsigned long pv = strtoul(p, &end, 10);
                if (errno != 0 || end == p || (*end != '\0' && *end != ',') ||
                    pv == 0 || pv > 65535) {
                    bad_port = true;
                    break;
                }
                p = (*end == ',') ? (end + 1) : end;
            }
        }
    }
    PQconninfoFree(opts);
    if (bad_port) {
        rawstd_error("Invalid PostgreSQL port in connection string\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
#else
    rawstd_error("PostgreSQL backend is not enabled in this build\n");
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
#endif
}

std::unique_ptr<Database> Database::open(const std::string& uri) {
    rawstd::URI parsed(uri);
    check_scheme(parsed);
    if (parsed.scheme() == "sqlite") {
        return std::make_unique<SqliteDatabase>(sqlite_path(parsed));
    }
#ifdef RAWSTOR_WITH_LIBPQ
    return std::make_unique<PostgresDatabase>(uri);
#else
    rawstd_error("PostgreSQL backend is not enabled in this build\n");
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
#endif
}

void Database::begin_auth_tx() {
    if (_in_auth_tx) {
        return;
    }
    begin(TransactionMode::write);
    _in_auth_tx = true;
}

void Database::rollback_auth_tx() noexcept {
    if (_in_auth_tx) {
        _in_auth_tx = false;
        rollback();
    }
}

void Database::mark_retryable_error() noexcept {
    tl_retryable_db_error = true;
}

void Database::clear_retryable_error() noexcept {
    tl_retryable_db_error = false;
}

bool Database::consume_retryable_error() noexcept {
    bool was = tl_retryable_db_error;
    tl_retryable_db_error = false;
    return was;
}

Transaction::Transaction(Database& db, TransactionMode mode) :
    _db(db),
    _committed(false),
    _nested(false) {
    if (_db.in_auth_tx()) {
        if (mode == TransactionMode::write) {
            _db.adopt_auth_tx();
        } else {
            _nested = true;
            _committed = true;
        }
    } else {
        _db.begin(mode);
    }
}

Transaction::~Transaction() {
    if (!_committed && !_nested) {
        _db.rollback();
    }
}

void Transaction::commit() {
    if (!_nested) {
        _db.commit();
    }
    _committed = true;
}

} // namespace db
} // namespace mdsserver
} // namespace rawstor
