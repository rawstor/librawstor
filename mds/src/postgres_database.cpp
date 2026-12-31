#include "postgres_database.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>

#include <endian.h>
#include <poll.h>
#include <strings.h>
#include <time.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr Oid PG_BOOLOID = 16;
constexpr Oid PG_BYTEAOID = 17;
constexpr Oid PG_INT8OID = 20;
constexpr Oid PG_INT2OID = 21;
constexpr Oid PG_INT4OID = 23;
constexpr Oid PG_TEXTOID = 25;

[[noreturn]] void throw_pg(PGconn* conn, PGresult* res, const char* what) {
    const char* sqlstate =
        res != nullptr ? PQresultErrorField(res, PG_DIAG_SQLSTATE) : nullptr;
    if (sqlstate != nullptr) {
        if (strcmp(sqlstate, "23505") == 0 || strcmp(sqlstate, "23503") == 0 ||
            strcmp(sqlstate, "23514") == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
        }
        if (strcmp(sqlstate, "40001") == 0 || strcmp(sqlstate, "40P01") == 0 ||
            strcmp(sqlstate, "55P03") == 0) {
            rawstor::mdsserver::db::Database::mark_retryable_error();
            RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
        }
    }
    const char* msg = res != nullptr
                          ? PQresultErrorMessage(res)
                          : (conn != nullptr ? PQerrorMessage(conn) : "?");
    rawstd_error(
        "%s (SQLSTATE=%s): %s\n", what, sqlstate ? sqlstate : "-", msg
    );
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

/*
 * Translates MDS SQLite-style SQL into PostgreSQL SQL:
 * - `?N` -> `$N`
 * - `?`  -> `$1`, `$2`, ...
 * - `zeroblob(16)` -> `'\x00000000000000000000000000000000'::bytea`
 * - identifier `offset` -> `"offset"` (reserved keyword in PostgreSQL)
 * Single-quoted and double-quoted literals are copied verbatim.
 */
std::pair<std::string, size_t> translate_sql(const char* sql) {
    std::string out;
    out.reserve(strlen(sql) + 48);
    int next_param = 1;
    size_t max_param = 0;
    bool in_single = false;
    bool in_double = false;
    static constexpr const char zblob[] = "zeroblob(16)";
    static constexpr size_t zblob_len = sizeof(zblob) - 1;
    static constexpr const char pg_nil_uuid[] =
        "'\\x00000000000000000000000000000000'::bytea";
    auto is_ident = [](char ch) {
        unsigned char u = static_cast<unsigned char>(ch);
        return std::isalnum(u) || ch == '_';
    };

    for (size_t i = 0; sql[i] != '\0'; ++i) {
        char c = sql[i];
        if (in_single) {
            out.push_back(c);
            if (c == '\'') {
                if (sql[i + 1] == '\'') {
                    out.push_back(sql[++i]);
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if (in_double) {
            out.push_back(c);
            if (c == '"') {
                if (sql[i + 1] == '"') {
                    out.push_back(sql[++i]);
                } else {
                    in_double = false;
                }
            }
            continue;
        }
        if (c == '\'') {
            in_single = true;
            out.push_back(c);
            continue;
        }
        if (c == '"') {
            in_double = true;
            out.push_back(c);
            continue;
        }
        if (c == '?') {
            if (std::isdigit(static_cast<unsigned char>(sql[i + 1]))) {
                out.push_back('$');
                int num = 0;
                while (std::isdigit(static_cast<unsigned char>(sql[i + 1]))) {
                    char d = sql[++i];
                    out.push_back(d);
                    if (num < 1000000) {
                        num = num * 10 + (d - '0');
                    }
                }
                if (num > 0 && static_cast<size_t>(num) > max_param) {
                    max_param = static_cast<size_t>(num);
                }
                if (num >= next_param) {
                    next_param = num + 1;
                }
            } else {
                out.push_back('$');
                if (static_cast<size_t>(next_param) > max_param) {
                    max_param = static_cast<size_t>(next_param);
                }
                out += std::to_string(next_param++);
            }
            continue;
        }
        if ((c == 't' || c == 'T') && (i == 0 || !is_ident(sql[i - 1])) &&
            strncasecmp(sql + i, "THEN -1 ELSE", 12) == 0 &&
            !is_ident(sql[i + 12])) {
            out += "THEN NULL ELSE";
            i += 11;
            continue;
        }
        if ((c == 'z' || c == 'Z') && (i == 0 || !is_ident(sql[i - 1])) &&
            strncasecmp(sql + i, zblob, zblob_len) == 0) {
            out += pg_nil_uuid;
            i += zblob_len - 1;
            continue;
        }
        if ((c == 'o' || c == 'O') && (i == 0 || !is_ident(sql[i - 1])) &&
            strncasecmp(sql + i, "offset", 6) == 0 && !is_ident(sql[i + 6])) {
            out += "\"offset\"";
            i += 5;
            continue;
        }
        out.push_back(c);
    }
    return {std::move(out), max_param};
}

std::string cache_key(const std::string& sql, const Oid* oids, size_t noids) {
    std::string key;
    key.reserve(sql.size() + 1 + noids * 6);
    key += sql;
    key.push_back('\0');
    for (size_t i = 0; i < noids; ++i) {
        key += std::to_string(oids[i]);
        key.push_back(',');
    }
    return key;
}

bool is_unix_socket_host_token(const std::string& token) {
    return token.empty() || token[0] == '/' || token[0] == '@';
}

bool is_local_host_token(const std::string& token) {
    if (is_unix_socket_host_token(token)) {
        return true;
    }
    return strcasecmp(token.c_str(), "localhost") == 0 ||
           token == "127.0.0.1" || token == "::1" || token == "[::1]";
}

bool is_local_hostaddr_token(const std::string& token) {
    return token.empty() || token == "127.0.0.1" || token == "::1";
}

template <typename Pred>
bool all_csv_tokens_match(const std::string& value, Pred pred) {
    size_t start = 0;
    for (;;) {
        size_t comma = value.find(',', start);
        std::string token = (comma == std::string::npos)
                                ? value.substr(start)
                                : value.substr(start, comma - start);
        if (!pred(token)) {
            return false;
        }
        if (comma == std::string::npos) {
            return true;
        }
        start = comma + 1;
    }
}

struct ParsedPgPolicy {
    bool is_unix_socket = false;
    bool is_local = false;
    bool has_uri_sslmode = false;
    std::string effective_sslmode;
};

ParsedPgPolicy inspect_pg_uri(const std::string& uri) {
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
    bool has_secret = false;
    std::string uri_host;
    std::string uri_hostaddr;
    std::string uri_sslmode;
    std::string uri_service;

    for (PQconninfoOption* opt = opts; opt->keyword != nullptr; ++opt) {
        if (opt->val == nullptr || opt->val[0] == '\0') {
            continue;
        }
        if (strcmp(opt->keyword, "password") == 0 ||
            strcmp(opt->keyword, "sslpassword") == 0) {
            has_secret = true;
            break;
        }
        if (strcmp(opt->keyword, "host") == 0) {
            uri_host = opt->val;
        } else if (strcmp(opt->keyword, "hostaddr") == 0) {
            uri_hostaddr = opt->val;
        } else if (strcmp(opt->keyword, "sslmode") == 0) {
            uri_sslmode = opt->val;
        } else if (strcmp(opt->keyword, "service") == 0) {
            uri_service = opt->val;
        } else if (strcmp(opt->keyword, "port") == 0) {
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

    if (has_secret) {
        rawstd_error(
            "PostgreSQL connection string must not embed password or "
            "sslpassword; use PGPASSFILE, passfile, PGPASSWORD, or TLS client "
            "certificates\n"
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (bad_port) {
        rawstd_error("Invalid PostgreSQL port in connection string\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    auto env_or = [](const std::string& val, const char* env_name) {
        if (!val.empty()) {
            return val;
        }
        const char* env = std::getenv(env_name);
        return (env != nullptr && env[0] != '\0') ? std::string(env)
                                                  : std::string();
    };

    const std::string eff_host = env_or(uri_host, "PGHOST");
    const std::string eff_hostaddr = env_or(uri_hostaddr, "PGHOSTADDR");
    const std::string eff_service = env_or(uri_service, "PGSERVICE");
    const std::string eff_sslmode = env_or(uri_sslmode, "PGSSLMODE");

    ParsedPgPolicy policy;
    policy.is_unix_socket =
        eff_service.empty() && eff_hostaddr.empty() &&
        all_csv_tokens_match(eff_host, is_unix_socket_host_token);
    policy.is_local =
        eff_service.empty() &&
        all_csv_tokens_match(eff_host, is_local_host_token) &&
        all_csv_tokens_match(eff_hostaddr, is_local_hostaddr_token);
    policy.has_uri_sslmode = !uri_sslmode.empty();
    policy.effective_sslmode = eff_sslmode;

    if (!eff_sslmode.empty()) {
        const bool verified_tls = (eff_sslmode == "verify-full");
        const bool local_plaintext_opt_in =
            policy.is_local && (eff_sslmode == "disable");
        if (!verified_tls && !local_plaintext_opt_in) {
            rawstd_error(
                "PostgreSQL connection requires sslmode=verify-full "
                "(sslmode=disable is permitted only for trusted local "
                "connections)\n"
            );
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }

    return policy;
}

std::string
apply_default_pg_options(const std::string& uri, const ParsedPgPolicy& policy) {
    const bool is_uri =
        uri.rfind("postgres://", 0) == 0 || uri.rfind("postgresql://", 0) == 0;
    static constexpr std::pair<const char*, const char*> defaults[] = {
        {"connect_timeout", "5"},  {"keepalives", "1"},
        {"keepalives_idle", "2"},  {"keepalives_interval", "1"},
        {"keepalives_count", "3"}, {"tcp_user_timeout", "3000"},
    };
    char* errmsg = nullptr;
    PQconninfoOption* opts = PQconninfoParse(uri.c_str(), &errmsg);
    if (errmsg != nullptr) {
        PQfreemem(errmsg);
    }
    auto has_explicit = [&](const char* key) -> bool {
        if (opts != nullptr) {
            for (PQconninfoOption* o = opts; o->keyword != nullptr; ++o) {
                if (strcmp(o->keyword, key) == 0 && o->val != nullptr &&
                    o->val[0] != '\0') {
                    return true;
                }
            }
            return false;
        }
        return uri.find(std::string(key) + "=") != std::string::npos;
    };

    std::string out = uri;
    bool has_query = is_uri && (out.find('?') != std::string::npos);
    auto append_opt = [&](const char* key, const char* val) {
        if (is_uri) {
            if (!has_query) {
                out.push_back('?');
                has_query = true;
            } else if (!out.empty() && out.back() != '?' && out.back() != '&') {
                out.push_back('&');
            }
        } else if (!out.empty() && out.back() != ' ') {
            out.push_back(' ');
        }
        out += key;
        out.push_back('=');
        out += val;
    };

    // Always pass an explicit sslmode on TCP connections when the URI did not
    // specify one, so neither libpq's unauthenticated sslmode=prefer default
    // nor a pg_service.conf entry can override the validated TLS policy.
    if (!policy.is_unix_socket && !policy.has_uri_sslmode) {
        const char* mode = policy.effective_sslmode.empty()
                               ? "verify-full"
                               : policy.effective_sslmode.c_str();
        append_opt("sslmode", mode);
    }

    for (const auto& [key, val] : defaults) {
        if (has_explicit(key)) {
            continue;
        }
        append_opt(key, val);
    }
    if (opts != nullptr) {
        PQconninfoFree(opts);
    }
    return out;
}

} // namespace

namespace rawstor {
namespace mdsserver {
namespace db {

PostgresStatement::PostgresStatement(
    PostgresDatabase& db, const std::string& sql, size_t num_params
) :
    _db(db),
    _sql(sql),
    _num_params(num_params),
    _params(),
    _res(nullptr),
    _row(-1),
    _nrows(0) {
}

PostgresStatement::~PostgresStatement() {
    _clear_result();
}

void PostgresStatement::_clear_result() noexcept {
    if (_res != nullptr) {
        PQclear(_res);
        _res = nullptr;
    }
    _row = -1;
    _nrows = 0;
}

void PostgresStatement::_ensure_param(int pos) {
    if (pos <= 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    size_t idx = static_cast<size_t>(pos);
    if (_params.size() < idx) {
        _params.resize(idx);
    }
}

Statement&
PostgresStatement::bind_blob(int pos, const void* data, size_t size) {
    _ensure_param(pos);
    Param& p = _params[static_cast<size_t>(pos - 1)];
    p.oid = PG_BYTEAOID;
    p.format = 1;
    p.bound = true;
    // Empty blob is non-NULL zero-length bytea, matching SqliteStatement.
    p.blob_ptr = size == 0 ? "" : data;
    p.blob_len = size;
    return *this;
}

Statement& PostgresStatement::bind_int64(int pos, uint64_t value) {
    _ensure_param(pos);
    Param& p = _params[static_cast<size_t>(pos - 1)];
    p.oid = PG_INT8OID;
    p.format = 1;
    p.bound = true;
    p.int64_be = htobe64(value);
    return *this;
}

Statement& PostgresStatement::bind_text(int pos, const std::string& value) {
    _ensure_param(pos);
    Param& p = _params[static_cast<size_t>(pos - 1)];
    p.oid = PG_TEXTOID;
    p.format = 0;
    p.bound = true;
    p.text = value;
    return *this;
}

void PostgresStatement::reset() {
    _clear_result();
}

bool PostgresStatement::step() {
    if (_res == nullptr) {
        const size_t n = std::max(_params.size(), _num_params);
        constexpr size_t kInline = 16;
        Oid oids_inline[kInline];
        const char* values_inline[kInline];
        int lengths_inline[kInline];
        int formats_inline[kInline];
        std::vector<Oid> oids_vec;
        std::vector<const char*> values_vec;
        std::vector<int> lengths_vec;
        std::vector<int> formats_vec;
        Oid* oids = oids_inline;
        const char** values = values_inline;
        int* lengths = lengths_inline;
        int* formats = formats_inline;
        if (n > kInline) {
            oids_vec.resize(n);
            values_vec.resize(n);
            lengths_vec.resize(n);
            formats_vec.resize(n);
            oids = oids_vec.data();
            values = values_vec.data();
            lengths = lengths_vec.data();
            formats = formats_vec.data();
        }
        for (size_t i = 0; i < n; ++i) {
            if (i >= _params.size() || !_params[i].bound) {
                oids[i] = 0;
                formats[i] = 0;
                values[i] = nullptr;
                lengths[i] = 0;
                continue;
            }
            const Param& p = _params[i];
            oids[i] = p.oid;
            formats[i] = p.format;
            if (p.oid == PG_BYTEAOID) {
                values[i] = static_cast<const char*>(p.blob_ptr);
                lengths[i] = static_cast<int>(p.blob_len);
            } else if (p.oid == PG_INT8OID) {
                values[i] = reinterpret_cast<const char*>(&p.int64_be);
                lengths[i] = static_cast<int>(sizeof(p.int64_be));
            } else {
                values[i] = p.text.c_str();
                lengths[i] = static_cast<int>(p.text.size());
            }
        }

        const std::string& stmt_name = _db.ensure_prepared(_sql, oids, n);
        _res = PQexecPrepared(
            _db.conn(), stmt_name.c_str(), static_cast<int>(n),
            n > 0 ? values : nullptr, n > 0 ? lengths : nullptr,
            n > 0 ? formats : nullptr,
            1 // binary result format
        );
        if (_res == nullptr) {
            throw_pg(_db.conn(), nullptr, "postgres exec");
        }
        ExecStatusType st = PQresultStatus(_res);
        if (st == PGRES_TUPLES_OK) {
            _nrows = PQntuples(_res);
            _row = -1;
        } else if (st == PGRES_COMMAND_OK) {
            const char* tuples = PQcmdTuples(_res);
            _db.set_last_changes(
                tuples != nullptr && tuples[0] != '\0'
                    ? strtoull(tuples, nullptr, 10)
                    : 0
            );
            _nrows = 0;
            _row = 0;
            return false;
        } else {
            PGresult* failed = _res;
            _res = nullptr;
            try {
                throw_pg(_db.conn(), failed, "postgres step");
            } catch (...) {
                PQclear(failed);
                throw;
            }
        }
    }

    ++_row;
    return _row < _nrows;
}

uint64_t PostgresStatement::column_int64(int pos) {
    if (_res == nullptr || _row < 0 || _row >= _nrows || pos < 0 ||
        pos >= PQnfields(_res)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (PQgetisnull(_res, _row, pos)) {
        return 0;
    }
    const char* raw = PQgetvalue(_res, _row, pos);
    int len = PQgetlength(_res, _row, pos);
    Oid ftype = PQftype(_res, pos);
    if (ftype == PG_INT8OID && len == 8) {
        uint64_t be = 0;
        memcpy(&be, raw, sizeof(be));
        return be64toh(be);
    }
    if (ftype == PG_INT4OID && len == 4) {
        uint32_t be = 0;
        memcpy(&be, raw, sizeof(be));
        return static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int32_t>(be32toh(be)))
        );
    }
    if (ftype == PG_INT2OID && len == 2) {
        uint16_t be = 0;
        memcpy(&be, raw, sizeof(be));
        return static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int16_t>(be16toh(be)))
        );
    }
    if (ftype == PG_BOOLOID && len == 1) {
        return raw[0] != 0 ? 1 : 0;
    }
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

std::string PostgresStatement::column_text(int pos) {
    if (_res == nullptr || _row < 0 || _row >= _nrows || pos < 0 ||
        pos >= PQnfields(_res)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (PQgetisnull(_res, _row, pos)) {
        return {};
    }
    const char* raw = PQgetvalue(_res, _row, pos);
    int len = PQgetlength(_res, _row, pos);
    return std::string(raw, static_cast<size_t>(len));
}

std::vector<unsigned char> PostgresStatement::column_blob(int pos) {
    if (_res == nullptr || _row < 0 || _row >= _nrows || pos < 0 ||
        pos >= PQnfields(_res)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (PQgetisnull(_res, _row, pos)) {
        return {};
    }
    const auto* raw =
        reinterpret_cast<const unsigned char*>(PQgetvalue(_res, _row, pos));
    int len = PQgetlength(_res, _row, pos);
    return std::vector<unsigned char>(raw, raw + len);
}

void PostgresDatabase::validate_uri(const std::string& uri) {
    (void)inspect_pg_uri(uri);
}

std::string PostgresDatabase::prepare_conninfo(const std::string& uri) {
    const ParsedPgPolicy policy = inspect_pg_uri(uri);
    return apply_default_pg_options(uri, policy);
}

PostgresDatabase::PostgresDatabase(const std::string& uri) :
    _conn(nullptr),
    _last_changes(0),
    _next_stmt_id(0),
    _has_advisory_lock(false),
    _advisory_lock_key(0),
    _leader_epoch(0),
    _translated_cache(),
    _prepared_cache() {
    const ParsedPgPolicy policy = inspect_pg_uri(uri);
    const std::string conninfo = apply_default_pg_options(uri, policy);
    _conn = PQconnectdb(conninfo.c_str());
    if (_conn == nullptr || PQstatus(_conn) != CONNECTION_OK) {
        rawstd_error(
            "Failed to open PostgreSQL MDS store: %s\n",
            _conn != nullptr ? PQerrorMessage(_conn) : "out of memory"
        );
        if (_conn != nullptr) {
            PQfinish(_conn);
            _conn = nullptr;
        }
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (!policy.is_local && PQsslInUse(_conn) == 0) {
        rawstd_error(
            "PostgreSQL remote connection did not negotiate verified TLS\n"
        );
        PQfinish(_conn);
        _conn = nullptr;
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    try {
        exec("SET synchronous_commit = on;");
        exec("SET lock_timeout = '5s';");
        exec("SET statement_timeout = '30s';");
    } catch (...) {
        PQfinish(_conn);
        _conn = nullptr;
        throw;
    }
}

PostgresDatabase::~PostgresDatabase() {
    if (_conn != nullptr) {
        PQfinish(_conn);
        _conn = nullptr;
    }
}

const std::string& PostgresDatabase::ensure_prepared(
    const std::string& sql, const Oid* oids, size_t noids
) {
    std::string key = cache_key(sql, oids, noids);
    auto it = _prepared_cache.find(key);
    if (it != _prepared_cache.end()) {
        return it->second;
    }
    std::string name = "mds_s_" + std::to_string(++_next_stmt_id);
    PGresult* res = PQprepare(
        _conn, name.c_str(), sql.c_str(), static_cast<int>(noids),
        noids == 0 ? nullptr : oids
    );
    if (res == nullptr) {
        throw_pg(_conn, nullptr, "postgres prepare");
    }
    if (PQresultStatus(res) != PGRES_COMMAND_OK) {
        try {
            throw_pg(_conn, res, "postgres prepare");
        } catch (...) {
            PQclear(res);
            throw;
        }
    }
    PQclear(res);
    auto [inserted, _] =
        _prepared_cache.emplace(std::move(key), std::move(name));
    return inserted->second;
}

void PostgresDatabase::exec(const char* sql) {
    PGresult* res = PQexec(_conn, sql);
    if (res == nullptr) {
        throw_pg(_conn, nullptr, "postgres exec");
    }
    ExecStatusType st = PQresultStatus(res);
    if (st != PGRES_COMMAND_OK && st != PGRES_TUPLES_OK) {
        try {
            throw_pg(_conn, res, "postgres exec");
        } catch (...) {
            PQclear(res);
            throw;
        }
    }
    if (st == PGRES_COMMAND_OK) {
        const char* tuples = PQcmdTuples(res);
        _last_changes = tuples != nullptr && tuples[0] != '\0'
                            ? strtoull(tuples, nullptr, 10)
                            : 0;
    }
    PQclear(res);
}

void PostgresDatabase::init_schema() {
    static constexpr const char* PG_SCHEMA =
        "CREATE TABLE IF NOT EXISTS mds_meta ("
        "  key TEXT PRIMARY KEY,"
        "  value BIGINT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS witnesses ("
        "  object_id BYTEA NOT NULL,"
        "  chunk_offset BIGINT NOT NULL,"
        "  record BYTEA NOT NULL,"
        "  account_id BYTEA NOT NULL,"
        "  PRIMARY KEY (object_id, chunk_offset)"
        ");"
        "CREATE TABLE IF NOT EXISTS osts ("
        "  id BYTEA PRIMARY KEY,"
        "  location TEXT NOT NULL,"
        "  weight BIGINT NOT NULL DEFAULT 0,"
        "  roles BIGINT NOT NULL DEFAULT 3,"
        "  domain TEXT NOT NULL DEFAULT '',"
        "  used BIGINT NOT NULL DEFAULT 0,"
        "  total BIGINT NOT NULL DEFAULT 0,"
        "  members BIGINT NOT NULL DEFAULT 0,"
        "  members_hash BIGINT NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS objects ("
        "  id BYTEA PRIMARY KEY,"
        "  origin_id BYTEA REFERENCES objects(id) ON DELETE RESTRICT,"
        "  account_id BYTEA NOT NULL,"
        "  logical_size BIGINT NOT NULL,"
        "  chunk_size BIGINT NOT NULL,"
        "  width BIGINT NOT NULL,"
        "  failure_domain BIGINT NOT NULL,"
        "  stripe_width BIGINT NOT NULL,"
        "  revision BIGINT NOT NULL,"
        "  deleted BIGINT NOT NULL DEFAULT 0,"
        "  creation_key BYTEA"
        ");"
        "CREATE TABLE IF NOT EXISTS chunks ("
        "  object_id BYTEA NOT NULL"
        "    REFERENCES objects(id) ON DELETE CASCADE,"
        "  \"offset\" BIGINT NOT NULL,"
        "  revision BYTEA NOT NULL,"
        "  phase BIGINT NOT NULL,"
        "  plan_id BYTEA NOT NULL,"
        "  published BIGINT NOT NULL,"
        "  PRIMARY KEY (object_id, \"offset\", revision)"
        ");"
        "CREATE UNIQUE INDEX IF NOT EXISTS chunks_published"
        "  ON chunks(object_id, \"offset\") WHERE published <> 0;"
        "CREATE TABLE IF NOT EXISTS slots ("
        "  object_id BYTEA NOT NULL"
        "    REFERENCES objects(id) ON DELETE CASCADE,"
        "  \"offset\" BIGINT NOT NULL,"
        "  revision BYTEA NOT NULL"
        "    DEFAULT '\\x00000000000000000000000000000000'::bytea,"
        "  slot_index BIGINT NOT NULL,"
        "  ost_id BYTEA NOT NULL,"
        "  member_role BIGINT NOT NULL DEFAULT 1,"
        "  voter BIGINT NOT NULL DEFAULT 0,"
        "  prev_voter BIGINT NOT NULL DEFAULT 0,"
        "  PRIMARY KEY (object_id, \"offset\", revision, slot_index)"
        ");"
        "CREATE INDEX IF NOT EXISTS objects_by_origin"
        "  ON objects(origin_id, id);"
        "CREATE INDEX IF NOT EXISTS slots_by_ost"
        "  ON slots(ost_id, object_id);"
        "CREATE TABLE IF NOT EXISTS applied_mutations ("
        "  idempotency_key BYTEA PRIMARY KEY,"
        "  type BIGINT NOT NULL,"
        "  id BYTEA NOT NULL,"
        "  result BYTEA NOT NULL,"
        "  created_at BIGINT NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS operations ("
        "  object_id BYTEA PRIMARY KEY"
        "    REFERENCES objects(id) ON DELETE CASCADE,"
        "  operation_id BYTEA NOT NULL,"
        "  type BIGINT NOT NULL,"
        "  from_ost BYTEA NOT NULL,"
        "  to_ost BYTEA NOT NULL,"
        "  width BIGINT NOT NULL,"
        "  size BIGINT NOT NULL,"
        "  state BIGINT NOT NULL,"
        "  lease_until BIGINT NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS plans ("
        "  plan_id BYTEA PRIMARY KEY,"
        "  object_id BYTEA NOT NULL,"
        "  \"offset\" BIGINT NOT NULL,"
        "  operation_id BYTEA NOT NULL,"
        "  owner BYTEA NOT NULL,"
        "  generation BIGINT NOT NULL,"
        "  lease_until BIGINT NOT NULL,"
        "  state BIGINT NOT NULL,"
        "  source_revision BYTEA NOT NULL,"
        "  add_revision BYTEA NOT NULL,"
        "  joint_revision BYTEA NOT NULL,"
        "  settled_revision BYTEA NOT NULL,"
        "  abort_revision BYTEA NOT NULL,"
        "  ended_at BIGINT NOT NULL DEFAULT 0"
        ");"
        "CREATE UNIQUE INDEX IF NOT EXISTS plans_in_flight"
        "  ON plans(object_id, \"offset\") WHERE state IN (1, 2);"
        "CREATE INDEX IF NOT EXISTS plans_by_chunk"
        "  ON plans(object_id, \"offset\", state);"
        "CREATE TABLE IF NOT EXISTS plan_changes ("
        "  plan_id BYTEA NOT NULL"
        "    REFERENCES plans(plan_id) ON DELETE CASCADE,"
        "  ost_id BYTEA NOT NULL,"
        "  added BIGINT NOT NULL,"
        "  released BIGINT NOT NULL DEFAULT 0,"
        "  PRIMARY KEY (plan_id, ost_id)"
        ");"
        "CREATE TABLE IF NOT EXISTS removed_owners ("
        "  idempotency_key BYTEA PRIMARY KEY"
        "    REFERENCES applied_mutations(idempotency_key) ON DELETE CASCADE,"
        "  id BYTEA NOT NULL,"
        "  account_id BYTEA NOT NULL"
        ");";
    exec(PG_SCHEMA);
}

bool PostgresDatabase::try_advisory_lock(int64_t key) {
    auto stmt = prepare(
        "SELECT CASE WHEN NOT pg_is_in_recovery()"
        " THEN pg_try_advisory_lock(?) ELSE false END;"
    );
    stmt->bind_int64(1, static_cast<uint64_t>(key));
    if (!stmt->step()) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    bool locked = stmt->column_int64(0) != 0;
    if (locked) {
        _has_advisory_lock = true;
        _advisory_lock_key = key;
    }
    return locked;
}

bool PostgresDatabase::acquire_store_lock() {
    auto stmt = prepare(
        "SELECT ('x' || substr(md5('rawstor-mds-store:' || current_database()"
        " || ':' || COALESCE(current_schema(), 'public')), 1, 16))"
        "::bit(64)::bigint;"
    );
    if (!stmt->step()) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    int64_t key = static_cast<int64_t>(stmt->column_int64(0));
    return try_advisory_lock(key);
}

bool PostgresDatabase::alive() const noexcept {
    return alive(3000, nullptr);
}

bool PostgresDatabase::alive(
    int timeout_ms, const std::atomic<bool>* stop
) const noexcept {
    if (_conn == nullptr || PQstatus(_conn) != CONNECTION_OK) {
        _alive_query_pending = false;
        return false;
    }
    const int sock = PQsocket(_conn);
    if (sock < 0) {
        return false;
    }
    auto mono_ms = []() -> int64_t {
        struct timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000LL +
               static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
    };
    const int64_t deadline = mono_ms() + timeout_ms;

    auto wait_not_busy = [&]() -> bool {
        while (true) {
            if (stop != nullptr && stop->load(std::memory_order_acquire)) {
                return false;
            }
            int flush_rc = PQflush(_conn);
            if (flush_rc < 0) {
                return false;
            }
            if (PQconsumeInput(_conn) == 0) {
                return false;
            }
            if (flush_rc == 0 && PQisBusy(_conn) == 0) {
                return true;
            }
            int64_t rem = deadline - mono_ms();
            if (rem <= 0) {
                return false;
            }
            int wait_ms = static_cast<int>(std::min<int64_t>(rem, 50));
            struct pollfd pfd{
                sock,
                static_cast<short>(POLLIN | (flush_rc > 0 ? POLLOUT : 0)),
                0,
            };
            int pr = poll(&pfd, 1, wait_ms);
            if (pr < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
        }
    };

    auto drain_pending = [&](bool* saw_true) -> bool {
        while (true) {
            if (!wait_not_busy()) {
                return false;
            }
            PGresult* res = PQgetResult(_conn);
            if (res == nullptr) {
                _alive_query_pending = false;
                return true;
            }
            if (saw_true != nullptr && PQresultStatus(res) == PGRES_TUPLES_OK &&
                PQntuples(res) == 1 && !PQgetisnull(res, 0, 0) &&
                PQgetvalue(res, 0, 0)[0] == 't') {
                *saw_true = true;
            }
            PQclear(res);
        }
    };

    // If a previous probe returned early on timeout/stop, finish draining it
    // within the current deadline before sending a fresh liveness query.
    if (_alive_query_pending) {
        if (!drain_pending(nullptr)) {
            return false;
        }
    }

    char sql[256];
    if (_has_advisory_lock) {
        const uint64_t k = static_cast<uint64_t>(_advisory_lock_key);
        const uint32_t hi = static_cast<uint32_t>(k >> 32);
        const uint32_t lo = static_cast<uint32_t>(k & 0xffffffffu);
        snprintf(
            sql, sizeof(sql),
            "SELECT (NOT pg_is_in_recovery()) AND EXISTS ("
            "SELECT 1 FROM pg_locks"
            " WHERE pid = pg_backend_pid()"
            " AND locktype = 'advisory'"
            " AND objsubid = 1"
            " AND granted"
            " AND classid = %u::oid"
            " AND objid = %u::oid);",
            hi, lo
        );
    } else {
        snprintf(sql, sizeof(sql), "SELECT NOT pg_is_in_recovery();");
    }

    if (PQsendQuery(_conn, sql) == 0) {
        return false;
    }
    _alive_query_pending = true;

    bool ok = false;
    if (!drain_pending(&ok)) {
        return false;
    }
    return ok;
}

uint64_t PostgresDatabase::advance_leader_epoch() {
    init_schema();
    Transaction tx(*this);
    auto stmt = prepare(
        "INSERT INTO mds_meta (key, value) VALUES ('leader_epoch', 1)"
        " ON CONFLICT (key) DO UPDATE SET value = mds_meta.value + 1"
        " RETURNING value;"
    );
    if (!stmt->step()) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    uint64_t epoch = stmt->column_int64(0);
    tx.commit();
    return epoch;
}

bool PostgresDatabase::ok() const noexcept {
    return _conn != nullptr && PQstatus(_conn) == CONNECTION_OK &&
           PQtransactionStatus(_conn) == PQTRANS_IDLE;
}

bool PostgresDatabase::connection_broken() const noexcept {
    return _conn == nullptr || PQstatus(_conn) != CONNECTION_OK;
}

std::unique_ptr<Statement> PostgresDatabase::prepare(const char* sql) {
    std::string raw(sql);
    auto it = _translated_cache.find(raw);
    if (it == _translated_cache.end()) {
        auto [translated, num_params] = translate_sql(sql);
        it = _translated_cache
                 .emplace(
                     std::move(raw),
                     TranslatedSql{std::move(translated), num_params}
                 )
                 .first;
    }
    return std::make_unique<PostgresStatement>(
        *this, it->second.sql, it->second.num_params
    );
}

void PostgresDatabase::begin(TransactionMode mode) {
    exec(
        mode == TransactionMode::write
            ? "BEGIN ISOLATION LEVEL READ COMMITTED;"
            : "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;"
    );
    if (mode == TransactionMode::write && _leader_epoch != 0) {
        try {
            auto fence = prepare(
                "SELECT 1 FROM mds_meta"
                " WHERE key = 'leader_epoch' AND value = ? FOR SHARE;"
            );
            fence->bind_int64(1, _leader_epoch);
            if (!fence->step()) {
                rollback();
                RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
            }
        } catch (...) {
            rollback();
            throw;
        }
    }
}

void PostgresDatabase::commit() {
    PGresult* res = PQexec(_conn, "COMMIT;");
    if (res == nullptr) {
        throw_pg(_conn, nullptr, "postgres commit");
    }
    ExecStatusType st = PQresultStatus(res);
    const char* status = PQcmdStatus(res);
    bool committed = (st == PGRES_COMMAND_OK) && status != nullptr &&
                     strcmp(status, "COMMIT") == 0;
    if (!committed) {
        try {
            if (st != PGRES_COMMAND_OK) {
                throw_pg(_conn, res, "postgres commit");
            }
            rawstd_error(
                "postgres commit did not commit (status=%s)\n",
                status != nullptr ? status : "-"
            );
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        } catch (...) {
            PQclear(res);
            throw;
        }
    }
    PQclear(res);
}

void PostgresDatabase::rollback() noexcept {
    if (_conn != nullptr) {
        PGresult* res = PQexec(_conn, "ROLLBACK;");
        if (res != nullptr) {
            PQclear(res);
        }
    }
}

uint64_t PostgresDatabase::changes() {
    return _last_changes;
}

uint64_t PostgresDatabase::schema_version() {
    PGresult* check =
        PQexec(_conn, "SELECT to_regclass('mds_meta') IS NOT NULL;");
    if (check == nullptr) {
        throw_pg(_conn, nullptr, "postgres schema_version check");
    }
    if (PQresultStatus(check) != PGRES_TUPLES_OK) {
        try {
            throw_pg(_conn, check, "postgres schema_version check");
        } catch (...) {
            PQclear(check);
            throw;
        }
    }
    bool exists = PQntuples(check) == 1 && !PQgetisnull(check, 0, 0) &&
                  PQgetvalue(check, 0, 0)[0] == 't';
    PQclear(check);
    if (!exists) {
        return 0;
    }

    auto stmt =
        prepare("SELECT value FROM mds_meta WHERE key = 'schema_version';");
    if (!stmt->step()) {
        return 0;
    }
    return stmt->column_int64(0);
}

void PostgresDatabase::set_schema_version(uint64_t version) {
    auto stmt = prepare(
        "INSERT INTO mds_meta (key, value) VALUES ('schema_version', ?)"
        " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value;"
    );
    stmt->bind_int64(1, version).step();
}

} // namespace db
} // namespace mdsserver
} // namespace rawstor
