#include "tmp_dir.hpp"

#include "config.h"

#include <rawstd/gpp.hpp>

#ifdef RAWSTOR_WITH_LIBPQ
#include <libpq-fe.h>
#endif
#include <sqlite3.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <unistd.h>

namespace rawstor {
namespace mdsserver {
namespace tests {

namespace {

#ifdef RAWSTOR_WITH_LIBPQ
std::atomic<uint64_t> next_schema_id{0};

uint64_t process_schema_nonce() {
    static const uint64_t nonce = []() {
        std::random_device rd;
        return (static_cast<uint64_t>(rd()) << 32) ^
               static_cast<uint64_t>(rd());
    }();
    return nonce;
}
#endif

std::string percent_encode(const std::string& in) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(in.size() * 2);
    for (unsigned char c : in) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
            c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[c >> 4]);
            out.push_back(hex[c & 0x0f]);
        }
    }
    return out;
}

} // namespace

TmpDir::TmpDir() {
    std::string tmpl =
        (std::filesystem::temp_directory_path() / "rawstor-mds-test-XXXXXX")
            .string();
    if (mkdtemp(tmpl.data()) == nullptr) {
        RAWSTD_THROW_ERRNO();
    }
    _path = tmpl;

    struct DirCleanupGuard {
        const std::filesystem::path& dir;
        bool armed = true;
        ~DirCleanupGuard() {
            if (armed) {
                std::error_code ec;
                std::filesystem::remove_all(dir, ec);
            }
        }
    } guard{_path};

#ifdef RAWSTOR_WITH_LIBPQ
    if (const char* pg = std::getenv("RAWSTOR_MDS_TEST_PG_URI");
        pg != nullptr && pg[0] != '\0') {
        _pg_base_uri = pg;
        char nonce_hex[17];
        snprintf(
            nonce_hex, sizeof(nonce_hex), "%016llx",
            static_cast<unsigned long long>(process_schema_nonce())
        );
        _pg_schema = "mds_t_" + std::to_string(getpid()) + "_" + nonce_hex +
                     "_" + std::to_string(++next_schema_id);
        PGconn* conn = PQconnectdb(_pg_base_uri.c_str());
        if (conn == nullptr || PQstatus(conn) != CONNECTION_OK) {
            if (conn != nullptr) {
                PQfinish(conn);
            }
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        std::string sql = "CREATE SCHEMA " + _pg_schema + ";";
        PGresult* res = PQexec(conn, sql.c_str());
        bool ok = res != nullptr && PQresultStatus(res) == PGRES_COMMAND_OK;
        if (res != nullptr) {
            PQclear(res);
        }
        PQfinish(conn);
        if (!ok) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
    }
#endif
    guard.armed = false;
}

TmpDir::~TmpDir() {
#ifdef RAWSTOR_WITH_LIBPQ
    if (!_pg_schema.empty()) {
        PGconn* conn = PQconnectdb(_pg_base_uri.c_str());
        if (conn != nullptr && PQstatus(conn) == CONNECTION_OK) {
            std::string sql =
                "DROP SCHEMA IF EXISTS " + _pg_schema + " CASCADE;";
            PGresult* res = PQexec(conn, sql.c_str());
            if (res != nullptr) {
                PQclear(res);
            }
        }
        if (conn != nullptr) {
            PQfinish(conn);
        }
    }
#endif
    std::error_code ec;
    std::filesystem::remove_all(_path, ec);
}

std::string TmpDir::db_uri() const {
    if (!_pg_schema.empty()) {
        std::string merged_opts = "-c search_path=" + _pg_schema;
#ifdef RAWSTOR_WITH_LIBPQ
        // Preserve the effective `options` value as parsed by libpq (which
        // resolves percent-encoding and repeated keywords using last-wins).
        char* errmsg = nullptr;
        PQconninfoOption* opts = PQconninfoParse(_pg_base_uri.c_str(), &errmsg);
        if (errmsg != nullptr) {
            PQfreemem(errmsg);
        }
        if (opts != nullptr) {
            for (PQconninfoOption* o = opts; o->keyword != nullptr; ++o) {
                if (strcmp(o->keyword, "options") == 0 && o->val != nullptr &&
                    o->val[0] != '\0') {
                    merged_opts = std::string(o->val) + " " + merged_opts;
                    break;
                }
            }
            PQconninfoFree(opts);
        }
#endif
        const std::string encoded = percent_encode(merged_opts);
        const bool has_q = _pg_base_uri.find('?') != std::string::npos;
        if (!has_q) {
            return _pg_base_uri + "?options=" + encoded;
        }
        const bool need_amp =
            _pg_base_uri.back() != '?' && _pg_base_uri.back() != '&';
        return _pg_base_uri + (need_amp ? "&" : "") + "options=" + encoded;
    }
    return "sqlite://" + (_path / "mds.db").string();
}

void TmpDir::exec_sql(const char* sql) const {
#ifdef RAWSTOR_WITH_LIBPQ
    if (!_pg_schema.empty()) {
        std::string pg_sql(sql);
        const std::string needle = "zeroblob(16)";
        const std::string repl = "'\\x00000000000000000000000000000000'::bytea";
        for (size_t pos = 0;
             (pos = pg_sql.find(needle, pos)) != std::string::npos;
             pos += repl.size()) {
            pg_sql.replace(pos, needle.size(), repl);
        }
        PGconn* conn = PQconnectdb(db_uri().c_str());
        if (conn == nullptr || PQstatus(conn) != CONNECTION_OK) {
            if (conn != nullptr) {
                PQfinish(conn);
            }
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        PGresult* res = PQexec(conn, pg_sql.c_str());
        bool ok = res != nullptr && (PQresultStatus(res) == PGRES_COMMAND_OK ||
                                     PQresultStatus(res) == PGRES_TUPLES_OK);
        if (res != nullptr) {
            PQclear(res);
        }
        PQfinish(conn);
        if (!ok) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        return;
    }
#endif
    const std::string path = (_path / "mds.db").string();
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) !=
        SQLITE_OK) {
        if (db != nullptr) {
            sqlite3_close(db);
        }
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, nullptr);
    sqlite3_close(db);
    if (rc != SQLITE_OK) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

} // namespace tests
} // namespace mdsserver
} // namespace rawstor
