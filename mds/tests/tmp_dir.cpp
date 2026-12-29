#include "tmp_dir.hpp"

#include "config.h"

#include <rawstd/gpp.hpp>

#ifdef RAWSTOR_WITH_LIBPQ
#include <libpq-fe.h>
#endif
#include <sqlite3.h>

#include <atomic>
#include <cerrno>
#include <cstdlib>
#include <unistd.h>

namespace rawstor {
namespace mdsserver {
namespace tests {

namespace {

std::atomic<uint64_t> next_schema_id{0};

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
        _pg_schema = "mds_t_" + std::to_string(getpid()) + "_" +
                     std::to_string(++next_schema_id);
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
        const std::string opt_suffix = "-c%20search_path%3D" + _pg_schema;
        const size_t qpos = _pg_base_uri.find('?');
        if (qpos != std::string::npos) {
            // Merge into existing `options=` parameter if present so existing
            // server options (e.g. role) are preserved.
            for (size_t pos = qpos + 1; pos < _pg_base_uri.size();) {
                size_t amp = _pg_base_uri.find('&', pos);
                if (amp == std::string::npos) {
                    amp = _pg_base_uri.size();
                }
                if (_pg_base_uri.compare(pos, 8, "options=") == 0) {
                    std::string out = _pg_base_uri;
                    std::string ins =
                        (amp == pos + 8 ? "" : "%20") + opt_suffix;
                    out.insert(amp, ins);
                    return out;
                }
                pos = amp + 1;
            }
            return _pg_base_uri + "&options=" + opt_suffix;
        }
        return _pg_base_uri + "?options=" + opt_suffix;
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
