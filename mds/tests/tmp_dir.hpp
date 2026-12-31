#ifndef RAWSTOR_MDS_TESTS_TMP_DIR_HPP
#define RAWSTOR_MDS_TESTS_TMP_DIR_HPP

#include <filesystem>
#include <string>

namespace rawstor {
namespace mdsserver {
namespace tests {

// A fresh, uniquely-named temporary directory, removed (recursively) when
// the instance is destroyed -- so an ObjectStore under test never shares,
// and can't be polluted by or race against, another test's own SQLite
// file. (Deliberately not reusing ost/tests/tmp_dir.hpp: this binary
// doesn't otherwise link anything from ost/tests/, and duplicating fifteen
// lines beats pulling in a cross-directory source dependency for them.)
class TmpDir final {
private:
    std::filesystem::path _path;
    std::string _pg_base_uri;
    std::string _pg_schema;

public:
    TmpDir();
    TmpDir(const TmpDir&) = delete;
    TmpDir(TmpDir&&) = delete;
    ~TmpDir();

    TmpDir& operator=(const TmpDir&) = delete;
    TmpDir& operator=(TmpDir&&) = delete;

    // The connection string of a fresh database under this directory --
    // SQLite by default, or an isolated PostgreSQL schema when
    // RAWSTOR_MDS_TEST_PG_URI is set.
    std::string db_uri() const;
    bool is_postgres() const noexcept { return !_pg_schema.empty(); }
    void exec_sql(const char* sql) const;

    std::filesystem::path path() const { return _path; }
};

} // namespace tests
} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_TESTS_TMP_DIR_HPP
