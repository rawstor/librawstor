// A copy that is gone from an lvm:// or zfs:// member must be told apart
// from a failed read: only ENOENT gets it recreated (docs/mirroring.md, case
// F10). lvs and zfs are stood in for by scripts found first in PATH, so
// neither root nor a volume group or pool is needed.

#include "opts.h"
#include "slot.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <system_error>

#include <cerrno>
#include <cstdlib>

namespace {

constexpr const char* uuid_str = "01890a5d-ac96-774b-bcce-b302099a8057";

template <typename T>
T run(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    return t.get();
}

class FakeTool {
private:
    rawstor::tests::TmpDir _dir;
    std::string _path;

public:
    FakeTool(const std::string& name, const std::string& body) :
        _path(std::getenv("PATH")) {
        std::filesystem::path tool = _dir.path() / name;
        std::ofstream(tool) << "#!/bin/sh\n" << body;
        std::filesystem::permissions(tool, std::filesystem::perms::owner_all);
        setenv("PATH", (_dir.path().string() + ":" + _path).c_str(), 1);
    }
    FakeTool(const FakeTool&) = delete;
    FakeTool& operator=(const FakeTool&) = delete;
    ~FakeTool() { setenv("PATH", _path.c_str(), 1); }
};

int meta_error(const std::string& location) {
    std::unique_ptr<rawio::Queue> q = rawio::Queue::create(16);
    std::unique_ptr<rawstor::Slot> slot =
        run(*q, rawstor::Slot::create(*q, rawstd::URI(location)));

    RawstdUUID id;
    EXPECT_EQ(rawstd_uuid_from_string(&id, uuid_str), 0);

    try {
        run(*q, slot->meta(id, 0));
    } catch (const std::system_error& e) {
        return e.code().value();
    }
    return 0;
}

// The listing of the VG succeeds and holds `listed`; reading tags fails.
std::string fake_lvs(const std::string& listed) {
    return "case \"$*\" in\n"
           "*lv_tags*) exit 5 ;;\n"
           "*) echo '{\"report\":[{\"lv\":[{\"lv_name\":\"" +
           listed +
           "\"}]}]}' ;;\n"
           "esac\n";
}

// The listing of the parent dataset succeeds and holds `listed`; reading a
// property fails.
std::string fake_zfs(const std::string& listed) {
    return "[ \"$1\" = list ] || exit 1\necho '" + listed + "'\n";
}

TEST(BlkMissingTest, lvm_missing_lv_is_enoent) {
    FakeTool lvs("lvs", fake_lvs("other-0"));
    EXPECT_EQ(meta_error("lvm://vg"), ENOENT);
}

TEST(BlkMissingTest, lvm_failed_read_of_present_lv_is_eio) {
    FakeTool lvs("lvs", fake_lvs(std::string(uuid_str) + "-0"));
    EXPECT_EQ(meta_error("lvm://vg"), EIO);
}

TEST(BlkMissingTest, lvm_unreadable_vg_is_eio) {
    FakeTool lvs("lvs", "exit 5\n");
    EXPECT_EQ(meta_error("lvm://vg"), EIO);
}

TEST(BlkMissingTest, zfs_missing_zvol_is_enoent) {
    FakeTool zfs("zfs", fake_zfs("pool/rawstor/other:0"));
    EXPECT_EQ(meta_error("zfs://pool/rawstor"), ENOENT);
}

TEST(BlkMissingTest, zfs_failed_read_of_present_zvol_is_eio) {
    FakeTool zfs(
        "zfs", fake_zfs("pool/rawstor/" + std::string(uuid_str) + ":0")
    );
    EXPECT_EQ(meta_error("zfs://pool/rawstor"), EIO);
}

TEST(BlkMissingTest, zfs_unreadable_parent_is_eio) {
    FakeTool zfs("zfs", "exit 1\n");
    EXPECT_EQ(meta_error("zfs://pool/rawstor"), EIO);
}

} // namespace
