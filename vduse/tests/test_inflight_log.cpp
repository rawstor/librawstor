#include <vduse/inflight_log.hpp>

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

namespace {

using rawstor::vduse::inflight_region_size;
using rawstor::vduse::InflightLog;

class InflightLogTest : public testing::Test {
protected:
    std::string directory;
    const std::string name = "volume.inflight";

    void SetUp() override {
        const char* tmp = getenv("TMPDIR");
        directory = std::string(tmp ? tmp : "/tmp") + "/inflight-XXXXXX";
        ASSERT_NE(mkdtemp(directory.data()), nullptr);
    }
    void TearDown() override {
        std::error_code error;
        std::filesystem::remove_all(directory, error);
    }
    std::string path() const { return directory + "/" + name; }
    std::vector<char> bytes() const {
        std::ifstream file(path(), std::ios::binary);
        return {std::istreambuf_iterator<char>(file), {}};
    }
};

TEST_F(InflightLogTest, lifecycle_lock_survives_log_removal) {
    using rawstor::vduse::InflightLock;
    {
        InflightLock owner(directory, "volume.lock");
        {
            InflightLog log(directory, name, 1, 8, false);
            log.remove();
        }
        EXPECT_THROW(InflightLock(directory, "volume.lock"), std::system_error);
    }
    EXPECT_TRUE(std::filesystem::exists(directory + "/volume.lock"));
    EXPECT_NO_THROW(InflightLock(directory, "volume.lock"));
}

TEST_F(InflightLogTest, prepared_log_is_recoverable_before_device_creation) {
    {
        InflightLog log(directory, name, 2, 8, false);
    }
    EXPECT_NO_THROW(InflightLog(directory, name, 2, 8, true));
}

TEST_F(InflightLogTest, fresh_log_and_recovery_preserve_requests) {
    {
        InflightLog log(directory, name, 2, 8, false);
        EXPECT_EQ(log.region(0)->desc_num, 8);
        EXPECT_EQ(log.region(1)->desc_num, 8);
        log.region(1)->version = 1;
        log.region(1)->desc[3].inflight = 1;
        log.region(1)->desc[3].counter = 42;
    }
    const auto before = bytes();
    {
        InflightLog log(directory, name, 2, 8, true);
        EXPECT_EQ(log.region(1)->desc[3].inflight, 1);
        EXPECT_EQ(log.region(1)->desc[3].counter, 42u);
    }
    EXPECT_EQ(bytes(), before);
}

TEST_F(InflightLogTest, interrupted_reset_remains_recoverable) {
    {
        InflightLog log(directory, name, 1, 8, false);
        log.region(0)->version = 1;
        log.region(0)->desc[3].inflight = 1;
        log.region(0)->desc[3].counter = 42;
        log.region(0)->version = 0;
    }
    const auto before = bytes();
    EXPECT_NO_THROW(InflightLog(directory, name, 1, 8, true));
    EXPECT_EQ(bytes(), before);
}

TEST_F(InflightLogTest, missing_recovery_log_is_not_created) {
    EXPECT_THROW(InflightLog(directory, name, 2, 8, true), std::system_error);
    EXPECT_FALSE(std::filesystem::exists(path()));
}

TEST_F(InflightLogTest, wrong_size_is_not_truncated) {
    {
        InflightLog log(directory, name, 1, 8, false);
    }
    const auto before = bytes();
    EXPECT_THROW(InflightLog(directory, name, 2, 8, true), std::system_error);
    EXPECT_EQ(bytes(), before);
}

TEST_F(InflightLogTest, wrong_queue_shape_is_not_reinitialized) {
    {
        InflightLog log(directory, name, 2, 8, false);
        log.region(1)->desc_num = 4;
    }
    const auto before = bytes();
    EXPECT_THROW(InflightLog(directory, name, 2, 8, true), std::system_error);
    EXPECT_EQ(bytes(), before);
}

TEST_F(InflightLogTest, unknown_version_is_not_reinitialized) {
    {
        InflightLog log(directory, name, 1, 8, false);
        log.region(0)->version = 7;
    }
    const auto before = bytes();
    EXPECT_THROW(InflightLog(directory, name, 1, 8, true), std::system_error);
    EXPECT_EQ(bytes(), before);
}

TEST_F(InflightLogTest, fresh_device_resets_an_unlocked_old_log) {
    {
        InflightLog log(directory, name, 1, 8, false);
        log.region(0)->desc[0].inflight = 1;
    }
    InflightLog log(directory, name, 1, 8, false);
    EXPECT_EQ(log.region(0)->desc[0].inflight, 0);
}

TEST_F(InflightLogTest, concurrent_owner_cannot_truncate_or_recover_log) {
    InflightLog log(directory, name, 1, 8, false);
    log.region(0)->desc[0].counter = 99;
    EXPECT_THROW(InflightLog(directory, name, 1, 8, false), std::system_error);
    EXPECT_THROW(InflightLog(directory, name, 1, 8, true), std::system_error);
    EXPECT_EQ(log.region(0)->desc[0].counter, 99u);
}

TEST_F(InflightLogTest, shared_directory_is_rejected) {
    ASSERT_EQ(chmod(directory.c_str(), 0755), 0);
    EXPECT_THROW(InflightLog(directory, name, 1, 8, false), std::system_error);
    EXPECT_FALSE(std::filesystem::exists(path()));
}

TEST_F(InflightLogTest, directory_symlink_is_rejected) {
    std::filesystem::create_directory(directory + "/private");
    std::filesystem::create_directory_symlink(
        directory + "/private", directory + "/link"
    );
    EXPECT_THROW(
        InflightLog(directory + "/link", name, 1, 8, false), std::system_error
    );
}

TEST_F(InflightLogTest, unsafe_file_types_and_permissions_are_rejected) {
    std::ofstream(path()) << "untouched";
    ASSERT_EQ(chmod(path().c_str(), 0644), 0);
    const auto before = bytes();
    EXPECT_THROW(InflightLog(directory, name, 1, 8, false), std::system_error);
    EXPECT_EQ(bytes(), before);
    std::filesystem::remove(path());
    ASSERT_EQ(mkfifo(path().c_str(), 0600), 0);
    EXPECT_THROW(InflightLog(directory, name, 1, 8, false), std::system_error);
}

TEST_F(InflightLogTest, hardlink_and_symlink_are_rejected_without_truncation) {
    std::ofstream(directory + "/original") << "untouched";
    ASSERT_EQ(chmod((directory + "/original").c_str(), 0600), 0);
    std::filesystem::create_hard_link(directory + "/original", path());
    const auto before = bytes();
    EXPECT_THROW(InflightLog(directory, name, 1, 8, false), std::system_error);
    EXPECT_EQ(bytes(), before);
    std::filesystem::remove(path());
    std::filesystem::create_symlink(directory + "/original", path());
    EXPECT_THROW(InflightLog(directory, name, 1, 8, false), std::system_error);
    EXPECT_EQ(bytes(), before);
}

TEST_F(InflightLogTest, unlink_requires_explicit_device_removal) {
    {
        InflightLog log(directory, name, 1, 8, false);
    }
    ASSERT_TRUE(std::filesystem::exists(path()));
    InflightLog log(directory, name, 1, 8, true);
    log.remove();
    EXPECT_FALSE(std::filesystem::exists(path()));
}

TEST_F(InflightLogTest, invalid_name_and_shape_are_rejected) {
    EXPECT_THROW(
        InflightLog(directory, "../other", 1, 8, false), std::system_error
    );
    EXPECT_THROW(InflightLog(directory, name, 0, 8, false), std::system_error);
    EXPECT_THROW(InflightLog(directory, name, 1, 0, false), std::system_error);
}

} // namespace
