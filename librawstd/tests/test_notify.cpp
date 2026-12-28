#include <rawstd/gcc.h>
#include <rawstd/notify.h>

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>

namespace {

class NotifyTest : public testing::Test {
    std::optional<std::string> _old;

protected:
    int fd = -1;
    std::string directory;

    void SetUp() override {
        if (const char* old = getenv("NOTIFY_SOCKET")) {
            _old = old;
        }
        unsetenv("NOTIFY_SOCKET");
    }

    void TearDown() override {
        if (fd >= 0) {
            close(fd);
        }
        if (!directory.empty()) {
            unlink((directory + "/notify").c_str());
            rmdir(directory.c_str());
        }
        if (_old) {
            setenv("NOTIFY_SOCKET", _old->c_str(), 1);
        } else {
            unsetenv("NOTIFY_SOCKET");
        }
    }

    void receive_ready() {
        char message[32] = {};
        auto size = recv(fd, message, sizeof(message), MSG_DONTWAIT);
        ASSERT_EQ(size, 7);
        EXPECT_EQ(std::string(message, size), "READY=1");
    }
};

TEST_F(NotifyTest, no_manager) {
    EXPECT_EQ(rawstd_notify_ready(), 0);
    setenv("NOTIFY_SOCKET", "", 1);
    EXPECT_EQ(rawstd_notify_ready(), 0);
}

TEST_F(NotifyTest, filesystem_socket) {
    const char* tmp = getenv("TMPDIR");
    std::string pattern = std::string(tmp ? tmp : "/tmp") + "/notify-XXXXXX";
    char* made = mkdtemp(pattern.data());
    ASSERT_NE(made, nullptr);
    directory = made;
    std::string path = directory + "/notify";
    sockaddr_un addr = {};
    ASSERT_LT(path.size(), sizeof(addr.sun_path));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    ASSERT_GE(fd, 0);
    ASSERT_EQ(bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0);
    setenv("NOTIFY_SOCKET", path.c_str(), 1);
    ASSERT_EQ(rawstd_notify_ready(), 1);
    receive_ready();
    EXPECT_STREQ(getenv("NOTIFY_SOCKET"), path.c_str());
}

#ifdef RAWSTD_ON_LINUX
TEST_F(NotifyTest, abstract_socket) {
    sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    ASSERT_GE(fd, 0);
    // Linux chooses an unused abstract address for this socket.
    ASSERT_EQ(
        bind(
            fd, reinterpret_cast<sockaddr*>(&addr),
            offsetof(sockaddr_un, sun_path)
        ),
        0
    );
    socklen_t size = sizeof(addr);
    ASSERT_EQ(getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size), 0);
    std::string path(addr.sun_path, size - offsetof(sockaddr_un, sun_path));
    path[0] = '@';
    setenv("NOTIFY_SOCKET", path.c_str(), 1);
    ASSERT_EQ(rawstd_notify_ready(), 1);
    receive_ready();
}
#endif

TEST_F(NotifyTest, invalid_address) {
    setenv("NOTIFY_SOCKET", "relative", 1);
    EXPECT_EQ(rawstd_notify_ready(), -EINVAL);
    std::string long_path(256, 'x');
    long_path[0] = '/';
    setenv("NOTIFY_SOCKET", long_path.c_str(), 1);
    EXPECT_EQ(rawstd_notify_ready(), -EINVAL);
}

TEST_F(NotifyTest, unavailable_manager) {
    setenv("NOTIFY_SOCKET", "/nonexistent/rawstor-notify/socket", 1);
    EXPECT_EQ(rawstd_notify_ready(), -ENOENT);
}

} // namespace
