#include "rawstd/socket.h"

#include "rawstd/logging.h"

#include <gtest/gtest.h>

#include <arpa/inet.h>

#include <cerrno>

namespace {

class SocketTest : public ::testing::Test {
protected:
    // Resolution failures are logged.
    static void SetUpTestSuite() { ASSERT_EQ(rawstd_logging_initialize(), 0); }
    static void TearDownTestSuite() { rawstd_logging_terminate(); }
};

TEST_F(SocketTest, resolve_ipv4) {
    RawstdSocketAddress result;
    ASSERT_EQ(rawstd_socket_resolve("127.0.0.1", 8080, &result, 1), 1);
    ASSERT_EQ(result.addr.ss_family, AF_INET);
    ASSERT_EQ(result.len, sizeof(sockaddr_in));
    const auto& addr = reinterpret_cast<const sockaddr_in&>(result.addr);
    EXPECT_EQ(ntohs(addr.sin_port), 8080);
    EXPECT_EQ(ntohl(addr.sin_addr.s_addr), INADDR_LOOPBACK);
}

TEST_F(SocketTest, resolve_ipv6) {
    RawstdSocketAddress result;
    ASSERT_EQ(rawstd_socket_resolve("::1", 8080, &result, 1), 1);
    ASSERT_EQ(result.addr.ss_family, AF_INET6);
    ASSERT_EQ(result.len, sizeof(sockaddr_in6));
    const auto& addr = reinterpret_cast<const sockaddr_in6&>(result.addr);
    EXPECT_EQ(ntohs(addr.sin6_port), 8080);
    EXPECT_TRUE(IN6_IS_ADDR_LOOPBACK(&addr.sin6_addr));
}

TEST_F(SocketTest, resolve_hostname) {
    RawstdSocketAddress results[4];
    int count = rawstd_socket_resolve("localhost", 8080, results, 4);
    ASSERT_GE(count, 1);
    ASSERT_LE(count, 4);
    for (int i = 0; i < count; ++i) {
        const auto& result = results[i];
        if (result.addr.ss_family == AF_INET) {
            ASSERT_EQ(result.len, sizeof(sockaddr_in));
            const auto& addr =
                reinterpret_cast<const sockaddr_in&>(result.addr);
            EXPECT_EQ(ntohs(addr.sin_port), 8080);
            EXPECT_EQ(ntohl(addr.sin_addr.s_addr) >> 24, 127u);
        } else {
            ASSERT_EQ(result.addr.ss_family, AF_INET6);
            ASSERT_EQ(result.len, sizeof(sockaddr_in6));
            const auto& addr =
                reinterpret_cast<const sockaddr_in6&>(result.addr);
            EXPECT_EQ(ntohs(addr.sin6_port), 8080);
            EXPECT_TRUE(IN6_IS_ADDR_LOOPBACK(&addr.sin6_addr));
        }
    }
}

TEST_F(SocketTest, resolve_invalid) {
    RawstdSocketAddress addr;
    EXPECT_EQ(rawstd_socket_resolve("::g", 8080, &addr, 1), -EINVAL);
    EXPECT_EQ(rawstd_socket_resolve("127.0.0.1", 65536, &addr, 1), -EINVAL);
}

} // namespace
