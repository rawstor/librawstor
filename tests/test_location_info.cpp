#include "opts.h"
#include "server.hpp"
#include "session.hpp"

#include "rawio_sync.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/uri.hpp>

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

// file::Backend pairs each object's data file with a fixed-size `meta`
// file (blk_backend.hpp's META_MAX_SIZE) that "used" now accounts for too.
constexpr uint64_t META_FILE_SIZE = 1024;

struct ScopedOpts {
    explicit ScopedOpts(
        unsigned int io_attempts, unsigned int io_retry_backoff_base = 0
    ) {
        RawstorOpts opts{};
        opts.io_attempts = io_attempts;
        opts.io_retry_backoff_base = io_retry_backoff_base;
        rawstor_opts_initialize(&opts);
    }
    ~ScopedOpts() { rawstor_opts_initialize(nullptr); }
};

ssize_t location_info(
    rawio::Queue& queue, const std::string& location, RawstorLocationInfo* info
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_location_info(&queue, location.c_str(), info, cb, data);
    });
}

ssize_t target_create(
    rawio::Queue& queue, const std::string& target,
    const RawstorObjectSpec& spec
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_create(&queue, target.c_str(), &spec, cb, data);
    });
}

ssize_t target_remove(rawio::Queue& queue, const std::string& target) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_remove(&queue, target.c_str(), cb, data);
    });
}

TEST(FileLocationInfoTest, empty_then_used) {
    std::filesystem::path location_path =
        std::filesystem::temp_directory_path() / "test_location_info";
    std::filesystem::create_directories(location_path);
    std::ostringstream oss;
    oss << "file://" << location_path.string();
    rawstd::URI location_uri(oss.str());
    std::string location = location_uri.str();
    std::string uuid = "00000000-0000-7000-8000-000000000005";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorLocationInfo info = {};
    ssize_t res = location_info(*queue, location, &info);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(info.used, (uint64_t)0);
    EXPECT_GT(info.total, (uint64_t)0);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    res = target_create(*queue, target, spec);
    EXPECT_EQ(res, 0);

    res = location_info(*queue, location, &info);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(info.used, (uint64_t)(1ull << 20) + META_FILE_SIZE);
    EXPECT_GT(info.total, (uint64_t)0);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

TEST(FileLocationInfoTest, multi_location_aggregation) {
    std::filesystem::path location_a_path =
        std::filesystem::temp_directory_path() / "test_location_info_a";
    std::filesystem::path location_b_path =
        std::filesystem::temp_directory_path() / "test_location_info_b";
    std::filesystem::create_directories(location_a_path);
    std::filesystem::create_directories(location_b_path);

    rawstd::URI location_a_uri(
        (std::ostringstream() << "file://" << location_a_path.string()).str()
    );
    rawstd::URI location_b_uri(
        (std::ostringstream() << "file://" << location_b_path.string()).str()
    );
    std::string uuid_a = "00000000-0000-7000-8000-000000000006";
    std::string uuid_b = "00000000-0000-7000-8000-000000000007";
    std::string target_a = rawstd::URI(location_a_uri, uuid_a).str();
    std::string target_b = rawstd::URI(location_b_uri, uuid_b).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec_a{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = target_create(*queue, target_a, spec_a);
    EXPECT_EQ(res, 0);

    RawstorObjectSpec spec_b{
        .size = 3ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    res = target_create(*queue, target_b, spec_b);
    EXPECT_EQ(res, 0);

    std::string location = location_a_uri.str() + "," + location_b_uri.str();

    RawstorLocationInfo info = {};
    res = location_info(*queue, location, &info);
    EXPECT_EQ(res, 0);
    // used takes the max across backends, not the sum.
    EXPECT_EQ(info.used, (uint64_t)(3ull << 20) + META_FILE_SIZE);

    RawstorLocationInfo info_a = {};
    res = location_info(*queue, location_a_uri.str(), &info_a);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(info_a.used, (uint64_t)(1ull << 20) + META_FILE_SIZE);

    RawstorLocationInfo info_b = {};
    res = location_info(*queue, location_b_uri.str(), &info_b);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(info_b.used, (uint64_t)(3ull << 20) + META_FILE_SIZE);

    // total is capped by the smallest backend.
    EXPECT_EQ(info.total, std::min(info_a.total, info_b.total));

    res = target_remove(*queue, target_a);
    EXPECT_EQ(res, 0);
    res = target_remove(*queue, target_b);
    EXPECT_EQ(res, 0);
}

TEST(OstLocationInfoTest, location_info) {
    rawstor::tests::Server server(8754, 256);

    rawstd::URI location_uri("ost://127.0.0.1:8754");
    std::string location = location_uri.str();

    RawstorLocationInfo sent_info{
        .used = 1ull << 20,
        .total = 1ull << 30,
    };

    {
        rawstor::tests::Session s(server);
        s.cmd_location_info(RAWSTOR_MAGIC, 0, sent_info);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorLocationInfo info = {};
    ssize_t res = location_info(*queue, location, &info);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(info.used, sent_info.used);
    EXPECT_EQ(info.total, sent_info.total);
}

// rawstor_location_info() runs on a Slot that is never open()ed, so _id
// stays unset for its whole lifetime: reconnecting after the first
// connection drops must not try to set_object() the replacement.
TEST(OstLocationInfoTest, reconnects_without_object) {
    rawstor::tests::Server server(8755, 256);

    rawstd::URI location_uri("ost://127.0.0.1:8755");
    std::string location = location_uri.str();

    RawstorLocationInfo sent_info{
        .used = 1ull << 20,
        .total = 1ull << 30,
    };

    {
        rawstor::tests::Session s(server);
        s.cmd_location_info_request();
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_location_info(RAWSTOR_MAGIC, 0, sent_info);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorLocationInfo info = {};
    ssize_t res = location_info(*queue, location, &info);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(info.used, sent_info.used);
    EXPECT_EQ(info.total, sent_info.total);
}

// Cancelling the queue ends an operation's retries at once: a cancelled
// backoff wait is not followed by another attempt.
TEST(OstLocationInfoTest, cancel_all_stops_retries) {
    ScopedOpts opts(10, 10000);

    // Drops the first connection after its INFO request and keeps
    // listening: the reconnect succeeds and the retry waits out its
    // backoff, then would wait forever for an answer.
    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(listen_fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof(addr);
    ASSERT_EQ(bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), addr_len), 0);
    ASSERT_EQ(
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &addr_len), 0
    );
    ASSERT_EQ(listen(listen_fd, 4), 0);
    // Every connection opens with a HANDSHAKE, which the peer accepts.
    auto handshake = [](int fd) {
        RawstorFrameHandshake request;
        if (recv(fd, &request, sizeof(request), MSG_WAITALL) !=
            static_cast<ssize_t>(sizeof(request))) {
            return;
        }
        struct {
            RawstorFrameResponse response;
            RawstorFrameHandshakePayload payload;
        } reply = {};
        reply.response.head.magic = RAWSTOR_MAGIC;
        reply.response.head.cmd = RAWSTOR_CMD_HANDSHAKE;
        reply.response.head.cid = request.head.cid;
        reply.response.body.res = sizeof(reply.payload);
        reply.payload.features = RAWSTOR_FEATURES_REQUIRED;
        ssize_t ignored = send(fd, &reply, sizeof(reply), MSG_NOSIGNAL);
        (void)ignored;
    };
    int second_fd = -1;
    std::thread peer([listen_fd, &handshake, &second_fd]() {
        int fd = accept(listen_fd, nullptr, nullptr);
        if (fd >= 0) {
            handshake(fd);
            RawstorFrameBasic request;
            ssize_t ignored = recv(fd, &request, sizeof(request), MSG_WAITALL);
            (void)ignored;
            ::close(fd);
        }
        second_fd = accept(listen_fd, nullptr, nullptr);
        if (second_fd >= 0) {
            handshake(second_fd);
        }
    });
    std::string location =
        "ost://127.0.0.1:" + std::to_string(ntohs(addr.sin_port));

    auto queue = rawio::Queue::create(8);
    struct Result {
        bool done = false;
        ssize_t value = 0;
    } result;
    RawstorLocationInfo info{};
    ASSERT_EQ(
        rawstor_location_info(
            queue.get(), location.c_str(), &info,
            [](ssize_t value, void* data) {
                auto* r = static_cast<Result*>(data);
                r->done = true;
                r->value = value;
                return 0;
            },
            &result
        ),
        0
    );
    // Run until the queue goes quiet: the retry is then parked on its
    // backoff wait, past the reconnect.
    bool parked = false;
    for (int i = 0; i < 100 && !parked && !result.done; ++i) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            parked = e.code().value() == ETIME;
        }
    }
    peer.join();
    ASSERT_TRUE(parked);
    ASSERT_FALSE(result.done);

    queue->cancel_all();
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!result.done && std::chrono::steady_clock::now() < until) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error&) {
        }
    }
    EXPECT_TRUE(result.done);
    EXPECT_EQ(result.value, -ECANCELED);
    if (second_fd >= 0) {
        ::close(second_fd);
    }
    ::close(listen_fd);
}

// A server that does not accept the required capabilities is refused: its
// frames would be laid out differently. The request is never sent.
TEST(OstLocationInfoTest, server_without_a_required_feature_is_refused) {
    ScopedOpts opts(2);

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(listen_fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof(addr);
    ASSERT_EQ(bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), addr_len), 0);
    ASSERT_EQ(
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &addr_len), 0
    );
    ASSERT_EQ(listen(listen_fd, 4), 0);
    std::atomic<bool> requested{false};
    std::thread peer([listen_fd, &requested]() {
        // Every attempt connects again; each is answered without the
        // required capabilities, and anything after the handshake noted.
        for (int fd; (fd = accept(listen_fd, nullptr, nullptr)) >= 0;) {
            RawstorFrameHandshake request;
            if (recv(fd, &request, sizeof(request), MSG_WAITALL) ==
                static_cast<ssize_t>(sizeof(request))) {
                struct {
                    RawstorFrameResponse response;
                    RawstorFrameHandshakePayload payload;
                } reply = {};
                reply.response.head.magic = RAWSTOR_MAGIC;
                reply.response.head.cmd = RAWSTOR_CMD_HANDSHAKE;
                reply.response.head.cid = request.head.cid;
                reply.response.body.res = sizeof(reply.payload);
                reply.payload.features =
                    RAWSTOR_FEATURES_SUPPORTED & ~RAWSTOR_FEATURES_REQUIRED;
                ssize_t ignored = send(fd, &reply, sizeof(reply), MSG_NOSIGNAL);
                (void)ignored;
                RawstorFrameBasic next;
                if (recv(fd, &next, sizeof(next), MSG_WAITALL) > 0) {
                    requested = true;
                }
            }
            ::close(fd);
        }
    });
    std::string location =
        "ost://127.0.0.1:" + std::to_string(ntohs(addr.sin_port));

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(8);
    RawstorLocationInfo info{};
    EXPECT_EQ(location_info(*queue, location, &info), -EPROTO);
    EXPECT_FALSE(requested);

    ::shutdown(listen_fd, SHUT_RDWR);
    ::close(listen_fd);
    peer.join();
}

TEST(MdsLocationInfoTest, location_info) {
    rawstor::tests::Server server(8760, 256);
    RawstorLocationInfo sent_info{.used = 1ull << 20, .total = 1ull << 30};
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_location_info(RAWSTOR_MAGIC, 1, sent_info);
    }
    auto queue = rawio::Queue::create(8);
    RawstorLocationInfo info{};
    EXPECT_EQ(location_info(*queue, "mds://127.0.0.1:8760", &info), 0);
    EXPECT_EQ(info.used, sent_info.used);
    EXPECT_EQ(info.total, sent_info.total);
}

// A reply length INFO can never have is rejected before it sizes the
// receive buffer.
TEST(MdsLocationInfoTest, oversized_reply_is_rejected_before_allocation) {
    ScopedOpts opts(1);
    rawstor::tests::Server server(8761, 256);
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_location_info_request();
        RawstorFrameResponse response{
            .head =
                {.magic = RAWSTOR_MAGIC,
                 .cmd = RAWSTOR_CMD_LOCATION_INFO,
                 .cid = 1},
            .body = {.hash = 0, .res = INT32_MAX},
        };
        server.write("oversized INFO >>>", &response, sizeof(response));
    }
    auto queue = rawio::Queue::create(8);
    RawstorLocationInfo info{123, 456};
    EXPECT_EQ(location_info(*queue, "mds://127.0.0.1:8761", &info), -EPROTO);
    EXPECT_EQ(info.used, 123u);
    EXPECT_EQ(info.total, 456u);
}

} // unnamed namespace
