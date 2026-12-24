#include <rawrdma/client_session.hpp>
#include <rawrdma/server_session.hpp>
#include <rawstd/gpp.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <vector>

namespace {

class RdmaTest : public testing::Test {
protected:
    std::unique_ptr<rawio::Queue> queue;
    std::unique_ptr<rawrdma::Device> client_device;
    std::unique_ptr<rawrdma::Device> server_device;
    std::shared_ptr<rawrdma::ClientSession> client;
    std::shared_ptr<rawrdma::ServerSession> server;

    void SetUp() override {
        client_device = rawrdma::Device::open();
        server_device = rawrdma::Device::open();
        if (!client_device || !server_device) {
            GTEST_SKIP() << "No active RDMA device";
        }
        queue = rawio::Queue::create(128);
    }

    void connect(
        uint16_t credits, rawrdma::ServerSession::RequestHandler handler,
        std::function<void()> check_credentials = {}
    ) {
        client = std::make_shared<rawrdma::ClientSession>(
            *queue, std::move(client_device), std::move(check_credentials)
        );
        server = std::make_shared<rawrdma::ServerSession>(
            *queue, std::move(server_device), std::move(handler), nullptr,
            credits
        );
        client->connect(server->accept(client->local_params()));
    }

    void wait(auto done) {
        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!done() && std::chrono::steady_clock::now() < deadline) {
            try {
                queue->wait_timeout(10);
            } catch (const std::system_error& error) {
                if (error.code().value() != ETIME) {
                    throw;
                }
            }
        }
        if (!done()) {
            client->close(ETIMEDOUT);
            ADD_FAILURE() << "RDMA completion timed out";
        }
    }

    static int error_of(rawstd::Task<size_t>& op) {
        try {
            (void)op.get();
            return 0;
        } catch (const std::system_error& error) {
            return error.code().value();
        }
    }
};

TEST_F(RdmaTest, QueuedWritesReuseBuffersAfterBothCompletions) {
    constexpr size_t count = 2 * rawrdma::Qp::max_credits + 1;
    constexpr size_t block_size = 4096;
    unsigned int received = 0;
    connect(
        rawrdma::Qp::max_credits,
        [&](const RawstorFrameIO& req, void* data) -> rawstd::Task<size_t> {
            auto* bytes = static_cast<unsigned char*>(data);
            auto expected =
                static_cast<unsigned char>(req.payload.offset / block_size);
            EXPECT_TRUE(
                std::all_of(bytes, bytes + block_size, [expected](auto byte) {
                    return byte == expected;
                })
            );
            EXPECT_EQ(req.payload.flags, RAWSTOR_FLAG_SYNC);
            EXPECT_EQ(req.payload.epoch, 23u);
            ++received;
            co_return req.payload.len;
        }
    );

    std::vector<std::array<unsigned char, block_size>> data(count);
    std::vector<rawstd::Task<size_t>> writes;
    for (size_t i = 0; i < count; ++i) {
        data[i].fill(static_cast<unsigned char>(i));
        writes.push_back(client->pwrite(
            data[i].data(), block_size, i * block_size, true, 23, false
        ));
    }
    for (auto& write : writes) {
        wait([&] { return write.done(); });
        EXPECT_EQ(write.get(), block_size);
    }
    EXPECT_EQ(received, count);
}

TEST_F(RdmaTest, ShortReadsErrorsAndCreditReuse) {
    int result = 0;
    connect(
        1, [&](const RawstorFrameIO& req, void* data) -> rawstd::Task<size_t> {
            EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_READ);
            EXPECT_EQ(req.payload.epoch, 23u);
            if (result < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-result);
            }
            std::memset(data, 'x', result);
            co_return result;
        }
    );

    for (int count : {2, 0, -EIO, 4}) {
        result = count;
        std::array<char, 4> buf{};
        auto read = client->pread(buf.data(), buf.size(), 0, 23);
        wait([&] { return read.done(); });
        if (count < 0) {
            EXPECT_EQ(error_of(read), -count);
        } else {
            EXPECT_EQ(read.get(), static_cast<size_t>(count));
        }
        for (int i = 0; i < 4; ++i) {
            EXPECT_EQ(buf[i], i < count ? 'x' : 0);
        }
    }
}

TEST_F(RdmaTest, QueuedWriteRechecksCredentialsBeforeSend) {
    bool expired = false;
    unsigned int received = 0;
    connect(
        1,
        [&](const RawstorFrameIO& req, void*) -> rawstd::Task<size_t> {
            ++received;
            co_return req.payload.len;
        },
        [&] {
            if (expired) {
                RAWSTD_THROW_SYSTEM_ERROR(ECONNRESET);
            }
        }
    );

    std::array<char, 4096> buf{};
    auto first = client->pwrite(buf.data(), buf.size(), 0, false, 0, false);
    auto queued = client->pwrite(buf.data(), buf.size(), 4096, false, 0, false);
    expired = true;
    wait([&] { return first.done() && queued.done(); });

    EXPECT_EQ(first.get(), buf.size());
    EXPECT_EQ(error_of(queued), ECONNRESET);
    EXPECT_EQ(received, 1u);
}

TEST_F(RdmaTest, CloseCompletesActiveAndQueuedRequests) {
    rawstd::Gate held;
    held.begin();
    bool received = false;
    connect(1, [&](const RawstorFrameIO& req, void*) -> rawstd::Task<size_t> {
        received = true;
        co_await held.settle();
        co_return req.payload.len;
    });

    std::array<char, 4096> buf{};
    auto first = client->pwrite(buf.data(), buf.size(), 0, false, 0, false);
    auto queued = client->pwrite(buf.data(), buf.size(), 4096, false, 0, false);
    wait([&] { return received; });

    client->close(ECONNRESET);
    server->close(ECANCELED);
    held.end();
    EXPECT_TRUE(first.done());
    EXPECT_TRUE(queued.done());
    EXPECT_EQ(error_of(first), ECONNRESET);
    EXPECT_EQ(error_of(queued), ECONNRESET);
}

} // namespace
