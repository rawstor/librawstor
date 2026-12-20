#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>

#include <gtest/gtest.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

namespace {

rawstd::Task<void> transfer(rawio::Awaitable<size_t> aw, size_t* result) {
    try {
        *result = co_await aw;
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

rawstd::Task<void> closing(rawio::Awaitable<int> aw, int* result) {
    *result = co_await aw;
}

class FileTest : public testing::Test {
protected:
    std::string _path;
    int _fd = -1;

    void SetUp() override {
        char path[] = "/tmp/rawio_file.XXXXXX";
        _fd = mkstemp(path);
        ASSERT_GE(_fd, 0);
        _path = path;
    }

    void TearDown() override {
        if (_fd >= 0) {
            ::close(_fd);
        }
        ::unlink(_path.c_str());
    }
};

TEST_F(FileTest, concurrent_io_up_to_depth) {
    constexpr unsigned int depth = 64;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(depth);

    std::vector<std::vector<char>> in(depth);
    std::vector<std::vector<char>> out(depth);
    std::vector<size_t> written(depth, 0);
    std::vector<size_t> read(depth, 0);
    std::vector<rawstd::Task<void>> tasks;

    for (unsigned int i = 0; i < depth; ++i) {
        out[i].assign(4096, static_cast<char>('a' + i % 26));
        tasks.push_back(transfer(
            queue->pwrite(_fd, out[i].data(), out[i].size(), i * 4096, false),
            &written[i]
        ));
    }
    for (rawstd::Task<void>& task : tasks) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
    }

    tasks.clear();
    for (unsigned int i = 0; i < depth; ++i) {
        in[i].resize(4096);
        tasks.push_back(transfer(
            queue->pread(_fd, in[i].data(), in[i].size(), i * 4096), &read[i]
        ));
    }
    for (rawstd::Task<void>& task : tasks) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
    }

    for (unsigned int i = 0; i < depth; ++i) {
        EXPECT_EQ(written[i], (size_t)4096);
        EXPECT_EQ(read[i], (size_t)4096);
        EXPECT_EQ(in[i], out[i]);
    }
}

// Writes submitted before a close() of the same fd reach the file.
TEST_F(FileTest, close_after_pending_writes) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(32);

    std::vector<char> data(1u << 20, 'x');
    std::vector<size_t> written(8, 0);
    std::vector<rawstd::Task<void>> tasks;
    for (unsigned int i = 0; i < 8; ++i) {
        tasks.push_back(transfer(
            queue->pwrite(_fd, data.data(), data.size(), i << 20, false),
            &written[i]
        ));
    }
    int close_result = -1;
    rawstd::Task<void> close_task = closing(queue->close(_fd), &close_result);
    _fd = -1;

    while (!close_task.done()) {
        queue->wait_timeout(1000);
    }
    for (rawstd::Task<void>& task : tasks) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
    }

    EXPECT_EQ(close_result, 0);
    for (size_t n : written) {
        EXPECT_EQ(n, data.size());
    }
    struct stat st = {};
    ASSERT_EQ(::stat(_path.c_str(), &st), 0);
    EXPECT_EQ(st.st_size, static_cast<off_t>(8u << 20));
}

// Cancelling an fd with writes queued up resolves every one of them, and the
// fd stays usable.
TEST_F(FileTest, cancel_fd_with_writes_queued) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);

    std::vector<char> data(1u << 20, 'z');
    std::vector<size_t> written(64, 0);
    std::vector<rawstd::Task<void>> tasks;
    for (unsigned int i = 0; i < 64; ++i) {
        tasks.push_back(transfer(
            queue->pwrite(_fd, data.data(), data.size(), 0, false), &written[i]
        ));
    }
    try {
        queue->wait_timeout(0);
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ETIME);
    }
    queue->cancel(_fd);
    for (rawstd::Task<void>& task : tasks) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
    }

    size_t result = 0;
    rawstd::Task<void> after = transfer(
        queue->pwrite(_fd, data.data(), data.size(), 0, false), &result
    );
    while (!after.done()) {
        queue->wait_timeout(1000);
    }
    EXPECT_EQ(result, data.size());
}

// A queue destroyed with I/O in flight resolves all of it and leaves the
// buffers alone afterwards.
// A cancel() queued behind a write reaches it before it starts.
TEST_F(FileTest, cancel_right_after_write) {
    if (rawio::Queue::engine_name() == "uring") {
        GTEST_SKIP() << "io_uring starts a write as it is submitted";
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(8);
    auto run = [&queue](rawstd::Task<void>& task) {
        while (!task.done()) {
            queue->wait_timeout(1000);
        }
    };
    auto cancelling = [](rawio::Awaitable<void> aw) -> rawstd::Task<void> {
        co_await aw;
    };

    // Leaves the pool with a thread ready to take the next job.
    size_t warmed = 0;
    rawstd::Task<void> warm =
        transfer(queue->pwrite(_fd, "warm", 4, 0, true), &warmed);
    run(warm);
    ASSERT_EQ(ftruncate(_fd, 0), 0);

    // Repeated: a write already handed to that thread wins only sometimes.
    for (int i = 0; i < 200; ++i) {
        size_t result = 0;
        rawstd::Task<void> write =
            transfer(queue->pwrite(_fd, "data", 4, 0, false), &result);
        rawstd::Task<void> cancel = cancelling(queue->cancel(_fd));
        run(write);
        run(cancel);
        ASSERT_EQ(result, (size_t)0) << i;
    }

    struct stat st;
    ASSERT_EQ(fstat(_fd, &st), 0);
    EXPECT_EQ(st.st_size, 0);
}

TEST_F(FileTest, destroy_with_pending_io) {
    if (rawio::Queue::engine_name() == "uring") {
        GTEST_SKIP() << "the uring queue does not wait for operations the "
                        "kernel is already executing when it is destroyed";
    }

    std::vector<char> data(1u << 20, 'y');
    std::vector<size_t> written(16, 0);
    std::vector<rawstd::Task<void>> tasks;
    {
        std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
        for (unsigned int i = 0; i < 16; ++i) {
            tasks.push_back(transfer(
                queue->pwrite(_fd, data.data(), data.size(), i << 20, true),
                &written[i]
            ));
        }
        try {
            queue->wait_timeout(0);
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ETIME);
        }
    }
    for (rawstd::Task<void>& task : tasks) {
        EXPECT_TRUE(task.done());
    }
}

} // unnamed namespace
