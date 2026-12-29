#include "fixture.hpp"
#include "server.hpp"

#include <rawstd/gpp.hpp>

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <poll.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <sstream>
#include <system_error>
#include <thread>

#include <cerrno>
#include <cstring>

namespace {

class BasicsTest : public rawio::tests::QueueTest {
protected:
    BasicsTest() : rawio::tests::QueueTest(1) {}
};

TEST_F(BasicsTest, empty) {
    const char server_buf[] = "data";
    _server.write(server_buf, sizeof(server_buf));
    _server.wait();
    EXPECT_THROW(_queue->wait_timeout(0), std::system_error);

    // Submitted but never co_await-ed: fire-and-forget, exercises that an
    // Awaitable<T> whose completion has no attached handle is a safe
    // no-op (see Queue::_attach()/resolve_one_shot()'s null checks).
    _queue->poll(_fd, POLLIN);

    EXPECT_NO_THROW(_queue->wait_timeout(0));

    EXPECT_THROW(_queue->wait_timeout(0), std::system_error);
}

TEST_F(BasicsTest, pollin) {
    const char server_buf[] = "data";
    _server.write(server_buf, sizeof(server_buf));
    _server.wait();

    int result = 0;
    rawstd::Task<void> t =
        rawio::tests::await_into(_queue->poll(_fd, POLLIN), &result);
    _queue->wait_timeout(0);

    EXPECT_EQ(result, POLLIN);
}

TEST_F(BasicsTest, pollout) {
    int result = 0;
    rawstd::Task<void> t =
        rawio::tests::await_into(_queue->poll(_fd, POLLOUT), &result);
    _queue->wait_timeout(0);

    EXPECT_EQ(result, POLLOUT);
}

TEST_F(BasicsTest, accept) {
    rawio::tests::Socket client_socket;
    rawio::tests::Socket server_socket;

    client_socket.listen();

    sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    if (snprintf(
            addr.sun_path, sizeof(addr.sun_path), "%s",
            client_socket.name().data()
        ) < 0) {
        RAWSTD_THROW_ERRNO();
    }

    _server.connect(
        server_socket.fd(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)
    );
    _server.wait();

    int result = -1;
    rawstd::Task<void> t = rawio::tests::await_into(
        _queue->accept(client_socket.fd(), nullptr, nullptr), &result
    );

    EXPECT_NO_THROW(_queue->wait_timeout(0));
    EXPECT_GE(result, 0);
}

TEST_F(BasicsTest, read) {
    const char server_buf[] = "data";
    char client_buf[sizeof(server_buf)];

    _server.write(server_buf, sizeof(server_buf));
    _server.wait();

    size_t result = 0;
    rawstd::Task<void> t = rawio::tests::await_into(
        _queue->read(_fd, client_buf, sizeof(client_buf)), &result
    );
    _queue->wait_timeout(0);

    EXPECT_EQ(result, sizeof(client_buf));
    EXPECT_EQ(strcmp(client_buf, server_buf), 0);
}

TEST_F(BasicsTest, recv) {
    const char server_buf[] = "data";
    _server.write(server_buf, sizeof(server_buf));
    _server.wait();

    char client_buf[sizeof(server_buf)];
    size_t result = 0;
    rawstd::Task<void> t = rawio::tests::await_into(
        _queue->recv(_fd, client_buf, sizeof(client_buf), 0), &result
    );
    _queue->wait_timeout(0);

    EXPECT_EQ(result, sizeof(client_buf));
    EXPECT_EQ(strcmp(client_buf, server_buf), 0);
}

TEST_F(BasicsTest, write) {
    char client_buf[] = "data";
    size_t result = 0;
    rawstd::Task<void> t = rawio::tests::await_into(
        _queue->write(_fd, client_buf, sizeof(client_buf)), &result
    );
    _queue->wait_timeout(0);

    char server_buf[sizeof(client_buf)];
    _server.read(server_buf, sizeof(server_buf));
    _server.wait();

    EXPECT_EQ(result, sizeof(client_buf));
    EXPECT_EQ(strcmp(server_buf, client_buf), 0);
}

TEST_F(BasicsTest, submit) {
    // No-op when the submission queue is empty.
    EXPECT_NO_THROW(_queue->submit());

    char client_buf[] = "data";
    size_t result = 0;
    rawstd::Task<void> t = rawio::tests::await_into(
        _queue->write(_fd, client_buf, sizeof(client_buf)), &result
    );

    // Flushes the SQ without dispatching completions.
    EXPECT_NO_THROW(_queue->submit());
    EXPECT_EQ(result, (size_t)0);

    if (rawio::Queue::engine_name() == "uring") {
        // The kernel has already received the write SQE before wait().
        char server_buf[sizeof(client_buf)] = {};
        _server.read(server_buf, sizeof(server_buf));
        _server.wait();
        EXPECT_EQ(strcmp(server_buf, client_buf), 0);
        EXPECT_EQ(result, (size_t)0);
    }

    _queue->wait_timeout(0);
    EXPECT_EQ(result, sizeof(client_buf));

    if (rawio::Queue::engine_name() != "uring") {
        char server_buf[sizeof(client_buf)] = {};
        _server.read(server_buf, sizeof(server_buf));
        _server.wait();
        EXPECT_EQ(strcmp(server_buf, client_buf), 0);
    }
}

TEST_F(BasicsTest, submit_close) {
    int fds[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

    int result = -1;
    int error = 0;
    rawstd::Task<void> t =
        rawio::tests::await_into(_queue->close(fds[0]), &result, &error);

    EXPECT_NO_THROW(_queue->submit());
    // Only wait() delivers the outcome, however early the close() started.
    EXPECT_EQ(result, -1);

    // A pool worker may take a while to finish the close().
    std::chrono::steady_clock::time_point stop =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!t.done() && std::chrono::steady_clock::now() < stop) {
        try {
            _queue->wait_timeout(50);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    ASSERT_TRUE(t.done());
    EXPECT_EQ(result, 0);
    EXPECT_EQ(error, 0);
    // The peer sees the end of the stream. (The number of a closed fd may
    // already belong to something else, so it proves nothing.)
    char byte;
    EXPECT_EQ(read(fds[1], &byte, 1), 0);

    close(fds[1]);
}

TEST_F(BasicsTest, send) {
    char client_buf[] = "data";
    size_t result = 0;
    rawstd::Task<void> t = rawio::tests::await_into(
        _queue->send(_fd, client_buf, sizeof(client_buf), 0), &result
    );
    _queue->wait_timeout(0);

    char server_buf[sizeof(client_buf)];
    _server.read(server_buf, sizeof(server_buf));
    _server.wait();

    EXPECT_EQ(result, sizeof(client_buf));
    EXPECT_EQ(strcmp(server_buf, client_buf), 0);
}

// An operation on a negative fd (e.g. a connection already closed) fails
// with EBADF on every backend, instead of waiting for readiness that never
// comes.
TEST(BadFdTest, operations_fail_with_ebadf) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    char buf[] = "data";
    int send_error = 0;
    int read_error = 0;
    auto send_op = [&]() -> rawstd::Task<void> {
        try {
            co_await queue->send(-1, buf, sizeof(buf), 0);
        } catch (const std::system_error& e) {
            send_error = e.code().value();
        }
    };
    auto read_op = [&]() -> rawstd::Task<void> {
        try {
            co_await queue->read(-1, buf, sizeof(buf));
        } catch (const std::system_error& e) {
            read_error = e.code().value();
        }
    };
    rawstd::Task<void> send_task = send_op();
    rawstd::Task<void> read_task = read_op();
    for (int i = 0; i < 100 && !(send_task.done() && read_task.done()); ++i) {
        try {
            queue->wait_timeout(10);
        } catch (const std::system_error&) {
        }
    }
    ASSERT_TRUE(send_task.done());
    ASSERT_TRUE(read_task.done());
    EXPECT_EQ(send_error, EBADF);
    EXPECT_EQ(read_error, EBADF);
}

TEST(OpenCloseTest, basics) {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / "rawio_tests";
    std::ostringstream oss;
    std::filesystem::create_directory(path);
    oss << path.string() << "/open_close.test";
    std::string filename = oss.str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(1);

    int fd = -1;
    rawstd::Task<void> open_task = rawio::tests::await_into(
        queue->open(filename.c_str(), O_CREAT | O_WRONLY, S_IRUSR | S_IWUSR),
        &fd
    );
    EXPECT_EQ(fd, -1);
    queue->wait();
    EXPECT_GT(fd, 0);

    rawstd::Task<void> close_task =
        rawio::tests::await_into(queue->close(fd), &fd);
    EXPECT_GT(fd, 0);
    queue->wait();
    EXPECT_EQ(fd, 0);
}

TEST(FsyncTest, basics) {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / "rawio_tests";
    std::ostringstream oss;
    std::filesystem::create_directory(path);
    oss << path.string() << "/fsync.test";
    std::string filename = oss.str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(1);

    int fd = -1;
    rawstd::Task<void> open_task = rawio::tests::await_into(
        queue->open(filename.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR), &fd
    );
    queue->wait();
    ASSERT_GT(fd, 0);

    char buf[] = "data";
    size_t result = 0;
    rawstd::Task<void> pwrite_task = rawio::tests::await_into(
        queue->pwrite(fd, buf, sizeof(buf), 0, /*sync=*/true), &result
    );
    queue->wait();
    EXPECT_EQ(result, sizeof(buf));

    int fsync_result = -1;
    rawstd::Task<void> fsync_task = rawio::tests::await_into(
        queue->fsync(fd, /*datasync=*/true), &fsync_result
    );
    queue->wait();
    EXPECT_EQ(fsync_result, 0);

    // Fire-and-forget: nothing left in this test cares about close()'s
    // outcome.
    queue->close(fd);
    queue->wait();
}

TEST(StatTest, basics) {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / "rawio_tests";
    std::ostringstream oss;
    std::filesystem::create_directory(path);
    oss << path.string() << "/stat.test";
    std::string filename = oss.str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(1);

    int fd = -1;
    rawstd::Task<void> open_task = rawio::tests::await_into(
        queue->open(filename.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR), &fd
    );
    queue->wait();
    ASSERT_GT(fd, 0);

    char buf[] = "data";
    size_t pwrite_result = 0;
    rawstd::Task<void> pwrite_task = rawio::tests::await_into(
        queue->pwrite(fd, buf, sizeof(buf), 0, /*sync=*/true), &pwrite_result
    );
    queue->wait();
    ASSERT_EQ(pwrite_result, sizeof(buf));

    struct stat st = {};
    int stat_result = -1;
    rawstd::Task<void> stat_task = rawio::tests::await_into(
        queue->stat(filename.c_str(), &st), &stat_result
    );
    queue->wait();
    EXPECT_EQ(stat_result, 0);
    EXPECT_EQ(st.st_size, static_cast<off_t>(sizeof(buf)));

    // Fire-and-forget: nothing left in this test cares about close()'s
    // outcome.
    queue->close(fd);
    queue->wait();
}

TEST(UnlinkTest, basics) {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / "rawio_tests";
    std::ostringstream oss;
    std::filesystem::create_directory(path);
    oss << path.string() << "/unlink.test";
    std::string filename = oss.str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(1);

    int fd = -1;
    rawstd::Task<void> open_task = rawio::tests::await_into(
        queue->open(filename.c_str(), O_CREAT | O_RDWR, S_IRUSR | S_IWUSR), &fd
    );
    queue->wait();
    ASSERT_GT(fd, 0);

    // Fire-and-forget: unlink() removing a still-open file is ordinary
    // POSIX semantics (the fd stays valid until closed), so close()'s own
    // outcome doesn't matter to this test either way.
    queue->close(fd);
    queue->wait();

    ASSERT_TRUE(std::filesystem::exists(filename));

    int unlink_result = -1;
    rawstd::Task<void> unlink_task = rawio::tests::await_into(
        queue->unlink(filename.c_str()), &unlink_result
    );
    queue->wait();
    EXPECT_EQ(unlink_result, 0);
    EXPECT_FALSE(std::filesystem::exists(filename));
}

TEST(UnlinkTest, enoent) {
    std::filesystem::path path =
        std::filesystem::temp_directory_path() / "rawio_tests";
    std::filesystem::create_directory(path);
    std::string filename = (path / "unlink-missing.test").string();
    ASSERT_FALSE(std::filesystem::exists(filename));

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(1);

    int unlink_result = 0;
    int error = 0;
    rawstd::Task<void> unlink_task = rawio::tests::await_into(
        queue->unlink(filename.c_str()), &unlink_result, &error
    );
    queue->wait();
    EXPECT_EQ(error, ENOENT);
}

TEST(ConnectTest, basics) {
    rawio::tests::Server server;

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(1);

    rawio::tests::Socket socket;

    sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    if (snprintf(
            addr.sun_path, sizeof(addr.sun_path), "%s",
            server.socket().name().c_str()
        ) < 0) {
        RAWSTD_THROW_ERRNO();
    }

    int result = -1;
    rawstd::Task<void> t = rawio::tests::await_into(
        queue->connect(
            socket.fd(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)
        ),
        &result
    );

    EXPECT_NO_THROW(queue->wait_timeout(0));
    EXPECT_GE(result, 0);
}

TEST(QueueHandoffTest, create_run_on_worker_destroy_on_creator) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);

    int pipefd[2] = {-1, -1};
    ASSERT_EQ(::pipe(pipefd), 0);

    int worker_err = 0;
    size_t written = 0;
    size_t read_bytes = 0;
    char out_buf[4] = {'o', 'k', '!', '\0'};
    char in_buf[4] = {};

    std::thread worker([&]() {
        try {
            rawstd::Task<void> wt = rawio::tests::await_into(
                queue->write(pipefd[1], out_buf, sizeof(out_buf)), &written
            );
            rawstd::Task<void> rt = rawio::tests::await_into(
                queue->read(pipefd[0], in_buf, sizeof(in_buf)), &read_bytes
            );
            while (written == 0 || read_bytes == 0) {
                queue->wait();
            }
        } catch (const std::system_error& e) {
            worker_err = e.code().value();
        } catch (...) {
            worker_err = EIO;
        }
    });
    worker.join();

    EXPECT_EQ(worker_err, 0);
    EXPECT_EQ(written, sizeof(out_buf));
    EXPECT_EQ(read_bytes, sizeof(in_buf));
    EXPECT_EQ(std::memcmp(out_buf, in_buf, sizeof(out_buf)), 0);

    // Destroy queue on the creating thread after the worker drove it.
    queue.reset();
    ::close(pipefd[0]);
    ::close(pipefd[1]);
}

} // unnamed namespace
