#include "fixture.hpp"
#include "server.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/socket.h>

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <poll.h>
#include <unistd.h>

#include <chrono>
#include <filesystem>
#include <sstream>
#include <system_error>

#include <cerrno>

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

rawstd::Task<void> run_sendmsg_zc(
    rawio::Queue& q, int fd, const msghdr* msg,
    void (*on_release)(void*) noexcept, void* rel_ctx, size_t* out, int* err,
    bool* done
) {
    try {
        *out = co_await q.sendmsg_zc(
            fd, msg, RAWSTD_MSG_NOSIGNAL, on_release, rel_ctx
        );
    } catch (const std::system_error& e) {
        *err = e.code().value();
    }
    *done = true;
}

rawstd::Task<void> run_recv_exact(
    rawio::Queue& q, int fd, unsigned char* dst, size_t len, size_t* got,
    int* err, bool* done
) {
    try {
        while (*got < len) {
            size_t n = co_await q.recv(fd, dst + *got, len - *got, 0);
            if (n == 0) {
                break;
            }
            *got += n;
        }
    } catch (const std::system_error& e) {
        *err = e.code().value();
    }
    *done = true;
}

TEST(SendmsgZcTest, tcp_delivers_and_releases) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    if (!queue->supports_sendmsg_zc()) {
        GTEST_SKIP() << "sendmsg_zc not supported by backend/kernel";
    }

    int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(lfd, 0);
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof(addr);
    ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr*>(&addr), alen), 0);
    ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen), 0);
    ASSERT_EQ(::listen(lfd, 4), 0);

    int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(cfd, 0);
    ASSERT_EQ(
        ::connect(cfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0
    );
    int sfd = ::accept(lfd, nullptr, nullptr);
    ::close(lfd);
    ASSERT_GE(sfd, 0);

    std::vector<unsigned char> payload(65536);
    for (size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<unsigned char>((i * 31 + 7) & 0xff);
    }
    std::vector<unsigned char> received(payload.size(), 0);

    iovec send_iov{payload.data(), payload.size()};
    msghdr msg{};
    msg.msg_iov = &send_iov;
    msg.msg_iovlen = 1;

    int release_count = 0;
    auto on_release = [](void* ctx) noexcept { ++(*static_cast<int*>(ctx)); };

    size_t sent = 0;
    int send_err = 0;
    bool send_done = false;
    rawstd::Task<void> send_coro = run_sendmsg_zc(
        *queue, cfd, &msg, on_release, &release_count, &sent, &send_err,
        &send_done
    );

    size_t got = 0;
    int recv_err = 0;
    bool recv_done = false;
    rawstd::Task<void> recv_coro = run_recv_exact(
        *queue, sfd, received.data(), payload.size(), &got, &recv_err,
        &recv_done
    );

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while ((!send_done || !recv_done || release_count == 0) && send_err == 0 &&
           std::chrono::steady_clock::now() < deadline) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    if (!send_done) {
        queue->cancel(cfd);
    }
    if (!recv_done) {
        queue->cancel(sfd);
    }
    while (!send_done || !recv_done) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    queue.reset();

    EXPECT_EQ(send_err, 0);
    EXPECT_EQ(recv_err, 0);
    EXPECT_EQ(sent, payload.size());
    EXPECT_EQ(got, payload.size());
    EXPECT_EQ(release_count, 1);
    EXPECT_EQ(received, payload);

    ::close(cfd);
    ::close(sfd);
}

TEST(SendmsgZcTest, unix_socket_falls_back_and_releases) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    if (!queue->supports_sendmsg_zc()) {
        GTEST_SKIP() << "sendmsg_zc not supported by backend/kernel";
    }

    int sv[2] = {-1, -1};
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv), 0);

    std::vector<unsigned char> payload(32768, 0x5a);
    std::vector<unsigned char> received(payload.size(), 0);

    iovec send_iov{payload.data(), payload.size()};
    msghdr msg{};
    msg.msg_iov = &send_iov;
    msg.msg_iovlen = 1;

    int release_count = 0;
    auto on_release = [](void* ctx) noexcept { ++(*static_cast<int*>(ctx)); };

    size_t sent = 0;
    int send_err = 0;
    bool send_done = false;
    rawstd::Task<void> send_coro = run_sendmsg_zc(
        *queue, sv[0], &msg, on_release, &release_count, &sent, &send_err,
        &send_done
    );

    size_t got = 0;
    int recv_err = 0;
    bool recv_done = false;
    rawstd::Task<void> recv_coro = run_recv_exact(
        *queue, sv[1], received.data(), payload.size(), &got, &recv_err,
        &recv_done
    );

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while ((!send_done || !recv_done || release_count == 0) && send_err == 0 &&
           std::chrono::steady_clock::now() < deadline) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    if (!send_done) {
        queue->cancel(sv[0]);
    }
    if (!recv_done) {
        queue->cancel(sv[1]);
    }
    while (!send_done || !recv_done) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    queue.reset();

    EXPECT_EQ(send_err, 0);
    EXPECT_EQ(recv_err, 0);
    EXPECT_EQ(sent, payload.size());
    EXPECT_EQ(got, payload.size());
    EXPECT_EQ(release_count, 1);
    EXPECT_EQ(received, payload);

    ::close(sv[0]);
    ::close(sv[1]);
}

TEST(SendmsgZcTest, teardown_withholds_unconfirmed_release) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    if (!queue->supports_sendmsg_zc()) {
        GTEST_SKIP() << "sendmsg_zc not supported by backend/kernel";
    }

    int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(lfd, 0);
    int one = 1;
    ::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int small_rcvbuf = 4096;
    ::setsockopt(
        lfd, SOL_SOCKET, SO_RCVBUF, &small_rcvbuf, sizeof(small_rcvbuf)
    );
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t alen = sizeof(addr);
    ASSERT_EQ(::bind(lfd, reinterpret_cast<sockaddr*>(&addr), alen), 0);
    ASSERT_EQ(::getsockname(lfd, reinterpret_cast<sockaddr*>(&addr), &alen), 0);
    ASSERT_EQ(::listen(lfd, 4), 0);

    int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(cfd, 0);
    int big_sndbuf = 512 * 1024;
    ::setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &big_sndbuf, sizeof(big_sndbuf));
    ASSERT_EQ(
        ::connect(cfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)), 0
    );
    int sfd = ::accept(lfd, nullptr, nullptr);
    ::close(lfd);
    ASSERT_GE(sfd, 0);

    // Peer never reads: first fill sfd's small receive window with plain data
    // so the subsequent ZC send sits strictly behind a zero TCP receive window
    // in cfd's write queue, keeping its pages pinned (no IORING_CQE_F_NOTIF)
    // throughout queue teardown.
    std::vector<unsigned char> fill(64 * 1024, 0x11);
    ASSERT_GT(::send(cfd, fill.data(), fill.size(), RAWSTD_MSG_NOSIGNAL), 0);

    std::vector<unsigned char> payload(128 * 1024, 0x3c);
    iovec send_iov{payload.data(), payload.size()};
    msghdr msg{};
    msg.msg_iov = &send_iov;
    msg.msg_iovlen = 1;

    int release_count = 0;
    auto on_release = [](void* ctx) noexcept { ++(*static_cast<int*>(ctx)); };

    size_t sent = 0;
    int send_err = 0;
    bool send_done = false;
    rawstd::Task<void> send_coro = run_sendmsg_zc(
        *queue, cfd, &msg, on_release, &release_count, &sent, &send_err,
        &send_done
    );

    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!send_done && std::chrono::steady_clock::now() < deadline) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }

    ASSERT_TRUE(send_done);
    ASSERT_EQ(send_err, 0);
    ASSERT_GT(sent, 0u);
    if (release_count != 0) {
        queue.reset();
        ::close(cfd);
        ::close(sfd);
        GTEST_SKIP() << "kernel copied sendmsg_zc synchronously";
    }

    // Tear down the queue while the peer still has not read: the kernel cannot
    // acknowledge the queued ZC pages behind the closed receive window, so
    // teardown must withhold on_release rather than releasing pinned memory.
    queue.reset();
    EXPECT_EQ(release_count, 0);

    ::close(cfd);
    ::close(sfd);
}

} // unnamed namespace
