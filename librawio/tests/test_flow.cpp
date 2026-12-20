#include "fixture.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/stream.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/iovec.h>

#include <gtest/gtest.h>

#include <sys/socket.h>

#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <system_error>
#include <vector>

namespace {

class FlowTest : public rawio::tests::QueueTest {
protected:
    FlowTest() : rawio::tests::QueueTest(8) {}

    template <typename T>
    bool _drive(rawstd::Task<T>& task, int rounds) {
        for (int i = 0; i < rounds && !task.done(); ++i) {
            try {
                _queue->wait_timeout(10);
            } catch (const std::system_error& e) {
                if (e.code().value() != ETIME) {
                    throw;
                }
            }
        }
        return task.done();
    }

    void _drain() {
        for (int i = 0; i < 5; ++i) {
            try {
                _queue->wait_timeout(0);
            } catch (const std::system_error& e) {
                if (e.code().value() != ETIME &&
                    e.code().value() != ECANCELED) {
                    throw;
                }
            }
        }
    }
};

// A buffer of the ring is not reused while an item points into it.
TEST_F(FlowTest, recv_holds_back_while_items_are_held) {
    _server.write("0123456789abcdef", 16);
    _server.wait();

    rawio::RecvStream stream = _queue->recv_multishot(_fd, 4, 2, 4, 0);
    rawstd::Task<rawio::RecvStream::Item> first =
        rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(8));
    ASSERT_TRUE(_drive(first, 100));
    rawstd::Task<rawio::RecvStream::Item> second;
    {
        rawio::RecvStream::Item held = first.get();
        ASSERT_EQ(held.size(), (size_t)8);

        second = rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4));
        EXPECT_FALSE(_drive(second, 5));
    }
    ASSERT_TRUE(_drive(second, 100));
    EXPECT_EQ(second.get().size(), (size_t)4);
}

// A message gets a buffer of its own: none is cut to fit behind another one.
TEST_F(FlowTest, recv_multishot_keeps_datagrams_whole) {
    int fds[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds), 0);
    ASSERT_EQ(send(fds[1], "abc", 3, 0), 3);
    ASSERT_EQ(send(fds[1], "def", 3, 0), 3);

    {
        rawio::RecvStream stream = _queue->recv_multishot(fds[0], 4, 4, 4, 0);
        rawstd::Task<rawio::RecvStream::Item> item =
            rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(6));
        ASSERT_TRUE(_drive(item, 100));
        EXPECT_EQ(item.get().size(), (size_t)6);
    }
    _drain();

    close(fds[0]);
    close(fds[1]);
}

TEST_F(FlowTest, recv_multishot_truncated_datagram) {
    if (rawio::Queue::engine_name() == "uring") {
        GTEST_SKIP() << "the uring queue reports what the kernel does";
    }

    int fds[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM, 0, fds), 0);
    ASSERT_EQ(send(fds[1], "01234567", 8, 0), 8);

    {
        rawio::RecvStream stream =
            _queue->recv_multishot(fds[0], 4, 4, 4, MSG_TRUNC);
        rawstd::Task<rawio::RecvStream::Item> first =
            rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4));
        ASSERT_TRUE(_drive(first, 100));
        EXPECT_EQ(first.get().size(), (size_t)4);

        // Nothing of the cut message is left behind.
        ASSERT_EQ(send(fds[1], "xy", 2, 0), 2);
        rawstd::Task<rawio::RecvStream::Item> second =
            rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(2));
        ASSERT_TRUE(_drive(second, 100));
        rawio::RecvStream::Item item = second.get();
        ASSERT_EQ(item.size(), (size_t)2);
        char out[2] = {};
        rawstd_iovec_to_buf(item.iov(), item.niov(), 0, out, sizeof(out));
        EXPECT_EQ(memcmp(out, "xy", 2), 0);
    }
    _drain();

    close(fds[0]);
    close(fds[1]);
}

// write() to a socket that takes it in parts completes with all of it.
TEST_F(FlowTest, write_completes_whole) {
    if (rawio::Queue::engine_name() == "uring") {
        GTEST_SKIP() << "the uring queue completes a write as the kernel does";
    }

    int fds[2];
    ASSERT_EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
    rawio::Queue::setup_fd(fds[0]);
    rawio::Queue::setup_fd(fds[1]);

    std::vector<char> out(64u << 20, 'w');
    std::vector<char> in(1u << 20);
    size_t result = 0;
    int error = 0;
    rawstd::Task<void> write = rawio::tests::await_into(
        _queue->write(fds[0], out.data(), out.size()), &result, &error
    );
    size_t received = 0;
    while (received < out.size()) {
        rawstd::Task<size_t> read = rawio::tests::wrap<size_t>(
            _queue->read(fds[1], in.data(), in.size())
        );
        ASSERT_TRUE(_drive(read, 100));
        received += read.get();
    }
    ASSERT_TRUE(_drive(write, 100));
    EXPECT_EQ(error, 0);
    EXPECT_EQ(result, out.size());

    close(fds[0]);
    close(fds[1]);
}

} // unnamed namespace
