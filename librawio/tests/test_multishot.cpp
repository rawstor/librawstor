#include "fixture.hpp"
#include "server.hpp"

#include <rawio/stream.hpp>
#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/socket.h>

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <sys/un.h>

#include <poll.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

namespace {

class MultishotVectorItem {
private:
    std::vector<char> _data;
    const size_t _result;
    const int _error;

public:
    MultishotVectorItem(
        const iovec* iov, unsigned int niov, size_t result, int error
    ) :
        _data(result),
        _result(result),
        _error(error) {
        if (result > 0) {
            rawstd_iovec_to_buf(iov, niov, 0, _data.data(), result);
        }
    }

    const char* data() const noexcept { return _data.data(); }
    size_t result() const noexcept { return _result; }
    int error() const noexcept { return _error; }
};

// Pulls exactly one item from `stream` and appends it to `items` -- a
// terminal error becomes a zero-result item carrying that error.
void pull(
    rawio::Queue& q, rawio::RecvStream& stream, size_t want,
    std::vector<MultishotVectorItem>& items
) {
    try {
        rawio::RecvStream::Item item = rawio::tests::run(
            q, rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(want))
        );
        items.emplace_back(item.iov(), item.niov(), item.size(), 0);
    } catch (const std::system_error& e) {
        items.emplace_back(nullptr, 0, 0, e.code().value());
    }
}

class MultishotTest : public rawio::tests::QueueTest {
protected:
    MultishotTest() : rawio::tests::QueueTest(1) {}
};

class MultishotBurstTest : public rawio::tests::QueueTest {
protected:
    // A generously-sized queue: this test's whole point is to pile up a
    // burst of writes before they can be drained, and MultishotTest's
    // depth (sized for the other, low-volume multishot tests) is nowhere
    // near big enough not to overflow under that load.
    MultishotBurstTest() : rawio::tests::QueueTest(512) {}
};

TEST_F(MultishotTest, poll) {
    const char server_buf[] = "data";
    _server.write(server_buf, sizeof(server_buf));
    _server.wait();

    rawio::PollStream stream = _queue->poll_multishot(_fd, POLLIN);

    int result =
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
    EXPECT_EQ(result, POLLIN);

    _server.write(server_buf, sizeof(server_buf));
    _server.wait();

    result = rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
    EXPECT_EQ(result, POLLIN);

    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    try {
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
        FAIL() << "expected ECANCELED";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

// Regression test for a same-batch duplicate poll_multishot wakeup landing
// on a coalescing resource (a pipe): a burst of writes before the
// registration gets a chance to drain any of them can make the backend
// observe "readable" more than once for writes that a single drain
// already accounts for in full. A caller that -- like libvhost-user's
// vu_kick_cb() -- treats every wakeup as carrying data to read would see
// a torn, empty read (EAGAIN) on the redundant one.
TEST_F(MultishotBurstTest, poll_pipe_burst_no_torn_read) {
    static constexpr unsigned int total_writes = 64;

    int fds[2];
    ASSERT_EQ(::pipe(fds), 0);
    int read_fd = fds[0];
    int write_fd = fds[1];
    ASSERT_EQ(rawstd_socket_set_nonblock(read_fd), 0);

    bool torn_read = false;
    unsigned int total_reads = 0;

    rawio::PollStream stream = _queue->poll_multishot(read_fd, POLLIN);
    rawio::Event* event = stream.event();

    // poll_multishot() only prepares the SQE locally; it isn't actually
    // submitted to the kernel until the next wait()/wait_timeout() call.
    // Force that submission now, while the pipe is still empty, so the
    // registration is live and armed in the kernel *before* any of the
    // writes below happen -- otherwise every write would land before the
    // poll request even exists and there would be nothing to race.
    EXPECT_NO_THROW(_wait_all());

    // Pile up every write *before* the registration gets a chance to
    // drain any of them. That's deliberate and deterministic (no racing
    // against a second thread's scheduling): each write() wakes the poll
    // waitqueue regardless of whether anything drained the previous one,
    // so by the time we drain below, the kernel has as many "became
    // readable" wakeups queued up for this one registration as it's
    // going to get from this burst -- exactly the condition a bursty
    // real kicker produces, just guaranteed instead of hoped for.
    for (unsigned int i = 0; i < total_writes; ++i) {
        char one = 1;
        ASSERT_EQ(::write(write_fd, &one, sizeof(one)), (ssize_t)sizeof(one));
    }

    // Unlike the _wait_all() calls above and below, next() here can't be
    // non-blocking: right after the burst there is no guarantee the
    // kernel has already posted every completion it owes us, and a 0ms
    // timeout racing that would just be a coin flip. Use a real timeout
    // and keep going until every write is accounted for.
    for (unsigned int i = 0;
         i < total_writes + 10 && total_reads < total_writes && !torn_read;
         ++i) {
        int result = 0;
        try {
            result = rawio::tests::run(
                *_queue, rawio::tests::wrap<int>(stream.next())
            );
        } catch (const std::system_error& e) {
            ASSERT_EQ(e.code().value(), ETIME);
            continue;
        }
        if (result != POLLIN) {
            continue;
        }
        char buf[total_writes];
        ssize_t n = ::read(read_fd, buf, sizeof(buf));
        if (n == -1) {
            // This is exactly the failure mode the fix prevents: being
            // told "readable" for a wakeup that a prior, same-batch
            // delivery already fully drained.
            torn_read = true;
            break;
        }
        total_reads += n;
    }

    EXPECT_FALSE(torn_read);
    EXPECT_EQ(total_reads, total_writes);

    _queue->cancel(event);
    EXPECT_NO_THROW(_wait_all());

    ::close(read_fd);
    ::close(write_fd);
}

TEST_F(MultishotTest, accept) {
    rawio::tests::Socket client_socket;
    rawio::tests::Socket server_socket1;
    rawio::tests::Socket server_socket2;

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
        server_socket1.fd(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)
    );
    _server.wait();

    rawio::AcceptStream stream = _queue->accept_multishot(client_socket.fd());

    int result =
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
    EXPECT_GT(result, 0);

    _server.connect(
        server_socket2.fd(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)
    );
    _server.wait();

    result = rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
    EXPECT_GT(result, 0);

    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    try {
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
        FAIL() << "expected ECANCELED";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

TEST_F(MultishotTest, timeout) {
    rawio::TimeoutStream stream = _queue->timeout_multishot(10'000);

    EXPECT_NO_THROW(
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()))
    );
    EXPECT_NO_THROW(
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()))
    );

    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    try {
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
        FAIL() << "expected ECANCELED";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

TEST_F(MultishotTest, recv) {
    const char server_buf[] = "dat1dat2";
    _server.write(server_buf, sizeof(server_buf) - 1);
    _server.wait();

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 4, 4, 4, 0);

    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);

    EXPECT_EQ(items.size(), (size_t)2);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)4);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "dat1", 4), 0);
    }
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)4);
        EXPECT_EQ(items[1].error(), 0);
        EXPECT_EQ(strncmp(items[1].data(), "dat2", 4), 0);
    }

    {
        const char server_buf[] = "dat3dat4";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);

    EXPECT_EQ(items.size(), (size_t)4);
    if (items.size() >= 3) {
        EXPECT_EQ(items[2].result(), (size_t)4);
        EXPECT_EQ(items[2].error(), 0);
        EXPECT_EQ(strncmp(items[2].data(), "dat3", 4), 0);
    }
    if (items.size() >= 4) {
        EXPECT_EQ(items[3].result(), (size_t)4);
        EXPECT_EQ(items[3].error(), 0);
        EXPECT_EQ(strncmp(items[3].data(), "dat4", 4), 0);
    }

    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)5);
    if (items.size() >= 5) {
        EXPECT_EQ(items[4].result(), (size_t)0);
        EXPECT_EQ(items[4].error(), ECANCELED);
    }
}

// What is wanted does not fit the ring: nothing could ever free a buffer,
// so after what the ring holds the stream ends with ENOBUFS.
TEST_F(MultishotTest, recv_larger_than_ring) {
    {
        const char server_buf[] = "dat1dat2dat3dat4dat5";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 2, 4, 0);

    pull(*_queue, stream, 20, items);
    pull(*_queue, stream, 20, items);

    ASSERT_EQ(items.size(), (size_t)2);
    EXPECT_EQ(items[0].error(), 0);
    EXPECT_EQ(items[0].result(), (size_t)16);
    EXPECT_EQ(strncmp(items[0].data(), "dat1dat2dat3dat4", 16), 0);
    EXPECT_EQ(items[1].result(), (size_t)0);
    EXPECT_EQ(items[1].error(), ENOBUFS);

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

// next_some() returns whatever arrived (up to max_bytes) and frees ring slots
// immediately, so a payload larger than the entire ring drains without ENOBUFS.
TEST_F(MultishotTest, recv_next_some_drains_beyond_ring) {
    const std::string expected = "0123456789abcdefghij";
    _server.write(expected.data(), expected.size());
    _server.wait();

    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 2, 4, 0);

    std::string got;
    auto drain = [&]() -> rawstd::Task<void> {
        while (got.size() < expected.size()) {
            rawio::RecvStream::Item item =
                co_await stream.next_some(expected.size() - got.size());
            EXPECT_GT(item.size(), (size_t)0);
            size_t prev = got.size();
            got.resize(prev + item.size());
            rawstd_iovec_to_buf(
                item.iov(), item.niov(), 0, got.data() + prev, item.size()
            );
        }
    };
    rawstd::Task<void> task = drain();
    while (!task.done()) {
        _queue->wait_timeout(100);
    }
    EXPECT_NO_THROW(task.get());
    EXPECT_EQ(got, expected);

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

TEST_F(MultishotTest, recv_partial) {
    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 4, 4, 3, 0);

    {
        const char server_buf[] = "1234";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    pull(*_queue, stream, 3, items);
    EXPECT_EQ(items.size(), (size_t)1);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)3);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "123", 3), 0);
    }

    {
        const char server_buf[] = "5678";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    pull(*_queue, stream, 3, items);
    EXPECT_EQ(items.size(), (size_t)2);
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)3);
        EXPECT_EQ(items[1].error(), 0);
        EXPECT_EQ(strncmp(items[1].data(), "456", 3), 0);
    }

    {
        const char server_buf[] = "90123";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    pull(*_queue, stream, 3, items);
    pull(*_queue, stream, 3, items);
    EXPECT_EQ(items.size(), (size_t)4);
    if (items.size() >= 3) {
        EXPECT_EQ(items[2].result(), (size_t)3);
        EXPECT_EQ(items[2].error(), 0);
        EXPECT_EQ(strncmp(items[2].data(), "789", 3), 0);
    }
    if (items.size() >= 4) {
        EXPECT_EQ(items[3].result(), (size_t)3);
        EXPECT_EQ(items[3].error(), 0);
        EXPECT_EQ(strncmp(items[3].data(), "012", 3), 0);
    }

    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    // The trailing data ("3") and the terminal ECANCELED arrive as two
    // separate pulls: the last byte on one next() and the terminal error
    // on the following one (see RecvStream::Next's doc comment).
    pull(*_queue, stream, 3, items);
    pull(*_queue, stream, 3, items);
    EXPECT_EQ(items.size(), (size_t)6);
    if (items.size() >= 5) {
        EXPECT_EQ(items[4].result(), (size_t)1);
        EXPECT_EQ(items[4].error(), 0);
        EXPECT_EQ(strncmp(items[4].data(), "3", 1), 0);
    }
    if (items.size() >= 6) {
        EXPECT_EQ(items[5].result(), (size_t)0);
        EXPECT_EQ(items[5].error(), ECANCELED);
    }
}

TEST_F(MultishotTest, recv_fill_buf) {
    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 4, 4, 4, 0);

    {
        const char server_buf[] = "123";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    // Nobody's pulling yet: in a pull model there is nothing to assert
    // here beyond "the registration accepts the data without anyone
    // consuming it" -- delivery only ever happens in response to a
    // next() call, so under-full data can never be delivered eagerly.
    EXPECT_NO_THROW(_wait_all());
    EXPECT_EQ(items.size(), (size_t)0);

    {
        const char server_buf[] = "456";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }
    EXPECT_NO_THROW(_wait_all());

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)1);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)4);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "1234", 3), 0);
    }

    {
        const char server_buf[] = "789";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }
    EXPECT_NO_THROW(_wait_all());

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)2);
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)4);
        EXPECT_EQ(items[1].error(), 0);
        EXPECT_EQ(strncmp(items[1].data(), "5678", 3), 0);
    }

    {
        const char server_buf[] = "012";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }
    EXPECT_NO_THROW(_wait_all());

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)3);
    if (items.size() >= 3) {
        EXPECT_EQ(items[2].result(), (size_t)4);
        EXPECT_EQ(items[2].error(), 0);
        EXPECT_EQ(strncmp(items[2].data(), "9012", 3), 0);
    }

    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)4);
    if (items.size() >= 4) {
        EXPECT_EQ(items[3].result(), (size_t)0);
        EXPECT_EQ(items[3].error(), ECANCELED);
    }
}

TEST_F(MultishotTest, stop_iteration) {
    {
        const char server_buf[] = "dat1dat2dat3";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)1);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)4);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "dat1", 4), 0);
    }

    // Not calling next() again until more data is wanted is how the pull
    // model pauses a registration.
    rawio::Event* event = stream.event();
    EXPECT_NO_THROW(_queue->cancel(event));

    pull(*_queue, stream, 0, items);
    EXPECT_EQ(items.size(), (size_t)2);
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)0);
        EXPECT_EQ(items[1].error(), ECANCELED);
    }
}

TEST_F(MultishotTest, stop_iteration_overflow) {
    {
        const char server_buf[] = "dat1dat2dat3";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);

    pull(*_queue, stream, 4, items);
    EXPECT_EQ(items.size(), (size_t)1);

    {
        const char server_buf[] = "dat4dat5dat6dat7dat8dat9";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    // The stream is paused (nothing pulled) while the kernel runs the
    // provided-buffer pool dry: what did not fit waits in the socket and
    // comes out as the pulls go on.
    for (int i = 0; i < 8; ++i) {
        pull(*_queue, stream, 4, items);
    }

    std::string received;
    for (const MultishotVectorItem& item : items) {
        ASSERT_EQ(item.error(), 0);
        received.append(item.data(), item.result());
    }
    EXPECT_EQ(received, "dat1dat2dat3dat4dat5dat6dat7dat8dat9");

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

// A stream that waits for buffers (no registration is armed) still ends when
// it is cancelled, for the consumer that waits on it as well.
TEST_F(MultishotTest, recv_cancel_while_waiting_for_buffers) {
    if (rawio::Queue::engine_name() != "uring") {
        GTEST_SKIP() << "only io_uring has a registration that waits for "
                        "buffers";
    }

    const char server_buf[] = "dat1dat2dat3dat4dat5dat6";
    _server.write(server_buf, sizeof(server_buf) - 1);
    _server.wait();

    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 2, 4, 0);
    rawio::RecvStream::Canceller canceller = stream.canceller();

    // Holds the whole ring while the kernel finds no free buffer.
    rawio::RecvStream::Item first = rawio::tests::run(
        *_queue, rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(16))
    );
    ASSERT_EQ(first.size(), (size_t)16);

    rawstd::Task<rawio::RecvStream::Item> t =
        rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4));
    canceller.cancel();
    for (int n = 0; n < 100 && !t.done(); ++n) {
        try {
            _queue->wait_timeout(10);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    ASSERT_TRUE(t.done()) << "cancel did not end the stream";
    try {
        t.get();
        FAIL() << "expected ECANCELED";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

TEST_F(MultishotTest, recv_close_partial) {
    {
        const char server_buf[] = "dat1dat2dat";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.close();
        _server.wait();
    }

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);

    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);
    // The trailing "dat" and the terminal EPIPE arrive as two separate
    // pulls: the trailing data on one next() and the terminal error on
    // the following one (see RecvStream::Next's doc comment).
    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);

    EXPECT_EQ(items.size(), (size_t)4);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)4);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "dat1", 4), 0);
    }
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)4);
        EXPECT_EQ(items[1].error(), 0);
        EXPECT_EQ(strncmp(items[1].data(), "dat2", 4), 0);
    }
    if (items.size() >= 3) {
        EXPECT_EQ(items[2].result(), (size_t)3);
        EXPECT_EQ(items[2].error(), 0);
        EXPECT_EQ(strncmp(items[2].data(), "dat", 3), 0);
    }
    if (items.size() >= 4) {
        EXPECT_EQ(items[3].result(), (size_t)0);
        EXPECT_EQ(items[3].error(), EPIPE);
    }

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

TEST_F(MultishotTest, recv_close_full) {
    {
        const char server_buf[] = "dat1dat2dat3";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.close();
        _server.wait();
    }

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);

    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);
    pull(*_queue, stream, 4, items);

    EXPECT_EQ(items.size(), (size_t)4);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)4);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "dat1", 4), 0);
    }
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)4);
        EXPECT_EQ(items[1].error(), 0);
        EXPECT_EQ(strncmp(items[1].data(), "dat2", 4), 0);
    }
    if (items.size() >= 3) {
        EXPECT_EQ(items[2].result(), (size_t)4);
        EXPECT_EQ(items[2].error(), 0);
        EXPECT_EQ(strncmp(items[2].data(), "dat3", 4), 0);
    }
    if (items.size() >= 4) {
        EXPECT_EQ(items[3].result(), (size_t)0);
        EXPECT_EQ(items[3].error(), EPIPE);
    }

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

TEST_F(MultishotTest, recv_cancel_in_cb) {
    {
        const char server_buf[] = "dat1";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    std::vector<MultishotVectorItem> items;
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);

    try {
        rawio::RecvStream::Item item = rawio::tests::run(
            *_queue, rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4))
        );
        EXPECT_NO_THROW(_queue->cancel(stream.event()));
        items.emplace_back(item.iov(), item.niov(), item.size(), 0);
    } catch (const std::system_error& e) {
        items.emplace_back(nullptr, 0, 0, e.code().value());
    }

    pull(*_queue, stream, 4, items);

    EXPECT_EQ(items.size(), (size_t)2);
    if (items.size() >= 1) {
        EXPECT_EQ(items[0].result(), (size_t)4);
        EXPECT_EQ(items[0].error(), 0);
        EXPECT_EQ(strncmp(items[0].data(), "dat1", 4), 0);
    }
    if (items.size() >= 2) {
        EXPECT_EQ(items[1].result(), (size_t)0);
        EXPECT_EQ(items[1].error(), ECANCELED);
    }

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

// cancel() ends a stream that is waiting for data, with ECANCELED, from where
// the RecvStream itself is not at hand.
TEST_F(MultishotTest, recv_canceller_ends_pending_next) {
    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);
    rawio::RecvStream::Canceller canceller = stream.canceller();

    rawstd::Task<rawio::RecvStream::Item> next =
        rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4));
    EXPECT_FALSE(next.done());
    canceller.cancel();

    try {
        rawio::tests::run(*_queue, std::move(next));
        FAIL() << "expected ECANCELED";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

// What arrived before the cancellation is delivered first, like it is after
// Queue::cancel().
TEST_F(MultishotTest, recv_cancel_delivers_what_arrived) {
    {
        const char server_buf[] = "dat1";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.wait();
    }

    rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);
    rawio::RecvStream::Item item = rawio::tests::run(
        *_queue, rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4))
    );
    EXPECT_EQ(item.size(), (size_t)4);

    stream.cancel();
    try {
        rawio::tests::run(
            *_queue, rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4))
        );
        FAIL() << "expected ECANCELED";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECANCELED);
    }
}

// A canceller outlives its stream: after the stream ended on its own, and
// after it was destroyed, cancel() does nothing.
TEST_F(MultishotTest, recv_canceller_after_the_stream_is_over) {
    {
        const char server_buf[] = "dat1";
        _server.write(server_buf, sizeof(server_buf) - 1);
        _server.close();
        _server.wait();
    }

    rawio::RecvStream::Canceller canceller;
    {
        rawio::RecvStream stream = _queue->recv_multishot(_fd, 8, 4, 4, 0);
        canceller = stream.canceller();

        rawio::tests::run(
            *_queue, rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4))
        );
        try {
            rawio::tests::run(
                *_queue,
                rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4))
            );
            FAIL() << "expected EPIPE";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EPIPE);
        }
        // Ended on its own.
        EXPECT_NO_THROW(canceller.cancel());
    }
    // Destroyed.
    EXPECT_NO_THROW(canceller.cancel());
}

// io_uring ends a multishot recv on its own when a completion can't be
// posted (e.g. the completion ring is full): the last completion still
// carries data but no IORING_CQE_F_MORE. The stream must deliver what
// arrived and go on with a new registration -- not wait for data a dead
// registration will never deliver.
TEST_F(MultishotTest, recv_ended_by_kernel_is_submitted_again) {
    if (rawio::Queue::engine_name() != "uring") {
        GTEST_SKIP() << "only io_uring ends a multishot registration itself";
    }

    rawio::RecvStream stream = _queue->recv_multishot(_fd, 4, 16, 4, 0);

    // Armed and delivering.
    _server.write("dat0", 4);
    _server.wait();
    std::vector<MultishotVectorItem> items;
    pull(*_queue, stream, 4, items);
    ASSERT_EQ(items.size(), 1u);
    ASSERT_EQ(items[0].error(), 0);

    // Nobody reaps completions meanwhile, so this depth-1 queue's
    // completion ring fills up and the kernel ends the registration.
    for (int i = 0; i < 8; ++i) {
        _server.write("datX", 4);
        _server.wait();
        usleep(5000);
    }

    for (int i = 0; i < 8; ++i) {
        rawstd::Task<rawio::RecvStream::Item> t =
            rawio::tests::wrap<rawio::RecvStream::Item>(stream.next(4));
        for (int n = 0; n < 100 && !t.done(); ++n) {
            try {
                _queue->wait_timeout(10);
            } catch (const std::system_error& e) {
                if (e.code().value() != ETIME) {
                    throw;
                }
            }
        }
        ASSERT_TRUE(t.done()) << "stream hangs on a registration the kernel "
                                 "already ended";
        rawio::RecvStream::Item item = t.get();
        ASSERT_EQ(item.size(), (size_t)4);
        char buf[4];
        rawstd_iovec_to_buf(item.iov(), item.niov(), 0, buf, 4);
        EXPECT_EQ(strncmp(buf, "datX", 4), 0);
    }

    EXPECT_NO_THROW(_queue->cancel(stream.event()));
}

// Same as recv_ended_by_kernel_fails_instead_of_hanging, for
// poll_multishot(): a registration the kernel ended on its own (a
// completion without IORING_CQE_F_MORE) must end the stream too.
TEST_F(MultishotTest, poll_ended_by_kernel_fails_instead_of_hanging) {
    if (rawio::Queue::engine_name() != "uring") {
        GTEST_SKIP() << "only io_uring ends a multishot registration itself";
    }

    rawio::PollStream stream = _queue->poll_multishot(_fd, POLLIN);

    // Armed and delivering.
    _server.write("dat0", 4);
    _server.wait();
    int result =
        rawio::tests::run(*_queue, rawio::tests::wrap<int>(stream.next()));
    ASSERT_EQ(result, POLLIN);

    // Nobody reaps completions meanwhile, so this depth-1 queue's
    // completion ring fills up and the kernel ends the registration.
    for (int i = 0; i < 8; ++i) {
        _server.write("datX", 4);
        _server.wait();
        usleep(5000);
    }

    int error = 0;
    for (int i = 0; i < 16 && error == 0; ++i) {
        rawstd::Task<int> t = rawio::tests::wrap<int>(stream.next());
        for (int n = 0; n < 100 && !t.done(); ++n) {
            try {
                _queue->wait_timeout(10);
            } catch (const std::system_error& e) {
                if (e.code().value() != ETIME) {
                    throw;
                }
            }
        }
        ASSERT_TRUE(t.done()) << "stream hangs on a registration the kernel "
                                 "already ended";
        try {
            t.get();
        } catch (const std::system_error& e) {
            error = e.code().value();
        }
    }
    EXPECT_NE(error, 0);
}

// Several queues accepting on one listening socket, each on its own
// thread -- a multi-worker server (rawstor-ost, rawstor-mds): every one
// of them can see the socket readable, but only one wins a connection.
// The others must keep waiting rather than block inside accept(), or they
// never notice they were asked to stop.
TEST(MultishotSharedListenTest, losing_queues_keep_waiting) {
    rawio::tests::Socket listen_socket;
    listen_socket.listen();

    const int workers = 4;
    std::atomic<bool> stop(false);
    std::atomic<int> accepted(0);
    std::vector<std::promise<void>> done(workers);
    std::vector<std::future<void>> finished;
    std::vector<std::thread> threads;
    for (int i = 0; i < workers; ++i) {
        finished.push_back(done[i].get_future());
        threads.emplace_back([&, i]() {
            std::unique_ptr<rawio::Queue> q = rawio::Queue::create(4);
            rawio::AcceptStream stream =
                q->accept_multishot(listen_socket.fd());
            rawstd::Task<int> t = rawio::tests::wrap<int>(stream.next());
            while (!stop) {
                try {
                    q->wait_timeout(20);
                } catch (const std::system_error& e) {
                    if (e.code().value() != ETIME) {
                        throw;
                    }
                }
                if (t.done()) {
                    ::close(t.get());
                    ++accepted;
                    t = rawio::tests::wrap<int>(stream.next());
                }
            }
            q->cancel(stream.event());
            while (!t.done()) {
                try {
                    q->wait_timeout(20);
                } catch (const std::system_error&) {
                }
            }
            done[i].set_value();
        });
    }

    // Let every queue reach its poll() first.
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    rawio::tests::Socket client;
    sockaddr_un addr = {};
    addr.sun_family = AF_UNIX;
    snprintf(
        addr.sun_path, sizeof(addr.sun_path), "%s", listen_socket.name().data()
    );
    ASSERT_EQ(
        ::connect(
            client.fd(), reinterpret_cast<sockaddr*>(&addr), sizeof(addr)
        ),
        0
    );

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    stop = true;

    bool all_finished = true;
    for (std::future<void>& f : finished) {
        if (f.wait_for(std::chrono::seconds(3)) != std::future_status::ready) {
            all_finished = false;
        }
    }
    EXPECT_TRUE(all_finished) << "a queue blocked inside accept()";
    EXPECT_EQ(accepted, 1);
    for (std::thread& thread : threads) {
        if (all_finished) {
            thread.join();
        } else {
            thread.detach();
        }
    }
}

} // unnamed namespace
