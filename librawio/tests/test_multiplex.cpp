#include "fixture.hpp"
#include "server.hpp"

#include <gtest/gtest.h>

namespace {

class MultiplexTest : public rawio::tests::QueueTest {
protected:
    MultiplexTest() : rawio::tests::QueueTest(2) {}
};

TEST_F(MultiplexTest, read) {
    const char server_buf[] = "data1data2";
    _server.write(server_buf, 10);
    _server.wait();

    char client_buf1[5];
    size_t result1 = 0;
    rawstd::Task<void> t1 = rawio::tests::await_into(
        _queue->read(_fd, client_buf1, sizeof(client_buf1)), &result1
    );

    char client_buf2[5];
    size_t result2 = 0;
    rawstd::Task<void> t2 = rawio::tests::await_into(
        _queue->read(_fd, client_buf2, sizeof(client_buf2)), &result2
    );

    EXPECT_NO_THROW(_wait_all());

    EXPECT_EQ(result1, (size_t)5);
    EXPECT_EQ(strncmp(client_buf1, "data1", 5), 0);

    EXPECT_EQ(result2, (size_t)5);
    EXPECT_EQ(strncmp(client_buf2, "data2", 5), 0);
}

TEST_F(MultiplexTest, write) {
    char client_buf1[] = "data1";
    size_t result1 = 0;
    rawstd::Task<void> t1 =
        rawio::tests::await_into(_queue->write(_fd, client_buf1, 5), &result1);

    char client_buf2[] = "data2";
    size_t result2 = 0;
    rawstd::Task<void> t2 =
        rawio::tests::await_into(_queue->write(_fd, client_buf2, 5), &result2);

    EXPECT_NO_THROW(_wait_all());

    char server_buf[10];
    _server.read(server_buf, sizeof(server_buf));
    _server.wait();

    EXPECT_EQ(result1, (size_t)5);
    EXPECT_EQ(result2, (size_t)5);

    EXPECT_EQ(strncmp(server_buf, "data1data2", sizeof(server_buf)), 0);
}

// A continuation may wait on the queue itself, as a destructor closing what it
// holds does: the completions taken with its own must not be handled twice.
TEST_F(MultiplexTest, wait_from_a_continuation) {
    int first = 0;
    int second = 0;
    rawio::Queue& queue = *_queue;

    auto wait_inside = [&]() -> rawstd::Task<void> {
        co_await queue.write(_fd, "data1", 5);
        EXPECT_TRUE(queue.dispatching());
        ++first;
        rawio::tests::run(queue, rawio::tests::wrap<void>(queue.timeout(1000)));
    };
    auto count = [&]() -> rawstd::Task<void> {
        co_await queue.write(_fd, "data2", 5);
        ++second;
    };

    rawstd::Task<void> t1 = wait_inside();
    rawstd::Task<void> t2 = count();

    EXPECT_FALSE(queue.dispatching());
    EXPECT_NO_THROW(_wait_all());
    EXPECT_FALSE(queue.dispatching());

    EXPECT_TRUE(t1.done());
    EXPECT_TRUE(t2.done());
    EXPECT_EQ(first, 1);
    EXPECT_EQ(second, 1);
}

} // unnamed namespace
