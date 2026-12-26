#include "ost_backend.hpp"

#include <rawstd/coro.hpp>

#include <gtest/gtest.h>

#include <vector>

namespace {

using rawstor::ost::WriteWindow;

rawstd::Task<void> acquire_one(
    WriteWindow& window, size_t size, std::vector<int>& order, int id,
    int* err_out = nullptr
) {
    try {
        co_await window.acquire(size);
        order.push_back(id);
    } catch (const std::system_error& e) {
        if (err_out != nullptr) {
            *err_out = e.code().value();
        }
    }
}

} // namespace

TEST(WriteWindowTest, enforces_limit_fifo_and_oversized) {
    WriteWindow window(1024);
    std::vector<int> order;

    auto t1 = acquire_one(window, 768, order, 1);
    auto t2 = acquire_one(window, 512, order, 2); // waits: 768+512 > 1024
    auto t3 = acquire_one(window, 128, order, 3); // waits behind t2 (FIFO)
    ASSERT_TRUE(t1.done());
    EXPECT_FALSE(t2.done());
    EXPECT_FALSE(t3.done());
    EXPECT_EQ(window.inflight(), 768u);
    EXPECT_EQ(window.waiting(), 2u);

    window.release(768);
    EXPECT_TRUE(t2.done());
    EXPECT_TRUE(t3.done());
    EXPECT_EQ(order, (std::vector<int>{1, 2, 3}));
    EXPECT_EQ(window.inflight(), 640u);
    window.release(512);
    window.release(128);
    EXPECT_EQ(window.inflight(), 0u);

    // Oversized write admitted when empty, blocks subsequent writes.
    auto big = acquire_one(window, 4096, order, 4);
    auto small = acquire_one(window, 64, order, 5);
    ASSERT_TRUE(big.done());
    EXPECT_FALSE(small.done());
    window.release(4096);
    EXPECT_TRUE(small.done());
    window.release(64);
    EXPECT_EQ(window.inflight(), 0u);
}

TEST(WriteWindowTest, zero_unlimited_and_cancelled_waiter) {
    WriteWindow window(1024);
    std::vector<int> order;

    auto t1 = acquire_one(window, 1024, order, 1);
    auto t0 = acquire_one(window, 0, order, 2);
    ASSERT_TRUE(t1.done());
    ASSERT_TRUE(t0.done());

    {
        auto cancelled = acquire_one(window, 512, order, 3);
        EXPECT_FALSE(cancelled.done());
        EXPECT_EQ(window.waiting(), 1u);
    }
    EXPECT_EQ(window.waiting(), 0u);

    auto t4 = acquire_one(window, 512, order, 4);
    EXPECT_FALSE(t4.done());
    window.release(1024);
    EXPECT_TRUE(t4.done());
    EXPECT_EQ(order, (std::vector<int>{1, 2, 4}));
    window.release(512);
    EXPECT_EQ(window.inflight(), 0u);

    WriteWindow unlimited(0);
    auto tu = acquire_one(unlimited, 16u << 20, order, 5);
    ASSERT_TRUE(tu.done());
    EXPECT_EQ(unlimited.inflight(), 0u);
}

TEST(WriteWindowTest, close_aborts_waiters_and_rejects_new_acquires) {
    WriteWindow window(1024);
    std::vector<int> order;
    int err2 = 0;
    int err3 = 0;
    int err4 = 0;

    auto t1 = acquire_one(window, 1024, order, 1);
    auto t2 = acquire_one(window, 512, order, 2, &err2);
    auto t3 = acquire_one(window, 256, order, 3, &err3);
    ASSERT_TRUE(t1.done());
    EXPECT_FALSE(t2.done());
    EXPECT_FALSE(t3.done());
    EXPECT_EQ(window.waiting(), 2u);

    window.close();
    EXPECT_EQ(window.waiting(), 0u);
    EXPECT_TRUE(t2.done());
    EXPECT_TRUE(t3.done());
    EXPECT_EQ(err2, ECONNABORTED);
    EXPECT_EQ(err3, ECONNABORTED);

    // Subsequent acquires fail immediately without charging inflight.
    auto t4 = acquire_one(window, 128, order, 4, &err4);
    ASSERT_TRUE(t4.done());
    EXPECT_EQ(err4, ECONNABORTED);
    EXPECT_EQ(order, (std::vector<int>{1}));

    // Releasing previously admitted writes still drains inflight cleanly.
    window.release(1024);
    EXPECT_EQ(window.inflight(), 0u);
}
