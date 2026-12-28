#include <rawstd/startup.hpp>

#include <gtest/gtest.h>

#include <atomic>
#include <barrier>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

TEST(StartupTest, completes_once_after_every_participant) {
    unsigned int calls = 0;
    rawstd::Startup startup(3, [&] { ++calls; });
    startup.ready();
    startup.ready();
    EXPECT_EQ(calls, 0u);
    startup.ready();
    EXPECT_EQ(calls, 1u);
    startup.ready();
    startup.fail();
    startup.ready();
    EXPECT_EQ(calls, 1u);
}

TEST(StartupTest, failure_suppresses_pending_completion) {
    unsigned int calls = 0;
    rawstd::Startup startup(2, [&] { ++calls; });
    startup.ready();
    startup.fail();
    startup.fail();
    startup.ready();
    EXPECT_EQ(calls, 0u);
}

TEST(StartupTest, callback_error_propagates_without_retry) {
    unsigned int calls = 0;
    rawstd::Startup startup(1, [&] {
        ++calls;
        throw std::runtime_error("notify failed");
    });
    EXPECT_THROW(startup.ready(), std::runtime_error);
    EXPECT_NO_THROW(startup.fail());
    EXPECT_NO_THROW(startup.ready());
    EXPECT_EQ(calls, 1u);
}

TEST(StartupTest, concurrent_participants_complete_once) {
    constexpr unsigned int count = 8;
    std::atomic<unsigned int> calls{0};
    std::barrier start(count);
    rawstd::Startup startup(count, [&] { ++calls; });
    std::vector<std::thread> threads;
    for (unsigned int i = 0; i < count; ++i) {
        threads.emplace_back([&] {
            start.arrive_and_wait();
            startup.ready();
        });
    }
    for (auto& thread : threads) {
        thread.join();
    }
    EXPECT_EQ(calls, 1u);
}

TEST(StartupTest, failure_before_other_threads_finish_suppresses_completion) {
    std::atomic<unsigned int> calls{0};
    rawstd::Startup startup(2, [&] { ++calls; });
    std::thread first([&] {
        startup.ready();
        startup.fail();
    });
    first.join();
    std::thread last([&] { startup.ready(); });
    last.join();
    EXPECT_EQ(calls, 0u);
}

TEST(StartupTest, rejects_an_empty_startup) {
    EXPECT_THROW((rawstd::Startup(0, [] {})), std::invalid_argument);
    EXPECT_THROW((rawstd::Startup(1, {})), std::invalid_argument);
}

} // namespace
