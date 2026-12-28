#ifndef RAWSTOR_TESTS_RAWIO_SYNC_HPP
#define RAWSTOR_TESTS_RAWIO_SYNC_HPP

#include <rawstor/rawio.h>

#include <rawstd/gpp.hpp>

#include <gtest/gtest.h>

#include <sys/types.h>

#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>

namespace rawstor {
namespace tests {

// Drives one of the now-asynchronous rawstor_target_*()/
// rawstor_location_*() calls synchronously to completion against
// `queue`, returning the same ssize_t (0/positive on success, negative
// errno on failure) every one of these tests used to get directly from
// the old synchronous C API. `submit` must call the async function
// itself, forwarding `cb`/`data` as its own trailing two arguments, and
// return that call's own synchronous result.
//
// Usage:
//   ssize_t res = rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
//       return rawstor_target_create(queue, target.c_str(), &spec, cb, data);
//   });
inline constexpr std::chrono::seconds sync_run_budget{120};

template <typename F>
ssize_t sync_run(RawIOQueue* queue, F&& submit) {
    struct Op {
        ssize_t result;
        bool done;
    };
    Op op{0, false};

    int (*cb)(ssize_t, void*) = [](ssize_t result, void* data) -> int {
        Op* op = static_cast<Op*>(data);
        op->result = result;
        op->done = true;
        return 0;
    };

    int res = submit(cb, static_cast<void*>(&op));
    if (res < 0) {
        return res;
    }

    // The call still points at `op` on this stack, so a call that never
    // completes cannot be given up on and left behind: stop here, loudly,
    // rather than hold the whole test binary until the runner's timeout.
    const auto deadline = std::chrono::steady_clock::now() + sync_run_budget;
    while (!op.done) {
        int wres = rawio_wait_timeout(queue, 1000);
        if (wres < 0 && wres != -ETIME) {
            RAWSTD_THROW_SYSTEM_ERROR(-wres);
        }
        if (!op.done && std::chrono::steady_clock::now() >= deadline) {
            const ::testing::TestInfo* info =
                ::testing::UnitTest::GetInstance()->current_test_info();
            fprintf(
                stderr, "sync_run: no completion in %lld s in %s.%s\n",
                static_cast<long long>(sync_run_budget.count()),
                info ? info->test_suite_name() : "?", info ? info->name() : "?"
            );
            std::abort();
        }
    }

    return op.result;
}

} // namespace tests
} // namespace rawstor

#endif // RAWSTOR_TESTS_RAWIO_SYNC_HPP
