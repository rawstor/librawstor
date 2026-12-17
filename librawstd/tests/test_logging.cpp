#include <rawstd/logging.h>

#include <gtest/gtest.h>

namespace {

// A library call may log before rawstor_initialize() and after
// rawstor_terminate(): parsing a malformed target does.
TEST(LoggingTest, logs_outside_of_initialize_and_terminate) {
    rawstd_error("before %d\n", 1);
    ASSERT_EQ(rawstd_logging_initialize(), 0);
    rawstd_error("within %d\n", 2);
    rawstd_logging_terminate();
    rawstd_error("after %d\n", 3);
}

} // namespace
