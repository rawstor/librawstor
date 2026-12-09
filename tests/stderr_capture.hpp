#ifndef RAWSTOR_TESTS_STDERR_CAPTURE_HPP
#define RAWSTOR_TESTS_STDERR_CAPTURE_HPP

#include <gtest/gtest.h>

#include <string>

namespace rawstor {
namespace tests {

// Google Test's stderr capture is process-wide: if a fatal assertion returns
// from the test before GetCapturedStderr(), the capture stays active and a
// later one can terminate the process. This releases it on every exit path
// (assertion failure, exception, early return).
class ScopedStderrCapture {
private:
    bool active_ = true;

public:
    ScopedStderrCapture() { testing::internal::CaptureStderr(); }
    ScopedStderrCapture(const ScopedStderrCapture&) = delete;
    ScopedStderrCapture& operator=(const ScopedStderrCapture&) = delete;
    ~ScopedStderrCapture() {
        if (active_) {
            (void)testing::internal::GetCapturedStderr();
        }
    }

    // Stops the capture and returns what was written to stderr since the
    // constructor. Call it at most once.
    std::string take() {
        active_ = false;
        return testing::internal::GetCapturedStderr();
    }
};

} // namespace tests
} // namespace rawstor

#endif
