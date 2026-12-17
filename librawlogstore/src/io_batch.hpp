#pragma once

#include <atomic>
#include <cstddef>

namespace rawlog::detail {

// Count the submitter as well as each request. An inline completion cannot
// finish the batch while submission is still using its buffers. If submission
// throws, drop the unsubmitted suffix together with the submitter's count.
class IoBatch {
public:
    explicit IoBatch(size_t requests) : remaining_(requests + 1) {}

    bool finish(int error, size_t count = 1) noexcept {
        if (error)
            failed_.store(true, std::memory_order_relaxed);
        return remaining_.fetch_sub(count, std::memory_order_acq_rel) == count;
    }

    bool failed() const noexcept {
        return failed_.load(std::memory_order_relaxed);
    }

private:
    std::atomic<size_t> remaining_;
    std::atomic<bool> failed_{false};
};

} // namespace rawlog::detail
