#ifndef RAWSTOR_VDUSE_INFLIGHT_LOG_HPP
#define RAWSTOR_VDUSE_INFLIGHT_LOG_HPP

#include <vduse/inflight.hpp>

#include <string>

namespace rawstor {
namespace vduse {

// Stable per-device lifecycle lock, acquired before checking kernel device
// existence and held through teardown. Its file is never unlinked.
class InflightLock final {
    int _fd = -1;

public:
    InflightLock(const std::string& directory, const std::string& name);
    ~InflightLock();
    InflightLock(const InflightLock&) = delete;
    InflightLock& operator=(const InflightLock&) = delete;
};

// A locked, shared mapping in a private runtime directory. Existing devices
// may only recover an existing compatible log; a fresh device initializes it.
// Destruction unmaps and unlocks, but only remove() deletes persistent state.
class InflightLog final {
    int _directory = -1;
    int _fd = -1;
    void* _address = nullptr;
    size_t _size = 0;
    uint16_t _queue_size;
    std::string _name;

public:
    InflightLog(
        const std::string& directory, const std::string& name,
        unsigned int queues, uint16_t queue_size, bool recover
    );
    ~InflightLog();
    InflightLog(const InflightLog&) = delete;
    InflightLog& operator=(const InflightLog&) = delete;

    InflightRegion* region(size_t index) const noexcept;
    void remove();
};

} // namespace vduse
} // namespace rawstor

#endif // RAWSTOR_VDUSE_INFLIGHT_LOG_HPP
