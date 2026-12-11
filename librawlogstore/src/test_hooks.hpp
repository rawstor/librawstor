#pragma once

#include <cstdint>

#ifdef RAWLOG_TESTING
#include <functional>
#endif

namespace rawlog {
namespace test_hooks {

#ifdef RAWLOG_TESTING
using RmwLockHook = std::function<void(uint32_t, uint32_t)>;

void set_before_rmw_lock_hook(RmwLockHook hook);
void before_rmw_lock(uint32_t obj_id, uint32_t lba_au);
#else
inline void before_rmw_lock(uint32_t, uint32_t) noexcept {
}
#endif

} // namespace test_hooks
} // namespace rawlog
