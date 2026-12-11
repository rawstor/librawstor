#include "test_hooks.hpp"

#include <utility>

#ifdef RAWLOG_TESTING

namespace rawlog {
namespace test_hooks {

namespace {
RmwLockHook before_rmw_lock_hook;
}

void set_before_rmw_lock_hook(RmwLockHook hook) {
    before_rmw_lock_hook = std::move(hook);
}

void before_rmw_lock(uint32_t obj_id, uint32_t lba_au) {
    if (before_rmw_lock_hook) {
        before_rmw_lock_hook(obj_id, lba_au);
    }
}

} // namespace test_hooks
} // namespace rawlog

#endif
