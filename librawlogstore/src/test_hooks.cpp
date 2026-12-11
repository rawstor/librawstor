#include "test_hooks.hpp"

#include <utility>

#ifdef RAWLOG_TESTING

namespace rawlog {
namespace test_hooks {

namespace {
RmwLockHook rmw_lock_contended_hook;
}

void set_rmw_lock_contended_hook(RmwLockHook hook) {
    rmw_lock_contended_hook = std::move(hook);
}

void rmw_lock_contended() {
    if (rmw_lock_contended_hook) {
        rmw_lock_contended_hook();
    }
}

} // namespace test_hooks
} // namespace rawlog

#endif
