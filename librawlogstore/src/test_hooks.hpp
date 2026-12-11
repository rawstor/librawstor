#pragma once

#ifdef RAWLOG_TESTING
#include <functional>

namespace rawlog {
namespace test_hooks {

using RmwLockHook = std::function<void()>;

void set_rmw_lock_contended_hook(RmwLockHook hook);
void rmw_lock_contended();

} // namespace test_hooks
} // namespace rawlog
#endif
