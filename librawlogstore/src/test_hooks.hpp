#pragma once

#ifdef RAWLOG_TESTING
#include <functional>

namespace rawlog {
namespace test_hooks {

inline thread_local unsigned map_scans = 0;
inline thread_local std::function<void()> before_rmw_publish;

using RmwLockHook = std::function<void()>;

void set_rmw_lock_contended_hook(RmwLockHook hook);
void rmw_lock_contended();

} // namespace test_hooks
} // namespace rawlog
#endif
