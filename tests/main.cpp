#include <gtest/gtest.h>

#include <rawstd/gpp.hpp>

#include <rawstor/rawstor.h>

#include <sys/resource.h>

#include <algorithm>
#include <cstdlib>

namespace {

// The in-process servers and clients of one test keep hundreds of sockets
// open at once; macOS starts a process with a soft limit of 256 descriptors.
void raise_nofile_limit() {
    struct rlimit lim;
    if (getrlimit(RLIMIT_NOFILE, &lim) != 0) {
        return;
    }
    rlim_t wanted = 4096;
    if (lim.rlim_max != RLIM_INFINITY) {
        wanted = std::min(wanted, lim.rlim_max);
    }
    if (lim.rlim_cur != RLIM_INFINITY && lim.rlim_cur < wanted) {
        lim.rlim_cur = wanted;
        setrlimit(RLIMIT_NOFILE, &lim);
    }
}

} // namespace

int main(int argc, char** argv) {
    raise_nofile_limit();

    // Several regression tests here (e.g. OstIOTest.write_disconnect_
    // concurrent) script an in-process fake OST server around the exact,
    // deterministic sequence and timing of reconnect attempts
    // Slot::_with_retry() makes with no backoff -- the real
    // RAWSTOR_OPTS_IO_RETRY_BACKOFF_BASE default (a real, if small, sleep
    // between attempts) shifts that timing enough to desync the fake
    // server's fixed script from the client's actual attempts, wedging a
    // test forever waiting on a response the script has no more of.
    // Disabled by default here for exactly that reason -- a real server
    // isn't scripted this way, so this isn't a production hazard, only a
    // test-harness one. `overwrite = 0` so an explicit environment
    // override (e.g. to test backoff itself) still wins.
    setenv("RAWSTOR_OPTS_IO_RETRY_BACKOFF_BASE", "0", 0);

    // test_mirror.cpp's read_failover_and_repair scripts exactly 3 mock
    // server sessions to match this default; pin it so the test does not
    // silently desync from a future default change or a user override.
    setenv("RAWSTOR_OPTS_IO_ATTEMPTS", "3", 0);

    // test_mirror.cpp's MirrorResyncTest.probe_rejoins_recreated_arm waits
    // on the periodic reconnect probe to pick up a reprovisioned arm; the
    // 5000 ms production default would make that wait needlessly slow.
    setenv("RAWSTOR_OPTS_MIRROR_PROBE_INTERVAL", "200", 0);

    // These suites talk to a fake or an in-process server without a
    // certificate, so they run without TLS; the TLS tests set up their own.
    RawstorOpts opts = {};
    opts.insecure = 1;
    int res = rawstor_initialize(&opts);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    testing::InitGoogleTest(&argc, argv);

    res = RUN_ALL_TESTS();

    rawstor_terminate();

    return res;
}
