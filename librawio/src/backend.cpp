#include "backend.hpp"

#include "config.h"
#include "libc_queue.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/plugin.hpp>

#include <unistd.h>

#include <cerrno>
#include <cstdlib>

#include <memory>
#include <string>

namespace {

std::unique_ptr<rawio::Queue> create_libc(unsigned int depth) {
    return std::make_unique<rawio::libc::Queue>(depth);
}

const rawio::Backend libc_backend = {
    PACKAGE_VERSION,
    rawio::libc::Queue::engine_name,
    rawio::libc::Queue::setup_fd,
    create_libc,
};

const rawio::Backend& select_backend() {
    const char* env = std::getenv("RAWSTOR_OPTS_RAWIO");
    const std::string mode =
        env != nullptr && env[0] != '\0' ? std::string(env) : "auto";

    if (mode == "libc") {
        return libc_backend;
    }

    if (mode != "auto" && mode != "uring") {
        rawstd_error(
            "RAWSTOR_OPTS_RAWIO must be auto, uring or libc, not %s\n",
            mode.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    const char* path = rawstd::plugin_path(
        "RAWSTOR_OPTS_RAWIO_URING_PLUGIN", RAWIO_URING_PLUGIN_PATH
    );
    std::string error;
    // The kernel may lack io_uring or forbid it (seccomp, sysctl).
    const rawio::Backend* uring = rawstd::load_plugin<rawio::Backend>(
        path, "rawio_uring_backend", &libc_backend,
        [](const rawio::Backend& backend) { backend.create(1); }, error
    );
    if (uring != nullptr) {
        return *uring;
    }

    if (mode == "uring") {
        rawstd_error("Failed to use io_uring: %s\n", error.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }

    // A missing plugin is an ordinary installation without io_uring.
    if (access(path, F_OK) == 0) {
        rawstd_warning("Not using io_uring: %s\n", error.c_str());
    }

    return libc_backend;
}

} // namespace

namespace rawio {

const Backend& backend() {
    static const Backend& selected = select_backend();
    return selected;
}

} // namespace rawio
