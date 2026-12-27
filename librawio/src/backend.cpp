#include "backend.hpp"

#include "config.h"
#include "libc_queue.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>

#include <dlfcn.h>
#include <unistd.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>

#include <exception>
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

struct LibraryCloser {
    void operator()(void* handle) const noexcept { dlclose(handle); }
};

// A reference to a loaded object, dropped unless released.
using Library = std::unique_ptr<void, LibraryCloser>;

// The plugin takes librawio and librawstd symbols from the object this code
// is in. Puts that object into the global scope, where it is not yet if the
// application itself loaded it with RTLD_LOCAL.
Library promote_host() noexcept {
    Dl_info info;
    if (dladdr(&libc_backend, &info) == 0 || info.dli_fname == nullptr) {
        return nullptr;
    }
    // Fails for an executable, whose symbols are global already.
    return Library(
        dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_GLOBAL)
    );
}

const char* plugin_path() noexcept {
    // Ignored in a setuid or setgid process.
    const char* path = secure_getenv("RAWSTOR_OPTS_RAWIO_URING_PLUGIN");
    return path != nullptr && path[0] != '\0' ? path : RAWIO_URING_PLUGIN_PATH;
}

// Returns the io_uring backend, or nullptr with the reason in `error`.
const rawio::Backend* load_uring(const char* path, std::string& error) {
    Library host = promote_host();

    Library plugin(dlopen(path, RTLD_NOW | RTLD_LOCAL));
    if (plugin == nullptr) {
        error = dlerror();
        return nullptr;
    }

    auto entry = reinterpret_cast<decltype(&rawio_uring_backend)>(
        dlsym(plugin.get(), "rawio_uring_backend")
    );
    const rawio::Backend* backend = entry != nullptr ? entry() : nullptr;
    if (backend == nullptr ||
        std::strcmp(backend->version, PACKAGE_VERSION) != 0) {
        error = std::string(path) + " is not a plugin of " PACKAGE_STRING;
        return nullptr;
    }

    // The kernel may lack io_uring or forbid it (seccomp, sysctl).
    try {
        backend->create(1);
    } catch (const std::exception& e) {
        error = e.what();
        return nullptr;
    }

    // Both stay for the rest of the process: the backend is in use, and the
    // plugin refers to the symbols of the host.
    plugin.release();
    host.release();
    return backend;
}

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

    const char* path = plugin_path();
    std::string error;
    const rawio::Backend* uring = load_uring(path, error);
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
