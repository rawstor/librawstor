#ifndef RAWSTD_PLUGIN_HPP
#define RAWSTD_PLUGIN_HPP

#include "config.h"

#include <dlfcn.h>
#include <unistd.h>

#include <cstdlib>
#include <cstring>

#include <exception>
#include <memory>
#include <string>

namespace rawstd {

namespace detail {

struct LibraryCloser {
    void operator()(void* handle) const noexcept { dlclose(handle); }
};

// A reference to a loaded object, dropped unless released.
using Library = std::unique_ptr<void, LibraryCloser>;

// A plugin takes the library's symbols from the object that loads it. Puts
// the object holding `anchor` into the global scope, where it is not yet if
// the application itself loaded it with RTLD_LOCAL.
inline Library promote_host(const void* anchor) noexcept {
    Dl_info info;
    if (dladdr(anchor, &info) == 0 || info.dli_fname == nullptr) {
        return nullptr;
    }
    // Fails for an executable, whose symbols are global already.
    return Library(
        dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_GLOBAL)
    );
}

} // namespace detail

// The path of a plugin: the variable's value if set, `installed` otherwise.
inline const char*
plugin_path(const char* variable, const char* installed) noexcept {
    // Ignored in a setuid or setgid process.
    const char* path = secure_getenv(variable);
    return path != nullptr && path[0] != '\0' ? path : installed;
}

// Loads the plugin at `path` and returns what its `symbol` function returns: a
// table with a `version` that has to be the one of this build. `anchor` is an
// address inside the object asking for the plugin, and `probe` throws if the
// plugin cannot be used on this host. The plugin then stays for the rest of
// the process. Returns nullptr with the reason in `error`.
template <class Table, class Probe>
const Table* load_plugin(
    const char* path, const char* symbol, const void* anchor, Probe probe,
    std::string& error
) {
    detail::Library host = detail::promote_host(anchor);

    detail::Library plugin(dlopen(path, RTLD_NOW | RTLD_LOCAL));
    if (plugin == nullptr) {
        error = dlerror();
        return nullptr;
    }

    auto entry =
        reinterpret_cast<const Table* (*)()>(dlsym(plugin.get(), symbol));
    const Table* table = entry != nullptr ? entry() : nullptr;
    if (table == nullptr || std::strcmp(table->version, PACKAGE_VERSION) != 0) {
        error = std::string(path) + " is not a plugin of " PACKAGE_STRING;
        return nullptr;
    }

    try {
        probe(*table);
    } catch (const std::exception& e) {
        error = e.what();
        return nullptr;
    }

    // Both stay: the plugin is in use, and it refers to the symbols of the
    // host.
    plugin.release();
    host.release();
    return table;
}

} // namespace rawstd

#endif // RAWSTD_PLUGIN_HPP
