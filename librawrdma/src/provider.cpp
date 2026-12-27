#include <rawrdma/provider.hpp>

#include <rawstd/logging.hpp>
#include <rawstd/plugin.hpp>

#include <exception>
#include <string>

namespace {

// Marks the object that loads the module.
const char anchor = 0;

const rawrdma::Provider* load_provider() noexcept {
    try {
        const char* path = rawstd::plugin_path(
            "RAWSTOR_OPTS_RDMA_PLUGIN", RAWRDMA_PLUGIN_PATH
        );
        std::string error;
        const rawrdma::Provider* provider =
            rawstd::load_plugin<rawrdma::Provider>(
                path, "rawrdma_provider", &anchor,
                [](const rawrdma::Provider&) {}, error
            );
        if (provider == nullptr) {
            rawstd_warning("Not using RDMA: %s\n", error.c_str());
        }
        return provider;
    } catch (const std::exception& e) {
        rawstd_warning("Not using RDMA: %s\n", e.what());
        return nullptr;
    }
}

} // namespace

namespace rawrdma {

const Provider* provider() noexcept {
    static const Provider* loaded = load_provider();
    return loaded;
}

} // namespace rawrdma
