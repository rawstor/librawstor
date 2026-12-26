#ifndef RAWIO_BACKEND_HPP
#define RAWIO_BACKEND_HPP

#include <rawio/queue.hpp>

#include <memory>
#include <string>

namespace rawio {

/**
 * What rawio::Queue's static members need from a backend chosen at runtime.
 */
struct Backend {
    // PACKAGE_VERSION of the build. The backend interface is internal, so a
    // plugin fits only the library built along with it.
    const char* version;
    const std::string& (*engine_name)();
    void (*setup_fd)(int fd);
    std::unique_ptr<Queue> (*create)(unsigned int depth);
};

/**
 * The backend of this process, chosen on the first call by
 * RAWSTOR_OPTS_RAWIO. Throws std::system_error if the one asked for cannot
 * be used.
 */
const Backend& backend();

} // namespace rawio

// The entry point of the io_uring plugin.
extern "C" const rawio::Backend* rawio_uring_backend();

#endif // RAWIO_BACKEND_HPP
