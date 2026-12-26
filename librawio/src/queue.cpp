#include <rawio/queue.hpp>

#include "config.h"

#if defined(RAWIO_URING_PLUGIN)
#include "backend.hpp"
#elif defined(RAWIO_WITH_LIBURING)
#include "uring_queue.hpp"
#else
#include "libc_queue.hpp"
#endif

#include <memory>

namespace rawio {

Queue::Queue(unsigned int depth) : _depth(depth) {
}

std::unique_ptr<Queue> Queue::create(unsigned int depth) {
#if defined(RAWIO_URING_PLUGIN)
    return backend().create(depth);
#elif defined(RAWIO_WITH_LIBURING)
    return std::make_unique<rawio::uring::Queue>(depth);
#else
    return std::make_unique<rawio::libc::Queue>(depth);
#endif
}

const std::string& Queue::engine_name() {
#if defined(RAWIO_URING_PLUGIN)
    return backend().engine_name();
#elif defined(RAWIO_WITH_LIBURING)
    return rawio::uring::Queue::engine_name();
#else
    return rawio::libc::Queue::engine_name();
#endif
}

void Queue::setup_fd(int fd) {
#if defined(RAWIO_URING_PLUGIN)
    backend().setup_fd(fd);
#elif defined(RAWIO_WITH_LIBURING)
    rawio::uring::Queue::setup_fd(fd);
#else
    rawio::libc::Queue::setup_fd(fd);
#endif
}

} // namespace rawio
