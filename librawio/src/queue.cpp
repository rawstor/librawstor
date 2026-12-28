#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include "config.h"

#include <rawstd/gpp.hpp>

#include <cerrno>

#ifdef RAWIO_WITH_LIBURING
#include "backend.hpp"
#else
#include "libc_queue.hpp"
#endif

#include <memory>

namespace rawio {

Queue::Queue(unsigned int depth) : _depth(depth) {
}

std::unique_ptr<Queue> Queue::create(unsigned int depth) {
#ifdef RAWIO_WITH_LIBURING
    return backend().create(depth);
#else
    return std::make_unique<rawio::libc::Queue>(depth);
#endif
}

const std::string& Queue::engine_name() {
#ifdef RAWIO_WITH_LIBURING
    return backend().engine_name();
#else
    return rawio::libc::Queue::engine_name();
#endif
}

void Queue::setup_fd(int fd) {
#ifdef RAWIO_WITH_LIBURING
    backend().setup_fd(fd);
#else
    rawio::libc::Queue::setup_fd(fd);
#endif
}

bool Queue::supports_sendmsg_zc() const noexcept {
    return false;
}

Awaitable<size_t> Queue::sendmsg_zc(
    int, const msghdr*, unsigned int, void (*)(void*) noexcept, void*
) {
    RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
}

} // namespace rawio
