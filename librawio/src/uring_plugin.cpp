#include "backend.hpp"

#include "config.h"
#include "uring_queue.hpp"

#include <memory>

namespace {

std::unique_ptr<rawio::Queue> create(unsigned int depth) {
    return std::make_unique<rawio::uring::Queue>(depth);
}

const rawio::Backend uring_backend = {
    PACKAGE_VERSION,
    rawio::uring::Queue::engine_name,
    rawio::uring::Queue::setup_fd,
    create,
};

} // namespace

extern "C" const rawio::Backend* rawio_uring_backend() {
    return &uring_backend;
}
