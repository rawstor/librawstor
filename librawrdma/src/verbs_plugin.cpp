#include "config.h"

#include <rawrdma/client_session.hpp>
#include <rawrdma/provider.hpp>
#include <rawrdma/server_session.hpp>

#include <rawstd/gpp.hpp>

#include <algorithm>
#include <cerrno>
#include <memory>
#include <string>
#include <utility>

namespace {

std::unique_ptr<rawrdma::Device> open_device(const std::string& name) {
    auto device = rawrdma::Device::open(name);
    if (!device) {
        RAWSTD_THROW_SYSTEM_ERROR(ENODEV);
    }
    return device;
}

std::shared_ptr<rawrdma::Client> create_client(
    rawio::Queue& queue, const std::string& device,
    std::function<void()> check_credentials
) {
    return std::make_shared<rawrdma::ClientSession>(
        queue, open_device(device), std::move(check_credentials)
    );
}

std::shared_ptr<rawrdma::Server> create_server(
    rawio::Queue& queue, const std::string& device,
    rawrdma::Server::RequestHandler on_request,
    rawrdma::Server::Failure on_failure, uint16_t credits
) {
    return std::make_shared<rawrdma::ServerSession>(
        queue, open_device(device), std::move(on_request),
        std::move(on_failure),
        std::min<uint16_t>(credits, rawrdma::Qp::max_credits)
    );
}

const rawrdma::Provider verbs_provider = {
    PACKAGE_VERSION,
    create_client,
    create_server,
};

} // namespace

extern "C" const rawrdma::Provider* rawrdma_provider() {
    return &verbs_provider;
}
