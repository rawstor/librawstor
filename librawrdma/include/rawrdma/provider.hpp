#ifndef RAWRDMA_PROVIDER_HPP
#define RAWRDMA_PROVIDER_HPP

// What the hosts of the RDMA transport see of it. The implementation is a
// module loaded at runtime, so nothing here needs libibverbs.

#include <rawio/queue.hpp>
#include <rawstd/coro.hpp>
#include <rawstor/protocol.h>

#include <sys/uio.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace rawrdma {

// The initiating side of an RDMA connection.
class Client {
public:
    virtual ~Client() = default;

    virtual RawstorFrameRdmaConnectPayload local_params() const noexcept = 0;
    virtual void connect(const RawstorFrameRdmaConnectPayload& remote) = 0;
    virtual void close(int error) noexcept = 0;
    virtual int error() const noexcept = 0;
    virtual uint32_t payload_limit() const noexcept = 0;

    virtual rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) = 0;
    virtual rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) = 0;
    virtual rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync,
        uint64_t epoch, bool resync
    ) = 0;
    virtual rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    ) = 0;
};

// The serving side of an RDMA connection.
class Server {
public:
    using RequestHandler =
        std::function<rawstd::Task<size_t>(const RawstorFrameIO&, void*)>;
    using Failure = std::function<void(int)>;

    virtual ~Server() = default;

    virtual RawstorFrameRdmaConnectPayload
    accept(const RawstorFrameRdmaConnectPayload& remote) = 0;
    virtual void close(int error) noexcept = 0;
    virtual int error() const noexcept = 0;
};

// The table the module hands out. Both factories open `device`, the first
// usable one if it is empty, and throw ENODEV if there is none.
struct Provider {
    const char* version;

    std::shared_ptr<Client> (*create_client)(
        rawio::Queue& queue, const std::string& device,
        std::function<void()> check_credentials
    );
    // `credits` is what the peer asked for.
    std::shared_ptr<Server> (*create_server)(
        rawio::Queue& queue, const std::string& device,
        Server::RequestHandler on_request, Server::Failure on_failure,
        uint16_t credits
    );
};

// The provider of the module, loaded on the first call. nullptr if there is
// no module to use; the reason is logged once.
const Provider* provider() noexcept;

} // namespace rawrdma

extern "C" const rawrdma::Provider* rawrdma_provider();

#endif // RAWRDMA_PROVIDER_HPP
