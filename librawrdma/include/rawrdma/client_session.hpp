#ifndef RAWRDMA_CLIENT_SESSION_HPP
#define RAWRDMA_CLIENT_SESSION_HPP

#include <rawrdma/provider.hpp>
#include <rawrdma/qp.hpp>

#include <sys/uio.h>

#include <array>
#include <optional>

namespace rawrdma {

class ClientSession final : public Client,
                            public std::enable_shared_from_this<ClientSession> {
private:
    struct Operation {
        rawstd::CallbackAwaitable<size_t>* completion = nullptr;
        const iovec* iov = nullptr;
        unsigned int niov = 0;
        RawstorCommandType cmd = 0;
        size_t size = 0;
        bool sent = false;
        std::optional<int32_t> result;
    };

    std::shared_ptr<Qp> _qp;
    std::function<void()> _check_credentials;
    std::array<Operation, Qp::max_credits> _ops;
    rawstd::Semaphore _credits{0};

    void _on_completion(const ibv_wc& wc);
    void _fail(int error) noexcept;
    void _complete(Operation& op) noexcept;
    rawstd::Task<size_t>
    _io(RawstorCommandType cmd, const iovec* iov, unsigned int niov,
        size_t size, uint64_t offset, uint8_t flags, uint64_t epoch);

public:
    ClientSession(
        rawio::Queue& queue, std::unique_ptr<Device> device,
        std::function<void()> check_credentials = {}
    );

    RawstorFrameRdmaConnectPayload local_params() const noexcept override {
        return _qp->local_params();
    }
    void connect(const RawstorFrameRdmaConnectPayload& remote) override;
    void close(int error) noexcept override { _qp->close(error); }
    int error() const noexcept override { return _qp->error(); }
    uint32_t payload_limit() const noexcept override {
        return _qp->payload_limit();
    }

    rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) override;
    rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) override;
    rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync,
        uint64_t epoch, bool resync
    ) override;
    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    ) override;
};

} // namespace rawrdma

#endif // RAWRDMA_CLIENT_SESSION_HPP
