#ifndef RAWRDMA_SERVER_SESSION_HPP
#define RAWRDMA_SERVER_SESSION_HPP

#include <rawrdma/provider.hpp>
#include <rawrdma/qp.hpp>

#include <array>
#include <bitset>

namespace rawrdma {

class ServerSession final : public Server,
                            public std::enable_shared_from_this<ServerSession> {
private:
    std::shared_ptr<Qp> _qp;
    RequestHandler _on_request;
    Qp::Failure _on_failure;
    std::array<rawstd::Gate, Qp::max_credits> _sending;
    std::bitset<Qp::max_credits> _requests;

    void _on_completion(const ibv_wc& wc);
    void _fail(int error) noexcept;
    static rawstd::DetachedTask _serve(
        std::shared_ptr<ServerSession> self, size_t index, RawstorFrameIO req
    );

public:
    ServerSession(
        rawio::Queue& queue, std::unique_ptr<Device> device,
        RequestHandler on_request, Qp::Failure on_failure,
        uint16_t credits = Qp::max_credits
    );

    RawstorFrameRdmaConnectPayload
    accept(const RawstorFrameRdmaConnectPayload&) override;
    void close(int error) noexcept override { _qp->close(error); }
    int error() const noexcept override { return _qp->error(); }
};

} // namespace rawrdma

#endif // RAWRDMA_SERVER_SESSION_HPP
