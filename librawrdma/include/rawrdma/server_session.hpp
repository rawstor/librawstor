#ifndef RAWRDMA_SERVER_SESSION_HPP
#define RAWRDMA_SERVER_SESSION_HPP

#include <rawrdma/qp.hpp>

#include <array>
#include <bitset>

namespace rawrdma {

class ServerSession final : public std::enable_shared_from_this<ServerSession> {
public:
    using RequestHandler =
        std::function<rawstd::Task<size_t>(const RawstorFrameIO&, void*)>;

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
    accept(const RawstorFrameRdmaConnectPayload&);
    void close(int error) noexcept { _qp->close(error); }
    int error() const noexcept { return _qp->error(); }
};

} // namespace rawrdma

#endif // RAWRDMA_SERVER_SESSION_HPP
