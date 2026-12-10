#include "membership_source.hpp"

#include "slot.hpp"

#include <exception>
#include <memory>

namespace rawstor {

rawstd::Task<mds::WireChunkMembership> MembershipSource::resolve(
    rawio::Queue& queue, uint64_t offset, const RawstdUUID& revision
) const {
    std::unique_ptr<Slot> slot = co_await Slot::create(queue, _mds);
    mds::WireChunkMembership ret;
    std::exception_ptr error;
    try {
        ret = co_await slot->resolve_membership(_id, offset, revision);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

} // namespace rawstor
