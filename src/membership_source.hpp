#ifndef RAWSTOR_MEMBERSHIP_SOURCE_HPP
#define RAWSTOR_MEMBERSHIP_SOURCE_HPP

#include "wire_membership.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <vector>

#include <cstdint>

namespace rawstor {

// Where the memberships of one mds:// object come from, kept past the open
// that resolved its members to URIs: the MDS the target was opened through, the
// object's id, and the membership record each chunk had published when the
// object was opened (in chunk order). A writer asks for the record of a
// revision it meets in a register by connecting to that MDS, asking and
// closing again; it keeps the address it was given and no other.
class MembershipSource final {
private:
    rawstd::URI _mds;
    RawstdUUID _id;
    std::vector<mds::WireChunkMembership> _published;

public:
    MembershipSource(
        rawstd::URI mds, const RawstdUUID& id,
        std::vector<mds::WireChunkMembership> published
    ) :
        _mds(std::move(mds)),
        _id(id),
        _published(std::move(published)) {}

    const RawstdUUID& id() const noexcept { return _id; }

    // The record chunk `index` had published when the object was opened, or
    // nullptr for a chunk the object does not have.
    const mds::WireChunkMembership* published(size_t index) const noexcept {
        return index < _published.size() ? &_published[index] : nullptr;
    }

    // The record of the chunk at `offset` by its exact `revision`. Throws what
    // the MDS answers (ESTALE for a revision the chunk does not have, ENOENT
    // for a chunk it does not know) or a connection error.
    rawstd::Task<mds::WireChunkMembership> resolve(
        rawio::Queue& queue, uint64_t offset, const RawstdUUID& revision
    ) const;
};

} // namespace rawstor

#endif
