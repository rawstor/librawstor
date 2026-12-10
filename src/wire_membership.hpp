#ifndef RAWSTOR_WIRE_MEMBERSHIP_HPP
#define RAWSTOR_WIRE_MEMBERSHIP_HPP

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/target.h>

#include <string>
#include <vector>

#include <cstdint>

namespace rawstor {
namespace mds {

struct WireSlot {
    uint8_t slot_index;
    RawstdUUID ost_id;
    std::string location; /* location URI; empty = unresolved */
    RawstorMemberRole member_role = RAWSTOR_MEMBER_DATA;
    bool voter = false;
    bool prev_voter = false;
};

/* The member's bare location of a slot (the scheme an MDS keeps for an OST
 * is `mds`, the member itself is reached as `ost`). Throws EIO for a slot
 * the MDS could not resolve. */
inline rawstd::URI slot_location(const WireSlot& slot) {
    if (slot.location.empty()) {
        rawstd_error("Chunk slot without a resolved OST location\n");
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    rawstd::URI location(slot.location);
    if (location.scheme() == "mds") {
        return rawstd::URI("ost" + location.str().substr(3));
    }
    return location;
}

/* A chunk's membership record, as RESOLVE_OBJECT names it (a nil revision:
 * none). */
struct WireMembership {
    RawstdUUID revision{};
    RawstorObjectMembershipPhase phase = RAWSTOR_OBJECT_PHASE_SETTLED;
    RawstdUUID plan_id{};
};

/* One chunk's membership record with its slots, by exact revision. */
struct WireChunkMembership {
    WireMembership membership;
    std::vector<WireSlot> slots;
};

} // namespace mds
} // namespace rawstor

#endif
