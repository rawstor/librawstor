#ifndef RAWSTOR_MDS_PLACEMENT_HPP
#define RAWSTOR_MDS_PLACEMENT_HPP

#include "topology.hpp"

#include <rawstd/uuid.h>

#include <cstdint>
#include <vector>

namespace rawstor {
namespace mdsserver {

/* K = STRIPE_ALL spreads every chunk independently (Ceph-like). */
constexpr uint64_t STRIPE_ALL = 0;

struct PlacementPolicy {
    unsigned width;        /* DATA copies per chunk: mirror R | ec k+m */
    Level failure_domain;  /* level at which slots must differ */
    uint64_t stripe_width; /* K; 1 = object-local, STRIPE_ALL = spread */
    uint64_t seed;
};

struct PlacementSlot {
    uint8_t slot_index;
    RawstdUUID ost_id;
};

/*
 * Deterministic placement generator (docs/mds.md, "Placement
 * function"): weighted rendezvous (HRW) over the topology tree. Used only
 * at create/grow and rebalance/recovery; the MDS layout stays authoritative.
 *
 * The stripe_width knob is the HRW key shape:
 *   K=1    keys carry the object only: every chunk lands on the same OSTs
 *   K=all  keys carry (id, index): every chunk is independent
 *   K      an object-pinned pool of max(K, width) domains, chunks spread
 *          by (id, index) within it
 *
 * Slots are placed in width distinct failure domains; an unsatisfiable
 * policy (fewer populated domains than width) hard-fails with EINVAL —
 * never a silently under-protected placement.
 */
std::vector<PlacementSlot> place(
    const Topology& topology, const RawstdUUID& id, uint64_t index,
    const PlacementPolicy& policy
);

// Place DATA members on data-capable backends, followed by one witness for
// an even data width. All members occupy distinct policy failure domains;
// both roles use weighted HRW over role-eligible backends. Witness selection
// reserves enough other DATA domains to satisfy the requested width.
//
// `kept` are the members the chunk already has, by the slot they fill in the
// chunk of `policy.width` DATA slots (a witness fills slot `width`, an odd
// width has none): only the slots they leave are placed and returned, in the
// failure domains none of them is in, with the key shapes of `stripe_width`,
// so a K=1 object's added slots, like its new chunks, land on the same OSTs.
// With none, the whole chunk is placed. A change of members is a placement of
// the chunk it ends up as: a member that leaves is not in `kept`, and the
// slot it filled is placed again. Fewer free domains than slots to place
// hard-fail with EINVAL, a kept OST the topology does not have with ENOENT.
std::vector<PlacementSlot> place_chunk(
    const Topology& topology, const RawstdUUID& id, uint64_t index,
    const PlacementPolicy& policy, const std::vector<PlacementSlot>& kept = {}
);

} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_PLACEMENT_HPP
