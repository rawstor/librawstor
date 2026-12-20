#ifndef RAWSTOR_LOCATION_HPP
#define RAWSTOR_LOCATION_HPP

#include "object.hpp"
#include "target.hpp"

#include <rawstor/location.h>
#include <rawstor/object.h>

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <functional>
#include <list>
#include <string>
#include <vector>

namespace rawstor {

// A Location addresses a backend store (or set of stores, for mirroring/
// data locality) by URI, with no UUID -- see docs/concepts.md.
// Validated once, at construction (see the constructor's own comment); no
// other method re-checks it. Lightweight, like Target: holds only `_uris`, and
// never keeps a Slot between calls -- info()/list() fan a Slot per URI out and
// back down within the one call, and create() hands the actual per-URI CREATE
// off to a fresh Target rather than doing it itself.
class Location final {
private:
    std::vector<rawstd::URI> _uris;

public:
    explicit Location(const std::vector<rawstd::URI>& uris);

    inline const std::vector<rawstd::URI>& uris() const noexcept {
        return _uris;
    }

    rawstd::Task<RawstorLocationInfo> info(rawio::Queue& queue) const;

    // The targets name their owners (docs/accounts.md). A non-empty `held_by`,
    // a location URI, lists only the objects that have a slot or a version
    // member on that location of the topology of the MDS this location names
    // (ENOENT for a location the topology does not have; EINVAL for a
    // location that is not an MDS).
    rawstd::Task<void> list(
        rawio::Queue& queue, unsigned int limit, std::list<Target>& targets,
        RawstorPaginationToken& token, const std::string& held_by = {}
    ) const;

    // One page of the location URIs of the topology of the MDS this location
    // names (exactly one mds:// URI; ENOTSUP otherwise), in ascending order of
    // their topology ids. `token` resumes the listing like list()'s: empty to
    // start, and empty again on return once nothing is left.
    // `ids` receives the topology id of each, in the same order.
    rawstd::Task<void> locations(
        rawio::Queue& queue, unsigned int limit,
        std::vector<std::string>& locations, std::vector<RawstdUUID>& ids,
        RawstorPaginationToken& token
    ) const;

    // Moves every slot off the entry of the topology that `from` names, by its
    // location URI or its topology id (UUID): each object that has a slot or a
    // version member there is migrated, with the MDS placing the new members.
    // The result adds up the objects' own, as Target::migrate() reports them;
    // `failed` holds the offsets of the chunks of every object, and an object
    // whose versions are on the location is reported by its chunks that did
    // not move. A run that was stopped or interrupted is repeated by calling
    // again. `progress` is told the number of objects dealt with and the
    // number found. ENOENT for an entry the topology does not have, ENOTSUP
    // for a location that is not one MDS. With `dead` the entry is gone for
    // good (Target::migrate()): its copies are left where they are.
    rawstd::Task<MigrateResult> drain(
        rawio::Queue& queue, const std::string& from, unsigned int parallel,
        unsigned int attempts, const std::function<bool()>& cancelled,
        const std::function<void(uint64_t done, uint64_t total)>& progress,
        bool dead = false
    ) const;

    // Creates a new object at this location under a fresh UUID v7 and
    // returns the Target addressing it.
    rawstd::Task<Target>
    create(rawio::Queue& queue, const RawstorObjectSpec& sp) const;

    // Same, but under the caller-supplied UUID.
    rawstd::Task<Target> create(
        rawio::Queue& queue, const RawstdUUID& uuid, const RawstorObjectSpec& sp
    ) const;
};

} // namespace rawstor

#endif // RAWSTOR_LOCATION_HPP
