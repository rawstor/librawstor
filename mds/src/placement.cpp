#include <mds/placement.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>
#include <rawstd/logging.hpp>
#include <rawstd/uuid.h>

#include <algorithm>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include <cerrno>
#include <cmath>
#include <cstring>

namespace {

using rawstor::mdsserver::TopologyOST;

/* Domain-vs-leaf inputs must never collide on equal names. */
constexpr uint8_t TAG_DOMAIN = 0xd0;
constexpr uint8_t TAG_LEAF = 0x1f;

struct Domain {
    std::string key;
    uint64_t weight = 0; /* aggregated over the leaves */
    std::vector<const TopologyOST*> leaves;
};

uint64_t hrw_hash(
    uint8_t tag, uint64_t seed, const RawstdUUID& id, const uint64_t* index,
    const std::string& name
) {
    std::vector<unsigned char> buf;
    buf.reserve(1 + sizeof(seed) + sizeof(id.bytes) + 8 + name.size());

    buf.push_back(tag);
    for (unsigned i = 0; i < 8; ++i) {
        buf.push_back(static_cast<unsigned char>(seed >> (8 * i)));
    }
    buf.insert(buf.end(), id.bytes, id.bytes + sizeof(id.bytes));
    if (index != nullptr) {
        for (unsigned i = 0; i < 8; ++i) {
            buf.push_back(static_cast<unsigned char>(*index >> (8 * i)));
        }
    }
    buf.insert(buf.end(), name.begin(), name.end());

    return rawstd_hash_stable(buf.data(), buf.size());
}

/*
 * Weighted rendezvous score: u uniform in (0,1) from the hash, the winner
 * is the largest -w/ln(u). Zero weights are filtered out before scoring.
 */
double hrw_score(uint64_t hash, uint64_t weight) {
    double u = (static_cast<double>(hash) + 0.5) / 18446744073709551616.0;
    return -static_cast<double>(weight) / std::log(u);
}

} // namespace

namespace rawstor {
namespace mdsserver {

std::vector<PlacementSlot> place(
    const Topology& topology, const RawstdUUID& id, uint64_t index,
    const PlacementPolicy& policy
) {
    if (policy.width == 0) {
        rawstd_error("Placement width 0\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    /* std::map: deterministic iteration for equal inputs. */
    std::map<std::string, Domain> domains;
    for (const TopologyOST& ost : topology.osts()) {
        if (ost.weight == 0) {
            continue;
        }
        std::string key = ost.domain(policy.failure_domain);
        Domain& d = domains[key];
        d.key = key;
        d.weight += ost.weight;
        d.leaves.push_back(&ost);
    }

    /* Unsatisfiable topology hard-fails: never under-protect silently. */
    if (domains.size() < policy.width) {
        rawstd_error(
            "Unsatisfiable placement: %zu populated failure domains, "
            "width %u\n",
            domains.size(), policy.width
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    const bool index_in_key = policy.stripe_width != 1;
    const uint64_t* chunk_index = index_in_key ? &index : nullptr;

    std::vector<const Domain*> pool;
    pool.reserve(domains.size());
    for (const auto& i : domains) {
        pool.push_back(&i.second);
    }

    /*
     * A partial stripe pins a pool of max(K, width) domains per object;
     * chunks then spread within it. K=1 degenerates to a pool of exactly
     * width domains — every chunk on the same OSTs. K=all keeps every
     * domain in play.
     */
    auto rank = [&](uint8_t tag, const uint64_t* idx) {
        return [&, tag, idx](const Domain* a, const Domain* b) {
            double sa = hrw_score(
                hrw_hash(tag, policy.seed, id, idx, a->key), a->weight
            );
            double sb = hrw_score(
                hrw_hash(tag, policy.seed, id, idx, b->key), b->weight
            );
            if (sa != sb) {
                return sa > sb;
            }
            return a->key < b->key;
        };
    };

    if (policy.stripe_width != STRIPE_ALL) {
        size_t pool_size = static_cast<size_t>(
            std::max<uint64_t>(policy.stripe_width, policy.width)
        );
        if (pool_size < pool.size()) {
            std::partial_sort(
                pool.begin(), pool.begin() + pool_size, pool.end(),
                rank(TAG_DOMAIN, nullptr)
            );
            pool.resize(pool_size);
        }
    }

    std::partial_sort(
        pool.begin(), pool.begin() + policy.width, pool.end(),
        rank(TAG_DOMAIN, chunk_index)
    );

    std::vector<PlacementSlot> ret;
    ret.reserve(policy.width);

    for (unsigned slot = 0; slot < policy.width; ++slot) {
        const Domain& domain = *pool[slot];

        const TopologyOST* best = nullptr;
        double best_score = 0;
        for (const TopologyOST* leaf : domain.leaves) {
            RawstdUUIDString s;
            rawstd_uuid_to_string(&leaf->id, &s);
            double leaf_score = hrw_score(
                hrw_hash(TAG_LEAF, policy.seed, id, chunk_index, s),
                leaf->weight
            );
            if (best == nullptr || leaf_score > best_score) {
                best = leaf;
                best_score = leaf_score;
            }
        }

        ret.push_back(
            PlacementSlot{
                static_cast<uint8_t>(slot),
                best->id,
            }
        );
    }

    return ret;
}

} // namespace mdsserver
} // namespace rawstor

namespace {

rawstor::mdsserver::Topology select_role(
    const rawstor::mdsserver::Topology& topology, rawstor::mdsserver::Role role
) {
    rawstor::mdsserver::Topology result;
    for (const auto& backend : topology.osts()) {
        if (backend.supports(role)) {
            result.add(backend);
        }
    }
    return result;
}

rawstor::mdsserver::Topology exclude_domain(
    const rawstor::mdsserver::Topology& topology, const std::string& domain,
    rawstor::mdsserver::Level level
) {
    rawstor::mdsserver::Topology result;
    for (const auto& backend : topology.osts()) {
        if (backend.domain(level) != domain) {
            result.add(backend);
        }
    }
    return result;
}

const TopologyOST&
backend_of(const rawstor::mdsserver::Topology& topology, const RawstdUUID& id) {
    for (const auto& backend : topology.osts()) {
        if (rawstd_uuid_cmp(&id, &backend.id) == 0) {
            return backend;
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
}

// A witness must leave enough distinct DATA domains, outside those the chunk
// already occupies, for the `needed` data slots still to place.
rawstor::mdsserver::Topology witness_candidates(
    const rawstor::mdsserver::Topology& topology,
    const rawstor::mdsserver::PlacementPolicy& policy,
    const std::set<std::string>& occupied, size_t needed
) {
    const auto data = select_role(topology, rawstor::mdsserver::Role::Data);
    std::set<std::string> data_domains;
    for (const auto& backend : data.osts()) {
        const auto domain = backend.domain(policy.failure_domain);
        if (backend.weight != 0 && !occupied.contains(domain)) {
            data_domains.insert(domain);
        }
    }
    rawstor::mdsserver::Topology result;
    for (const auto& backend : topology.osts()) {
        const auto domain = backend.domain(policy.failure_domain);
        if (backend.weight != 0 &&
            backend.supports(rawstor::mdsserver::Role::Witness) &&
            !occupied.contains(domain) &&
            data_domains.size() - data_domains.count(domain) >= needed) {
            result.add(backend);
        }
    }
    return result;
}
} // namespace

namespace rawstor {
namespace mdsserver {

std::vector<PlacementSlot> place_chunk(
    const Topology& topology, const RawstdUUID& id, uint64_t index,
    const PlacementPolicy& policy, const std::vector<PlacementSlot>& kept
) {
    if (policy.width == 0 || policy.width > UINT8_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const bool even = policy.width % 2 == 0;

    // The domains the kept members occupy, and which slots they fill.
    std::set<std::string> occupied;
    std::set<uint8_t> filled;
    std::optional<std::string> kept_witness_domain;
    for (const PlacementSlot& slot : kept) {
        if (slot.slot_index > policy.width ||
            (slot.slot_index == policy.width && !even) ||
            !filled.insert(slot.slot_index).second) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        std::string domain =
            backend_of(topology, slot.ost_id).domain(policy.failure_domain);
        if (slot.slot_index == policy.width) {
            kept_witness_domain = domain;
        }
        if (!occupied.insert(domain).second) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }
    auto vacant = [&](const Topology& from) {
        Topology ret = from;
        for (const std::string& domain : occupied) {
            ret = exclude_domain(ret, domain, policy.failure_domain);
        }
        return ret;
    };
    // The data slots to place take the indices the kept members leave.
    std::vector<uint8_t> missing;
    for (unsigned i = 0; i < policy.width; ++i) {
        if (!filled.contains(static_cast<uint8_t>(i))) {
            missing.push_back(static_cast<uint8_t>(i));
        }
    }
    const bool witness_missing = even && !kept_witness_domain;
    if (missing.empty() && !witness_missing) {
        return {};
    }
    auto numbered = [&](std::vector<PlacementSlot> slots) {
        for (size_t i = 0; i < slots.size(); ++i) {
            slots[i].slot_index = missing[i];
        }
        return slots;
    };
    auto member_policy = policy;
    member_policy.width = static_cast<unsigned>(missing.size());

    auto data = select_role(topology, Role::Data);
    if (!even) {
        if (policy.stripe_width == STRIPE_ALL || policy.stripe_width == 1 ||
            occupied.empty()) {
            return numbered(place(vacant(data), id, index, member_policy));
        }
        // The pool of K domains holds the kept members too: only what is
        // left of it is taken, by the object alone, and the slots are then
        // spread within the pool by the chunk.
        const Topology vacant_data = vacant(data);
        std::set<std::string> free_domains;
        for (const auto& backend : vacant_data.osts()) {
            if (backend.weight != 0) {
                free_domains.insert(backend.domain(policy.failure_domain));
            }
        }
        const auto fresh = std::min<uint64_t>(
            std::max<uint64_t>(
                policy.stripe_width > occupied.size()
                    ? policy.stripe_width - occupied.size()
                    : 0,
                missing.size()
            ),
            free_domains.size()
        );
        auto pinned = policy;
        pinned.stripe_width = 1;
        pinned.width = static_cast<unsigned>(fresh);
        std::set<std::string> pool = occupied;
        for (const auto& seed : place(vacant_data, id, 0, pinned)) {
            pool.insert(
                backend_of(topology, seed.ost_id).domain(policy.failure_domain)
            );
        }
        Topology pooled;
        for (const auto& backend : vacant_data.osts()) {
            if (pool.contains(backend.domain(policy.failure_domain))) {
                pooled.add(backend);
            }
        }
        member_policy.stripe_width = STRIPE_ALL;
        return numbered(place(pooled, id, index, member_policy));
    }
    Topology eligible = topology;
    if (policy.stripe_width != STRIPE_ALL) {
        // Pin a pool that can satisfy both roles before filling extra domains.
        auto pinned = policy;
        pinned.stripe_width = 1;
        std::set<std::string> pool = occupied;
        std::string witness_domain;
        if (kept_witness_domain) {
            witness_domain = *kept_witness_domain;
        } else {
            auto witness_policy = pinned;
            witness_policy.width = 1;
            const auto witness =
                place(
                    witness_candidates(
                        topology, policy, occupied, missing.size()
                    ),
                    id, 0, witness_policy
                )
                    .front();
            witness_domain = backend_of(topology, witness.ost_id)
                                 .domain(policy.failure_domain);
            pool.insert(witness_domain);
        }
        if (!missing.empty()) {
            pinned.width = member_policy.width;
            const auto seeds = place(
                vacant(
                    exclude_domain(data, witness_domain, policy.failure_domain)
                ),
                id, 0, pinned
            );
            for (const auto& seed : seeds) {
                pool.insert(backend_of(topology, seed.ost_id)
                                .domain(policy.failure_domain));
            }
        }
        Topology remaining;
        std::set<std::string> remaining_domains;
        for (const auto& backend : topology.osts()) {
            const auto domain = backend.domain(policy.failure_domain);
            if (backend.weight != 0 && !pool.contains(domain)) {
                remaining.add(backend);
                remaining_domains.insert(domain);
            }
        }
        const auto wanted =
            std::max<uint64_t>(policy.stripe_width, policy.width + 1);
        const auto extra = std::min<uint64_t>(
            wanted > pool.size() ? wanted - pool.size() : 0,
            remaining_domains.size()
        );
        if (extra != 0) {
            pinned.width = static_cast<unsigned>(extra);
            for (const auto& seed : place(remaining, id, 0, pinned)) {
                pool.insert(backend_of(topology, seed.ost_id)
                                .domain(policy.failure_domain));
            }
        }
        eligible = Topology();
        for (const auto& backend : topology.osts()) {
            if (pool.contains(backend.domain(policy.failure_domain))) {
                eligible.add(backend);
            }
        }
    }
    if (policy.stripe_width != 1) {
        member_policy.stripe_width = STRIPE_ALL;
    }
    std::vector<PlacementSlot> slots;
    std::string witness_domain;
    std::optional<PlacementSlot> witness;
    if (kept_witness_domain) {
        witness_domain = *kept_witness_domain;
    } else {
        auto witness_policy = member_policy;
        witness_policy.width = 1;
        witness =
            place(
                witness_candidates(eligible, policy, occupied, missing.size()),
                id, index, witness_policy
            )
                .front();
        witness_domain =
            backend_of(eligible, witness->ost_id).domain(policy.failure_domain);
    }
    if (!missing.empty()) {
        slots = numbered(place(
            vacant(exclude_domain(
                select_role(eligible, Role::Data), witness_domain,
                policy.failure_domain
            )),
            id, index, member_policy
        ));
    }
    if (witness) {
        witness->slot_index = static_cast<uint8_t>(policy.width);
        slots.push_back(*witness);
    }
    return slots;
}

} // namespace mdsserver
} // namespace rawstor
