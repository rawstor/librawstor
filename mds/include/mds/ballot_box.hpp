#ifndef RAWSTOR_MDS_BALLOT_BOX_HPP
#define RAWSTOR_MDS_BALLOT_BOX_HPP

#include "ost_registration.hpp"

#include <rawstd/uuid.h>

#include <map>
#include <mutex>
#include <optional>
#include <vector>

#include <cstddef>
#include <cstdint>

namespace rawstor {
namespace mdsserver {

/*
 * The register requests waiting for their OSTs to ask for them, and the answers
 * they brought (docs/migration.md, "Plans the MDS ends"): posted by the
 * PlanEnder, taken and answered through whichever worker serves the OST. Kept
 * in memory only. Thread-safe.
 */
class BallotBox final {
private:
    struct Pending {
        RawstdUUID ost;
        OstBallot ballot;
        bool taken = false;
        std::optional<OstVote> vote;
    };

    std::mutex _mutex;
    // Drawn at random, so that a vote on a request of an earlier run of the
    // MDS matches none of this one.
    uint64_t _next;
    std::map<uint64_t, Pending> _pending;

public:
    BallotBox();
    BallotBox(const BallotBox&) = delete;
    BallotBox& operator=(const BallotBox&) = delete;

    // Files `ballot` for `ost`; the name it is collected by.
    uint64_t post(const RawstdUUID& ost, const OstBallot& ballot);

    // The requests of `ost` not handed out yet, at most `limit` of them.
    std::vector<OstBallot> take(const RawstdUUID& ost, size_t limit);

    // The answer of `ost`; one on a request that is not its own, or no longer
    // waited for, is dropped.
    void vote(const RawstdUUID& ost, const OstVote& vote);

    // The answer of the request, which is then forgotten; none yet: nullopt.
    std::optional<OstVote> collect(uint64_t request);

    // Forgets a request that is waited for no longer.
    void withdraw(uint64_t request);
};

} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_BALLOT_BOX_HPP
