#include <mds/ballot_box.hpp>

#include <random>

namespace rawstor {
namespace mdsserver {

BallotBox::BallotBox() {
    std::random_device rd;
    _next = (static_cast<uint64_t>(rd()) << 32) | rd();
}

uint64_t BallotBox::post(const RawstdUUID& ost, const OstBallot& ballot) {
    std::lock_guard<std::mutex> guard(_mutex);
    const uint64_t request = ++_next;
    Pending& pending = _pending[request];
    pending.ost = ost;
    pending.ballot = ballot;
    pending.ballot.request = request;
    return request;
}

std::vector<OstBallot> BallotBox::take(const RawstdUUID& ost, size_t limit) {
    std::lock_guard<std::mutex> guard(_mutex);
    std::vector<OstBallot> ret;
    for (auto& [request, pending] : _pending) {
        if (ret.size() == limit) {
            break;
        }
        if (!pending.taken && rawstd_uuid_cmp(&pending.ost, &ost) == 0) {
            pending.taken = true;
            ret.push_back(pending.ballot);
        }
    }
    return ret;
}

void BallotBox::vote(const RawstdUUID& ost, const OstVote& vote) {
    std::lock_guard<std::mutex> guard(_mutex);
    auto it = _pending.find(vote.request);
    if (it != _pending.end() && rawstd_uuid_cmp(&it->second.ost, &ost) == 0) {
        it->second.vote = vote;
    }
}

std::optional<OstVote> BallotBox::collect(uint64_t request) {
    std::lock_guard<std::mutex> guard(_mutex);
    auto it = _pending.find(request);
    if (it == _pending.end() || !it->second.vote) {
        return std::nullopt;
    }
    std::optional<OstVote> ret = std::move(it->second.vote);
    _pending.erase(it);
    return ret;
}

void BallotBox::withdraw(uint64_t request) {
    std::lock_guard<std::mutex> guard(_mutex);
    _pending.erase(request);
}

} // namespace mdsserver
} // namespace rawstor
