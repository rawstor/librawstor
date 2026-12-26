#ifndef RAWSTOR_MDS_PLAN_ENDER_HPP
#define RAWSTOR_MDS_PLAN_ENDER_HPP

#include "store.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uuid.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace rawstor {
namespace mdsserver {

/*
 * Ends the plans dead runs have left (docs/migration.md, "Plans the MDS
 * ends"), on a thread of its own: it proposes the decisions of the chunks'
 * registers, and the OSTs that hold the members accept them as they ask the
 * MDS for work. One per store. stop() ends loop() and may be called from any
 * thread.
 */
class PlanEnder final {
private:
    class Acceptors;

    ObjectStore& _store;
    std::unique_ptr<rawio::Queue> _queue;
    std::atomic<bool> _stop{false};
    // The owner and the operation id of what it takes over.
    RawstdUUID _id{};
    // By plan id: the plans being ended, and when one that could not be is
    // tried again.
    std::unordered_set<std::string> _active;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point>
        _not_before;

    rawstd::Task<void> _run();
    void _scan();
    rawstd::DetachedTask _end(RawstdUUID plan_id);
    rawstd::Task<void> _decide(const Plan& plan);

public:
    // `store` must outlive this.
    explicit PlanEnder(ObjectStore& store);
    PlanEnder(const PlanEnder&) = delete;
    PlanEnder& operator=(const PlanEnder&) = delete;
    ~PlanEnder();

    void loop();
    void stop() noexcept { _stop = true; }
};

} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_PLAN_ENDER_HPP
