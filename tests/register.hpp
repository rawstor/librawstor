#ifndef RAWSTOR_TESTS_REGISTER_HPP
#define RAWSTOR_TESTS_REGISTER_HPP

#include "slot.hpp"
#include "target.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uuid.h>

#include <rawstor/target.h>

#include <algorithm>
#include <limits>
#include <system_error>
#include <vector>

#include <cerrno>

/*
 * Puts a record on one member the way a lone proposer would: the register's
 * accept under a ballot above every one the member holds. For tests that
 * need members in a given state of the chunk's configuration.
 */

namespace rawstor {
namespace tests {

// Test input for projecting a configuration onto individual member records.
struct Configuration {
    RawstorObjectConfig config{};
    std::vector<RawstorObjectMemberRole> roles;

    Configuration() = default;
    Configuration(const RawstorObjectConfig& value) : config(value) {}
};

inline RawstorObjectBallot above(const RawstorObjectMeta& meta) {
    uint64_t counter = std::max(meta.promised.counter, meta.accepted.counter);
    if (counter == std::numeric_limits<uint64_t>::max()) {
        RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
    }
    return RawstorObjectBallot{counter + 1, 1};
}

// A concurrent writer can win the ballot between reading the record and
// accepting, so the accept is retried with a fresh read.
inline constexpr unsigned int FORCE_CONFIG_ATTEMPTS = 100;

inline rawstd::Task<void> force_config(
    Slot& slot, const RawstdUUID& id, uint64_t offset, uint8_t member,
    rawstor::tests::Configuration config
) {
    for (unsigned int attempt = 0; attempt < FORCE_CONFIG_ATTEMPTS; ++attempt) {
        RawstorObjectMeta meta = (co_await slot.meta(id, offset)).front();
        if (config.roles.empty()) {
            config.roles.resize(member + 1);
            config.roles[member] = meta.config.role;
        }
        config.config.role = config.roles[member];
        if (co_await slot.sync_accept(
                id, offset, member, above(meta), RawstorObjectBallot{},
                config.config, meta
            )) {
            co_return;
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
}

// `target` addresses one chunk; `member` is a position in its meta().
inline rawstd::Task<void> force_config(
    rawio::Queue& queue, const Target& target, size_t member,
    rawstor::tests::Configuration config
) {
    for (unsigned int attempt = 0; attempt < FORCE_CONFIG_ATTEMPTS; ++attempt) {
        RawstorObjectMeta meta = (co_await target.meta(queue)).at(member);
        if (config.roles.empty()) {
            config.roles.resize(member + 1);
            config.roles[member] = meta.config.role;
        }
        config.config.role = config.roles[member];
        if (co_await target.sync_accept(
                queue, member, above(meta), RawstorObjectBallot{},
                config.config, meta
            )) {
            co_return;
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(EAGAIN);
}

/*
 * What ends a copy's LOST state besides its own resync: the end of a heal
 * (docs/multiattach.md, "Clearing LOST"). `config` names the member in-sync;
 * the copy first accepts HEALING with a heal owner, then IN_SYNC at a
 * higher epoch without an owner.
 */
inline void heal_configs(
    rawstor::tests::Configuration config, size_t member,
    rawstor::tests::Configuration& begin, rawstor::tests::Configuration& end
) {
    if (config.roles.size() <= member) {
        config.roles.resize(member + 1);
    }
    config.roles[member] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    begin = config;
    begin.config.resync_owner = 7;
    begin.roles[member] = RAWSTOR_OBJECT_MEMBER_HEALING;
    begin.config.epoch = config.config.epoch + 1;
    end = config;
    end.config.resync_owner = 0;
    end.config.epoch = begin.config.epoch + 1;
}

inline rawstd::Task<void> force_heal_end(
    rawio::Queue& queue, const Target& target, size_t member,
    const rawstor::tests::Configuration& config
) {
    rawstor::tests::Configuration begin, end;
    heal_configs(config, member, begin, end);
    co_await force_config(queue, target, member, begin);
    co_await force_config(queue, target, member, end);
}

} // namespace tests
} // namespace rawstor

#endif // RAWSTOR_TESTS_REGISTER_HPP
