#ifndef RAWSTOR_EXECUTOR_HPP
#define RAWSTOR_EXECUTOR_HPP

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <functional>
#include <vector>

#include <cstdint>

namespace rawstor {

struct MigrateResult {
    uint64_t moved = 0;
    // The chunks with no slot on the location the object leaves.
    uint64_t skipped = 0;
    // The offsets of the chunks that could not be changed.
    std::vector<uint64_t> failed;
    // The chunks a cancellation left as they were: the ones not started and
    // the ones whose plan it gave up.
    uint64_t left = 0;
};

/*
 * Moves the slots of the object `id` of the MDS at `mds` off the location
 * `from` to `to` (nil: placed by the MDS), one plan per chunk
 * (docs/migration.md, "Migrating a disk"). The operation is recorded in the
 * MDS, so a command repeated after a kill resumes what the first one left: the
 * plans it owned are taken over once their leases lapsed.
 *
 * `parallel` chunks are changed at a time, and a chunk is tried `attempts`
 * times before its plan is given up. `cancelled`, unless empty, is asked
 * between chunks and while a fill waits; once it says yes no chunk is started,
 * the plans under way before their commit are given up and the ones past it
 * are finished (docs/migration.md, "Stopping a run"). `progress`, unless
 * empty, is called after each batch of chunks with the number of chunks dealt
 * with (changed, skipped, failed or left) and the number of the object's
 * chunks.
 */
rawstd::Task<MigrateResult> migrate_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    const RawstdUUID& from, const RawstdUUID& to, unsigned int parallel,
    unsigned int attempts, const std::function<bool()>& cancelled,
    const std::function<void(uint64_t done, uint64_t total)>& progress
);

/*
 * Gives every chunk of the object `width` copies: grows the chunks that have
 * fewer and shrinks the ones that have more (docs/migration.md, "Changing the
 * number of mirrors"). Chunks that have that many are skipped. A run that fails
 * to change a chunk, or is stopped, gives the operation up, so that the width
 * of the object stays what it was; one that found another run at work leaves
 * the operation to it. The rest of the arguments are migrate_object()'s.
 */
rawstd::Task<MigrateResult> mirrors_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    unsigned int width, unsigned int parallel, unsigned int attempts,
    const std::function<bool()>& cancelled,
    const std::function<void(uint64_t done, uint64_t total)>& progress
);

} // namespace rawstor

#endif
