#ifndef RAWSTOR_EXECUTOR_HPP
#define RAWSTOR_EXECUTOR_HPP

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <vector>

#include <cstdint>

namespace rawstor {

struct MigrateOptions {
    // The location the object leaves, and the one it goes to (nil: placed by
    // the MDS).
    RawstdUUID from{};
    RawstdUUID to{};
    // How many chunks are changed at a time.
    unsigned int parallel = 1;
    // How many times a chunk is tried before its plan is given up.
    unsigned int attempts = 3;
};

struct MigrateResult {
    uint64_t moved = 0;
    // The chunks with no slot on the location the object leaves.
    uint64_t skipped = 0;
    // The offsets of the chunks that could not be changed.
    std::vector<uint64_t> failed;
};

/*
 * Moves the slots of the object `id` of the MDS at `mds` off the location
 * `options.from`, one plan per chunk (docs/migration.md, "Migrating a disk").
 * The operation is recorded in the MDS, so a command repeated after a kill
 * takes over what the first one left: the plans it owned are resumed.
 */
rawstd::Task<MigrateResult> migrate_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    uint64_t size, uint64_t chunk_size, const MigrateOptions& options
);

} // namespace rawstor

#endif
