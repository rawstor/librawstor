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

struct MirrorsOptions {
    // The number of data copies every chunk of the object is to have.
    unsigned int width = 0;
    unsigned int parallel = 1;
    unsigned int attempts = 3;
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

/*
 * Gives every chunk of the object `options.width` copies: grows the chunks
 * that have fewer and shrinks the ones that have more (docs/migration.md,
 * "Changing the number of mirrors"). Chunks that have that many are skipped.
 * A run that leaves chunks unchanged gives the operation up, so that the width
 * of the object stays what it was.
 */
rawstd::Task<MigrateResult> mirrors_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    uint64_t size, uint64_t chunk_size, const MirrorsOptions& options
);

} // namespace rawstor

#endif
