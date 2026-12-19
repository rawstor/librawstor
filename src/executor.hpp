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

struct MigrateOptions {
    // The location the object leaves, and the one it goes to (nil: placed by
    // the MDS).
    RawstdUUID from{};
    RawstdUUID to{};
    // How many chunks are changed at a time.
    unsigned int parallel = 1;
    // How many times a chunk is tried before its plan is given up.
    unsigned int attempts = 3;
    // Asked between chunks and while a fill waits; once it says yes no chunk
    // is started, the plans under way before their commit are given up and
    // the ones past it are finished (docs/migration.md, "Stopping a run").
    std::function<bool()> cancelled;
    // Called after each batch of chunks with the number of chunks dealt with
    // (changed, skipped, failed or left) and the number of the object's chunks.
    std::function<void(uint64_t done, uint64_t total)> progress;
};

struct MigrateResult {
    uint64_t moved = 0;
    // The chunks with no slot on the location the object leaves.
    uint64_t skipped = 0;
    // The offsets of the chunks that could not be changed.
    std::vector<uint64_t> failed;
    // The cancellation was asked for, and how many chunks it left as they
    // were: the ones not started and the ones whose plan it gave up.
    bool cancelled = false;
    uint64_t left = 0;
};

struct MirrorsOptions {
    // The number of data copies every chunk of the object is to have.
    unsigned int width = 0;
    unsigned int parallel = 1;
    unsigned int attempts = 3;
    // Asked between chunks and while a fill waits; once it says yes no chunk
    // is started, the plans under way before their commit are given up and
    // the ones past it are finished (docs/migration.md, "Stopping a run").
    std::function<bool()> cancelled;
    // Called after each batch of chunks with the number of chunks dealt with
    // (changed, skipped, failed or left) and the number of the object's chunks.
    std::function<void(uint64_t done, uint64_t total)> progress;
};

/*
 * Moves the slots of the object `id` of the MDS at `mds` off the location
 * `options.from`, one plan per chunk (docs/migration.md, "Migrating a disk").
 * The operation is recorded in the MDS, so a command repeated after a kill
 * resumes what the first one left: the plans it owned are taken over once their
 * leases lapsed.
 */
rawstd::Task<MigrateResult> migrate_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    const MigrateOptions& options
);

/*
 * Gives every chunk of the object `options.width` copies: grows the chunks
 * that have fewer and shrinks the ones that have more (docs/migration.md,
 * "Changing the number of mirrors"). Chunks that have that many are skipped.
 * A run that fails to change a chunk, or is stopped, gives the operation up, so
 * that the width of the object stays what it was; one that found another run at
 * work leaves the operation to it.
 */
rawstd::Task<MigrateResult> mirrors_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    const MirrorsOptions& options
);

} // namespace rawstor

#endif
