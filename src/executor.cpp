#include "executor.hpp"

#include "chunk_move.hpp"
#include "slot.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/logging.h>

#include <algorithm>
#include <memory>
#include <system_error>

#include <cerrno>
#include <cstring>

namespace rawstor {

namespace {

void copy_uuid(const RawstdUUID& id, uint8_t (&out)[16]) {
    memcpy(out, id.bytes, sizeof(id.bytes));
}

RawstdUUID uuid_of(const uint8_t (&bytes)[16]) {
    RawstdUUID id;
    memcpy(id.bytes, bytes, sizeof(id.bytes));
    return id;
}

RawstdUUID fresh_uuid() {
    RawstdUUID id;
    if (rawstd_uuid7_init(&id) < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    return id;
}

enum class Outcome { MOVED, SKIPPED, FAILED, CANCELLED };

// How long a chunk whose plan another run holds is waited for: the lease of
// the plan (60 s by default) and then some.
const unsigned int busy_poll_usec = 2000000;
const uint64_t busy_limit_usec = 120000000;

// One chunk: a plan, tried up to `attempts` times, then given up.
rawstd::Task<Outcome> move_chunk(
    rawio::Queue& queue, const rawstd::URI& mds, Slot& slot,
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
    const RawstdUUID& owner, unsigned int attempts,
    const std::function<bool()>& cancelled
) {
    RawstorFrameObjPlanPayload plan{};
    bool have_plan = false;
    // Not started: the chunk is left as it is.
    if (cancelled && cancelled()) {
        co_return Outcome::CANCELLED;
    }
    bool stopped = false;
    uint64_t busy_usec = 0;
    for (unsigned int attempt = 0; attempt < std::max(1u, attempts);
         ++attempt) {
        int error = 0;
        try {
            if (!have_plan) {
                plan =
                    co_await slot.plan_create(id, offset, operation_id, owner);
                have_plan = true;
            }
            ChunkMove move(queue, mds, plan, cancelled);
            co_await move.run();
            co_return Outcome::MOVED;
        } catch (const std::system_error& e) {
            error = e.code().value();
        }
        // The chunk's plan belongs to a run that is alive: its lease holds.
        // Wait for it to finish, or for the lease to lapse if it died; the
        // wait is not a failed attempt.
        if (!have_plan && error == EBUSY && busy_usec < busy_limit_usec) {
            if (cancelled && cancelled()) {
                co_return Outcome::CANCELLED;
            }
            co_await queue.timeout(busy_poll_usec);
            busy_usec += busy_poll_usec;
            --attempt;
            continue;
        }
        // Asked to stop, by the caller or by the operation: no further try.
        if (error == ECANCELED) {
            stopped = true;
            break;
        }
        // No slot of the chunk is on the location the object leaves.
        if (!have_plan && error == ENODATA) {
            co_return Outcome::SKIPPED;
        }
        rawstd_warning(
            "Chunk at %llu: attempt %u failed: %s\n",
            static_cast<unsigned long long>(offset), attempt + 1,
            strerror(error)
        );
        if (!have_plan) {
            // Nothing placed: no plan to give up.
            continue;
        }
    }
    if (have_plan) {
        try {
            ChunkMove move(queue, mds, plan);
            co_await move.abort();
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Chunk at %llu: its plan could not be given up: %s\n",
                static_cast<unsigned long long>(offset),
                strerror(e.code().value())
            );
        }
    }
    co_return stopped ? Outcome::CANCELLED : Outcome::FAILED;
}

} // namespace

namespace {

// The operation `ask` describes, carried out on every chunk of the object.
rawstd::Task<MigrateResult> run_operation(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    uint64_t size, uint64_t chunk_size, RawstorFrameObjOperationPayload ask,
    unsigned int parallel, unsigned int attempts,
    const std::function<bool()>& cancelled,
    const std::function<void(uint64_t, uint64_t)>& progress
) {
    if (chunk_size == 0 || size == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::unique_ptr<Slot> slot = co_await Slot::create(queue, mds);
    MigrateResult result;
    std::exception_ptr error;
    try {
        copy_uuid(id, ask.id);
        copy_uuid(fresh_uuid(), ask.operation_id);
        // The operation the object has, if it has one that asks for the same.
        const RawstorFrameObjOperationPayload operation =
            co_await slot->operation_start(ask);
        const RawstdUUID operation_id = uuid_of(operation.operation_id);
        const RawstdUUID owner = fresh_uuid();

        std::vector<uint64_t> offsets;
        for (uint64_t offset = 0; offset < size; offset += chunk_size) {
            offsets.push_back(offset);
        }
        const size_t width = std::max(1u, parallel);
        for (size_t first = 0; first < offsets.size(); first += width) {
            const size_t count = std::min(width, offsets.size() - first);
            std::vector<Outcome> outcomes(count, Outcome::FAILED);
            co_await rawstd::gather(count, [&](size_t i) -> rawstd::Task<void> {
                outcomes[i] = co_await move_chunk(
                    queue, mds, *slot, id, offsets[first + i], operation_id,
                    owner, attempts, cancelled
                );
            });
            for (size_t i = 0; i < count; ++i) {
                switch (outcomes[i]) {
                case Outcome::MOVED:
                    ++result.moved;
                    break;
                case Outcome::SKIPPED:
                    ++result.skipped;
                    break;
                case Outcome::FAILED:
                    result.failed.push_back(offsets[first + i]);
                    break;
                case Outcome::CANCELLED:
                    result.cancelled = true;
                    ++result.left;
                    break;
                }
            }
            if (progress) {
                progress(
                    result.moved + result.skipped + result.failed.size() +
                        result.left,
                    offsets.size()
                );
            }
        }

        // A change of the number of mirrors that did not reach every chunk
        // is given up, so that the object keeps the width it had; a
        // migration is finished all the same. Either way the object takes a
        // resize again, and another run takes the chunks up.
        try {
            if (ask.type == RAWSTOR_OBJ_OPERATION_MIRRORS &&
                (!result.failed.empty() || result.cancelled)) {
                co_await slot->operation_step(
                    RAWSTOR_CMD_OBJ_OPERATION_ABORT, id, operation_id
                );
            }
            co_await slot->operation_step(
                RAWSTOR_CMD_OBJ_OPERATION_FINISH, id, operation_id
            );
        } catch (const std::system_error& e) {
            // Another operation follows ours.
            if (e.code().value() != ESTALE) {
                throw;
            }
        }
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return result;
}

} // namespace

rawstd::Task<MigrateResult> migrate_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    uint64_t size, uint64_t chunk_size, const MigrateOptions& options
) {
    if (rawstd_uuid_is_nil(&options.from)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstorFrameObjOperationPayload ask{};
    copy_uuid(options.from, ask.from_ost);
    copy_uuid(options.to, ask.to_ost);
    ask.type = RAWSTOR_OBJ_OPERATION_MIGRATE;
    co_return co_await run_operation(
        queue, mds, id, size, chunk_size, ask, options.parallel,
        options.attempts, options.cancelled, options.progress
    );
}

rawstd::Task<MigrateResult> mirrors_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    uint64_t size, uint64_t chunk_size, const MirrorsOptions& options
) {
    if (options.width == 0 || options.width > UINT8_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstorFrameObjOperationPayload ask{};
    ask.type = RAWSTOR_OBJ_OPERATION_MIRRORS;
    ask.width = static_cast<uint8_t>(options.width);
    co_return co_await run_operation(
        queue, mds, id, size, chunk_size, ask, options.parallel,
        options.attempts, options.cancelled, options.progress
    );
}

} // namespace rawstor
