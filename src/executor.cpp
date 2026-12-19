#include "executor.hpp"

#include "chunk_move.hpp"
#include "mds_backend.hpp"
#include "slot.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/logging.h>

#include <algorithm>
#include <chrono>
#include <memory>
#include <optional>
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
const std::chrono::seconds busy_limit{120};

// Releases the copies ended plans of the object have left behind, whoever ran
// them. A copy that cannot be released now stays listed for a later run.
rawstd::Task<void>
release_leftovers(rawio::Queue& queue, Slot& mds, const RawstdUUID& id) {
    for (const mds::WireRelease& release : co_await mds.plan_releases(id)) {
        // An OST the topology no longer has cannot be asked.
        if (release.slot.location.empty()) {
            continue;
        }
        std::unique_ptr<Slot> member;
        std::exception_ptr error;
        try {
            member =
                co_await Slot::create(queue, mds::slot_location(release.slot));
            try {
                co_await member->release(id, release.offset, release.plan_id);
            } catch (const std::system_error& e) {
                if (e.code().value() != ENOENT) {
                    throw;
                }
            }
            co_await mds.plan_released(release.plan_id, release.slot.ost_id);
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Release at %s left for a later run: %s\n",
                release.slot.location.c_str(), strerror(e.code().value())
            );
        }
        if (member) {
            co_await member->close();
        }
    }
}

// One chunk: a plan, tried up to `attempts` times, then given up. `busy` is set
// once the chunk is found to be another run's.
rawstd::Task<Outcome> move_chunk(
    rawio::Queue& queue, const rawstd::URI& mds, Slot& slot,
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
    const RawstdUUID& owner, const RawstdUUID& account, unsigned int attempts,
    const std::function<bool()>& cancelled, bool& busy
) {
    RawstorFrameObjPlanPayload plan{};
    bool have_plan = false;
    // Not started: the chunk is left as it is.
    if (cancelled && cancelled()) {
        co_return Outcome::CANCELLED;
    }
    bool stopped = false;
    // Whether the chunk was found to be another run's, and that run may still
    // be at work. A plan taken over from a lapsed lease says it is not.
    struct Foreign {
        bool& busy;
        bool value = false;
        ~Foreign() { busy = busy || value; }
    } foreign{busy};
    std::optional<std::chrono::steady_clock::time_point> busy_until;
    for (unsigned int attempt = 0; attempt < std::max(1u, attempts);
         ++attempt) {
        int error = 0;
        try {
            if (!have_plan) {
                plan =
                    co_await slot.plan_create(id, offset, operation_id, owner);
                have_plan = true;
                if (plan.generation > 1) {
                    foreign.value = false;
                }
            }
            ChunkMove move(queue, mds, plan, cancelled);
            co_await move.run(account);
            co_return Outcome::MOVED;
        } catch (const std::system_error& e) {
            error = e.code().value();
        }
        // The chunk's plan belongs to a run that is alive: its lease holds.
        // Wait for it to finish, or for the lease to lapse if it died; the
        // wait is not a failed attempt.
        if (!have_plan && error == EBUSY) {
            foreign.value = true;
            const auto now = std::chrono::steady_clock::now();
            if (!busy_until) {
                busy_until = now + busy_limit;
            }
            if (cancelled && cancelled()) {
                co_return Outcome::CANCELLED;
            }
            if (now < *busy_until) {
                co_await queue.timeout(busy_poll_usec);
                --attempt;
                continue;
            }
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
        // Asked to stop while the try failed: the next would fail as late.
        if (cancelled && cancelled()) {
            stopped = true;
            break;
        }
        rawstd_warning(
            "Chunk at %llu: attempt %u failed: %s\n",
            static_cast<unsigned long long>(offset), attempt + 1,
            strerror(error)
        );
        // The plan this run holds is not the chunk's any more: the next
        // attempt asks for the one it has now. The last one keeps the plan,
        // to give it up.
        if (error == ESTALE && attempt + 1 < std::max(1u, attempts)) {
            have_plan = false;
        }
    }
    if (have_plan) {
        try {
            ChunkMove move(queue, mds, plan);
            // A plan found past its commit is completed, not given up.
            if (!co_await move.abort() &&
                plan.state == RAWSTOR_OBJ_PLAN_CREATED) {
                co_return Outcome::MOVED;
            }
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
    RawstorFrameObjOperationPayload ask, unsigned int parallel,
    unsigned int attempts, const std::function<bool()>& cancelled,
    const std::function<void(uint64_t, uint64_t)>& progress
) {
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
        // Whose the object is; no transfer changes it while the operation is
        // there.
        const RawstdUUID account = uuid_of(operation.account_id);
        // Frees the locations earlier plans have left before placing anew.
        co_await release_leftovers(queue, *slot, id);

        // Read once the operation is there: no resize changes it from here.
        const mds::WireShape shape = co_await slot->resolve_shape(id);
        const uint64_t size = shape.size;
        const uint64_t chunk_size = shape.chunk_size;
        if (chunk_size == 0 || size == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        // Whether a chunk was found to be another run's.
        bool busy = false;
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
                    owner, account, attempts, cancelled, busy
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

        co_await release_leftovers(queue, *slot, id);

        // A change of the number of mirrors that did not reach every chunk
        // is given up, so that the object keeps the width it had; a
        // migration is finished all the same. Either way the object takes a
        // resize again, and another run takes the chunks up. An operation
        // another run works on too is that run's to end.
        const bool incomplete = !result.failed.empty() || result.cancelled;
        if (!busy || !incomplete) {
            try {
                if (ask.type == RAWSTOR_OBJ_OPERATION_MIRRORS && incomplete) {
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
            // Another run of the same change may have given it up: its
            // FINISH answers as ours does, and the width tells them apart.
            if (ask.type == RAWSTOR_OBJ_OPERATION_MIRRORS && !incomplete &&
                (co_await slot->resolve_shape(id)).width != ask.width) {
                RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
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
    const MigrateOptions& options
) {
    if (rawstd_uuid_is_nil(&options.from)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstorFrameObjOperationPayload ask{};
    copy_uuid(options.from, ask.from_ost);
    copy_uuid(options.to, ask.to_ost);
    ask.type = RAWSTOR_OBJ_OPERATION_MIGRATE;
    co_return co_await run_operation(
        queue, mds, id, ask, options.parallel, options.attempts,
        options.cancelled, options.progress
    );
}

rawstd::Task<MigrateResult> mirrors_object(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    const MirrorsOptions& options
) {
    if (options.width == 0 || options.width > UINT8_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstorFrameObjOperationPayload ask{};
    ask.type = RAWSTOR_OBJ_OPERATION_MIRRORS;
    ask.width = static_cast<uint8_t>(options.width);
    co_return co_await run_operation(
        queue, mds, id, ask, options.parallel, options.attempts,
        options.cancelled, options.progress
    );
}

} // namespace rawstor
