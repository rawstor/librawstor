#ifndef RAWSTOR_FILE_BACKEND_HPP
#define RAWSTOR_FILE_BACKEND_HPP

#include "blk_backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/target.h>

#include <vector>

namespace rawstor {
namespace file {

class Backend final : public rawstor::blk::Backend {
private:
    rawstd::Task<int>
    _open_object(const RawstdUUID& id, uint64_t offset, int flags) override;

    rawstd::Task<int> _open_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    ) override;

public:
    Backend(Private p, rawio::Queue& queue, const rawstd::URI& location);

    rawstd::Task<void> list_chunks(
        RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
        RawstdUUID& token, std::optional<RawstdUUID> account = std::nullopt,
        RawstdUUID version_id = {}, std::string held_by = {}
    ) override;

    rawstd::Task<void> create(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstorObjectSpec& sp,
        RawstorMemberRole member_role, const RawstdUUID& owner
    ) override;

    rawstd::Task<void> remove(
        const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset
    ) override;

    // logical size comes from the stored metadata;
    // the rest (member_role/width/chunk_size, plus the mirror consistency
    // state) lives in a companion "meta" file next to it, both inside the
    // same "<uuid>/<offset>[/<version_id>]" directory (get_target_dir()'s
    // own doc comment, file_backend.cpp; see docs/mirroring.md) -- there
    // is nowhere on a plain regular file to carve out space for this
    // without touching object data. A copy with no "meta" file (created
    // before this existed) is not trusted as legacy-CLEAN: meta() fails
    // ENOENT rather than fabricating a state.
    rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> _write_meta(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue state, const RawstorObjectConfig& config,
        const RawstorObjectBallot& promised,
        const RawstorObjectBallot& accepted, const RawstdUUID* owner
    ) override;

    // Fake snapshots: a plain copy of the live `data` and `meta` files into
    // the version's own "<uuid>/<offset>/<version_id>" directory; meta()
    // with that version_id reads the copied record. There is no
    // CoW here, so the copy costs the full object size; the caller holds
    // the write barrier for the duration (docs/mds.md, "The write
    // barrier"), which is what makes the copy a consistent point.
    rawstd::Task<void> create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> commit_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
        uint64_t size
    ) override;

    rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset) override;

    rawstd::Task<RawstorLocationInfo> info() override;
};

} // namespace file
} // namespace rawstor

#endif // RAWSTOR_FILE_BACKEND_HPP
