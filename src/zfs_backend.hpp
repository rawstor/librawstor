#ifndef RAWSTOR_ZFS_BACKEND_HPP
#define RAWSTOR_ZFS_BACKEND_HPP

#include "blk_backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/target.h>

#include <string>
#include <vector>

namespace rawstor {
namespace zfs {

/*
 * ZFS zvol storage backend.
 *
 * Location URI: zfs://<pool>[/<dataset>]
 *   Example:    zfs://tank/rawstor
 *
 * Each object is a zvol created under the parent dataset, named after its
 * UUID -- self-describing (docs/mds.md, "Chunk identity"): `id` is the
 * volume's own id for every one of its chunks, `offset` disambiguates
 * which one, as an explicit ":<offset>" dataset-name suffix (0 for a
 * plain object, same as every other chunk; hex, like every other offset
 * this codebase carries in a physical name or a target URI's own path
 * segment). Zvol dataset: <parent_dataset>/<uuid>:<offset>. Device path:
 * /dev/zvol/<parent_dataset>/<uuid>:<offset>.
 *
 * A non-nil `version_id` names that version's own native snapshot:
 * <dataset>@s<version_id> / /dev/zvol/.../<uuid>:<offset>@s<version_id> --
 * the "@s<id>" name is the version key itself, nothing stored twice.
 *
 * Requires the 'zfs' CLI to be available in PATH and sufficient privileges
 * (typically root or CAP_SYS_ADMIN + ZFS delegation).
 */
class Backend final : public rawstor::blk::Backend {
private:
    std::string _parent_dataset;

    // A non-nil `version_id` names that version's own native snapshot:
    // <dataset>@s<version_id> / /dev/zvol/.../<uuid>:<offset>@s<version_id>
    // -- the "@s<id>" name is the version key itself (docs/mds.md,
    // "Versions"), nothing stored twice.
    std::string _device_path(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    ) const;
    std::string _dataset(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    ) const;

    rawstd::Task<int>
    _open_object(const RawstdUUID& id, uint64_t offset, int flags) override;

    rawstd::Task<int> _open_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    ) override;

    // Polls for `path`'s existence-as-a-block-device to match
    // `want_present`, for up to `timeout_ms`, via _queue.stat()/
    // _queue.timeout(). Throws std::system_error(ETIMEDOUT) if it doesn't
    // in time. Unlike LVM (see lvm::Backend's own create()/remove(),
    // which force `activation/udev_sync` via --config instead), ZFS has
    // no equivalent knob to make zfs-create(8)/zfs-destroy(8) themselves
    // wait for the zvol's /dev/zvol/... device node to appear/disappear,
    // so create()/remove() below poll for it explicitly.
    rawstd::Task<void> _wait_for_blockdev(
        const std::string& path, bool want_present, int timeout_ms = 5000
    );

    // True only if `_parent_dataset` could be listed and `dataset` (a zvol
    // or a snapshot of one) is not there: what tells a missing copy
    // (ENOENT) from a failed read.
    rawstd::Task<bool> _dataset_missing(const std::string& dataset);

    // The rawstor:meta property of `dataset`, without the trailing newline.
    // Throws ENOENT if there is no such dataset.
    rawstd::Task<std::string> _read_property(const std::string& dataset);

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

    rawstd::Task<void> remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<RawstorLocationInfo> info() override;

    // Native per-copy mirror metadata, stored in the zvol's own
    // "rawstor:meta" user property -- see blk::Backend::meta_encode().
    rawstd::Task<void> commit_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
        uint64_t size
    ) override;

    rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset) override;

    rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> _write_meta(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue state, const RawstorObjectConfig& config,
        const RawstorObjectBallot& promised,
        const RawstorObjectBallot& accepted, const RawstdUUID* owner
    ) override;

    // The v1 CoW backend (docs/mds.md, "Versions"): a native
    // "zfs snapshot"/"zfs destroy" of the zvol. create_version() also
    // sets snapdev=visible on the *origin* dataset so every version's
    // own device node (/dev/zvol/.../<uuid>@s<id>) is openable -- one
    // mechanism, old zvols included, rather than per-version.
    rawstd::Task<void> create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;
};

} // namespace zfs
} // namespace rawstor

#endif // RAWSTOR_ZFS_BACKEND_HPP
