#ifndef RAWSTOR_RAW_BACKEND_HPP
#define RAWSTOR_RAW_BACKEND_HPP

#include "backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/target.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace rawstor {
namespace raw {

struct StoreHandle;

class Backend final : public rawstor::Backend {
private:
    std::shared_ptr<StoreHandle> _handle;
    uint32_t _bound_obj_id = 0;
    uint64_t _bound_snap_gen = 0xFFFFFFFFFFFFFFFFULL;
    uint64_t _bound_size = 0;
    bool _bound = false;
    bool _readonly = false;

    std::shared_ptr<StoreHandle> _require_handle() const;
    rawstd::Task<void> _connect() override;
    rawstd::Task<void> _flush_async();
    rawstd::Task<void> _wait_writable();
    rawstd::Task<uint64_t> _create_snapshot_async(uint32_t obj_id);
    rawstd::Task<void> _delete_object_async(uint32_t obj_id);
    rawstd::Task<void>
    _delete_snapshot_async(uint32_t obj_id, uint64_t snap_gen);
    rawstd::Task<void> _read_bytes_async(
        uint64_t offset, void* buf, size_t len, uint64_t snap_gen
    );

    rawstd::Task<void> _write_meta(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue state, const RawstorObjectConfig& config,
        const RawstorObjectBallot& promised,
        const RawstorObjectBallot& accepted, const RawstdUUID* owner = nullptr,
        const RawstorObjectSyncStateValue* expected_state = nullptr
    );

public:
    Backend(Private p, rawio::Queue& queue, const rawstd::URI& location);
    ~Backend() override;
    bool device_faulted() const noexcept override;

    rawstd::Task<void> close() override;
    rawstd::Task<void> leave() override;

    rawstd::Task<void> set_state(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue expected, RawstorObjectSyncStateValue state
    ) override;

    rawstd::Task<void> list_chunks(
        RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
        RawstdUUID& token, std::optional<RawstdUUID> account = std::nullopt,
        RawstdUUID version_id = {}, std::string held_by = {}
    ) override;

    rawstd::Task<void> set_owner(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& owner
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

    rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    ) override;

    rawstd::Task<bool> sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, bool proposed,
        RawstorObjectMeta& meta
    ) override;

    rawstd::Task<bool> sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, bool proposed,
        RawstorObjectMeta& meta
    ) override;

    rawstd::Task<RawstorLocationInfo> info() override;

    rawstd::Task<void> set_object(
        const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
        int flags
    ) override;

    rawstd::Task<void> set_version(
        const RawstdUUID& session_id, const RawstdUUID& object_id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<void> create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    ) override;

    rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset) override;

    rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch) override;

    rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) override;

    rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> resync_pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t>
    discard(size_t size, uint64_t offset, uint64_t epoch) override;

    rawstd::Task<size_t> write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<size_t> resync_write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override;

    rawstd::Task<void> flush(uint64_t epoch) override;

    rawstd::Task<size_t> ec_write(
        const void* buf, size_t size, uint64_t offset, uint32_t epoch,
        uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync, bool zero_data = false,
        void* out_delta_buf = nullptr
    ) override;

    rawstd::Task<size_t> ec_write_xor(
        const void* delta_buf, size_t size, uint64_t offset, uint32_t epoch,
        uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync
    ) override;

    rawstd::Task<EcUndoReport> ec_undo_query(uint32_t epoch) override;

    rawstd::Task<void> ec_rollback(
        uint32_t epoch, uint64_t seq, uint64_t trimmed_seq, bool sync
    ) override;
};

} // namespace raw
} // namespace rawstor

#endif // RAWSTOR_RAW_BACKEND_HPP
