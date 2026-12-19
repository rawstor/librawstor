#pragma once

#include "block_device.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

namespace rawlog {

struct PendingTxExtent {
    uint32_t obj_id = 0;
    uint32_t lba_au = 0;
    uint32_t pba_au = 0;
    uint16_t len_aus = 0;
    uint64_t data_hash = 0;
    uint64_t ordinal = 0;
};

enum class OpenStatus : uint8_t {
    Ok = 0,
    Unformatted,
    IoError,
    Corrupt,
    UnsupportedVersion,
    InvalidDevice,
};

struct IoResult {
    int error;
    operator bool() const noexcept { return error == 0; }
};

using WriteResult = IoResult;

enum class TryStatus : uint8_t {
    Ok = 0,
    Busy,
    Error,
};

class Store {
public:
    Store(BlockDevice* dev, const StoreFormatConfig& cfg);
    ~Store();

    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    // Format a fresh device with superblock pair and empty meta-log.
    static std::unique_ptr<Store>
    format(BlockDevice* dev, const StoreFormatConfig& cfg);

    // Open and crash-recover an existing store from device.
    static std::unique_ptr<Store>
    open(BlockDevice* dev, OpenStatus* out_status = nullptr);

    // Object / chunk lifecycle & per-chunk metadata blob (stored atomically in
    // meta-log)
    bool create_object(uint32_t obj_id, uint32_t size_aus);
    bool delete_object(uint32_t obj_id, bool require_pristine = false);
    std::vector<uint32_t> list_objects() const;
    // The optional sequence identifies this exact update even when the
    // subsequent flush fails during post-fsync maintenance.
    bool set_object_meta(
        uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    // Non-blocking variants for event-loop callers: return TryStatus::Busy
    // while compaction quiesces writers instead of blocking. Callers release
    // any locks, wait via on_writable(), and retry.
    TryStatus try_create_object(uint32_t obj_id, uint32_t size_aus);
    TryStatus try_create_object_with_meta(
        uint32_t obj_id, uint32_t size_aus, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    TryStatus try_delete_object(uint32_t obj_id, bool require_pristine = false);
    TryStatus try_set_object_meta(
        uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    bool is_flushed(uint64_t sequence) const;
    bool get_object_meta(uint32_t obj_id, std::vector<uint8_t>& out) const;

    // Byte-addressed write with atomic read-modify-write for unaligned ranges
    // and deferred sub-AU coalescing (e.g. 4 KiB on 64 KiB HDD).
    // With 4 KiB AUs, aligned writes up to 4 MiB are staged as one unit
    // and replayed in one metadata batch. Larger writes can leave a prefix.
    // Success means buffered. A failed flush does not roll back the write.
    WriteResult write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    );
    // Byte-addressed read from 4 KiB-aligned ranges.
    bool read_bytes(
        uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
        uint64_t snap_gen = kGenInfinity
    );
    void write_bytes_async(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
        size_t len, std::function<void(WriteResult)> cb
    );
    // Non-blocking fast path for aligned writes that fit in the current staging
    // buffer without flushing. Returns std::nullopt when async staging/flush is
    // needed (caller should invoke write_bytes_async).
    std::optional<WriteResult> try_write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    );
    void read_bytes_async(
        AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf,
        size_t len, std::function<void(IoResult)> cb,
        uint64_t snap_gen = kGenInfinity
    );

    // Unmap / TRIM logical range (frees physical AUs or preserves in active
    // snapshot history)
    bool discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus);
    TryStatus try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus);

    // Single read from live (snap_gen == kGenInfinity) or from a specific RO
    // snapshot
    bool read(
        uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
        uint64_t snap_gen = kGenInfinity
    );

    // Non-blocking async read onto caller's AsyncIoQueue (plugs directly into
    // rawstor-ost rawio::Queue)
    void read_async(
        AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
        uint16_t len_aus, std::function<void(IoResult)> cb,
        uint64_t snap_gen = kGenInfinity
    );

    struct Impl;

    // Zero-allocation fast-path plan for callers that drive device I/O directly
    // (e.g., raw::Backend over rawio::Queue). Holds the reader pin via RAII so
    // quarantined PBAs cannot be reused until finish() or destruction.
    // The Store must outlive any live DirectReadPlan.
    struct DirectReadPlan {
        enum class Status : uint8_t {
            Done = 0,
            DiskRead,
            Fallback,
            Error,
        };
        Status status = Status::Fallback;
        int error = 0;
        uint64_t disk_off = 0;
        uint32_t bytes = 0;

        DirectReadPlan() = default;
        DirectReadPlan(const DirectReadPlan&) = delete;
        DirectReadPlan& operator=(const DirectReadPlan&) = delete;
        DirectReadPlan(DirectReadPlan&& o) noexcept;
        DirectReadPlan& operator=(DirectReadPlan&& o) noexcept;
        ~DirectReadPlan();

        // Release the reader pin and validate store health after disk I/O.
        IoResult finish(bool io_ok) noexcept;

    private:
        friend class Store;
        friend struct Store::Impl;
        Store::Impl* owner_ = nullptr;
    };

    DirectReadPlan begin_direct_read(
        uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
        uint64_t snap_gen = kGenInfinity
    );

    // 2-phase staged writes & EC RMW primitives (write-hole-free, multi-attach
    // safe)
    bool prepare(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* buf,
        uint16_t len_aus
    );
    bool swap_write(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
        uint16_t len_aus, void* out_delta_buf
    );
    bool xor_apply(
        uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
        uint16_t len_aus
    );
    bool commit(uint64_t tx_id);
    bool abort(uint64_t tx_id);

    // Inspect uncommitted prepared transactions (e.g., after crash recovery for
    // EC_PENDING)
    std::vector<uint64_t> list_pending_txs() const;

    // Linear RO snapshots (O(1) create, ZFS-style birth_gen/death_gen +
    // deadlist delete)
    bool create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen);
    void create_snapshot_async(
        AsyncIoQueue* q, uint32_t obj_id,
        std::function<void(bool ok, uint64_t snap_gen)> cb
    );
    bool delete_snapshot(uint32_t obj_id, uint64_t snap_gen);
    TryStatus try_delete_snapshot(uint32_t obj_id, uint64_t snap_gen);
    std::vector<uint64_t> list_snapshots(uint32_t obj_id) const;

    // Invokes cb on q once compaction quiesce releases writers (or immediately
    // if writers are not quiesced).
    void on_writable(AsyncIoQueue* q, std::function<void()> cb);

    // A failed device write or barrier permanently stops mutations on this
    // instance. Only reopening the device can establish a new recovery point.
    bool faulted() const;

    // Durability flush: submits data + meta in parallel, then issues one FSYNC.
    bool flush();

    // Non-blocking async flush onto caller's AsyncIoQueue (with automatic
    // group-commit piggybacking). A piggybacked callback can run on the current
    // flush leader's thread, so queue-bound continuations must marshal
    // themselves back onto their own event loop.
    void flush_async(AsyncIoQueue* q, std::function<void(bool ok)> cb);

    // Explicit incremental meta-log compaction (also triggered automatically on
    // flush)
    bool compact_meta_log();

    const StoreFormatConfig& config() const;
    StoreStats stats() const;

private:
    std::unique_ptr<Impl> impl_;
};

} // namespace rawlog
