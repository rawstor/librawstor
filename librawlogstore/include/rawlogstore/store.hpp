#pragma once

#include "block_device.hpp"
#include "types.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

namespace rawlog {

struct EcUndoEntry {
    uint64_t seq = 0;
    uint32_t epoch = 0;
    uint32_t write_set = 0;
    uint32_t lba_au = 0;
    uint16_t len_aus = 0;
    bool zero = false;
};

struct EcUndoState {
    uint64_t trimmed_seq = 0;
    std::vector<EcUndoEntry> entries; // strictly ascending seq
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
    ~Store();

    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    // The fd (or RawDevice) is borrowed. Keep it open and exclusively
    // owned until the Store and all outstanding operations are gone.
    // Format a fresh device with superblock pair and empty meta-log.
    static rawstd::Task<std::unique_ptr<Store>> format(
        rawio::Queue& q, int fd, uint64_t size_bytes,
        const StoreFormatConfig& cfg
    );
    static rawstd::Task<std::unique_ptr<Store>> format(
        rawio::Queue& q, const RawDevice& dev, const StoreFormatConfig& cfg
    ) {
        co_return co_await format(q, dev.fd(), dev.size(), cfg);
    }

    // Open and crash-recover an existing store from device.
    static rawstd::Task<std::unique_ptr<Store>> open(
        rawio::Queue& q, int fd, uint64_t size_bytes,
        OpenStatus* out_status = nullptr
    );
    static rawstd::Task<std::unique_ptr<Store>> open(
        rawio::Queue& q, const RawDevice& dev, OpenStatus* out_status = nullptr
    ) {
        co_return co_await open(q, dev.fd(), dev.size(), out_status);
    }

    // Object / chunk lifecycle & per-chunk metadata blob (stored atomically in
    // meta-log)
    rawstd::Task<bool>
    create_object(rawio::Queue& q, uint32_t obj_id, uint32_t size_aus);
    rawstd::Task<bool> delete_object(
        rawio::Queue& q, uint32_t obj_id, bool require_pristine = false
    );
    bool list_objects(std::vector<uint32_t>& out) const;
    // The optional sequence identifies this exact update even when the
    // subsequent flush fails during post-fsync maintenance.
    rawstd::Task<bool> set_object_meta(
        rawio::Queue& q, uint32_t obj_id, const void* data, uint32_t len,
        uint64_t* sequence = nullptr
    );
    // Non-blocking variants: return TryStatus::Busy while compaction quiesces
    // writers instead of suspending. Callers release any locks, co_await
    // wait_writable(q), and retry.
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

    // Non-blocking fast path for aligned writes that fit in the current staging
    // buffer without flushing. Returns std::nullopt when async staging/flush is
    // needed (caller should co_await write_bytes).
    std::optional<WriteResult> try_write_bytes(
        uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
    );

    // Byte-addressed write with atomic read-modify-write for unaligned ranges
    // and deferred sub-AU coalescing (e.g. 4 KiB on 64 KiB HDD).
    // With 4 KiB AUs, aligned writes up to 4 MiB are staged as one unit
    // and replayed in one metadata batch. Larger writes can leave a prefix.
    // Keep the source buffer valid and unchanged until completion.
    // EAGAIN means readers temporarily pin otherwise reusable space.
    // Success means buffered. A failed flush does not roll back the write.
    rawstd::Task<WriteResult> write_bytes(
        rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, const void* buf,
        size_t len
    );

    // Byte-addressed read from 4 KiB-aligned ranges.
    rawstd::Task<IoResult> read_bytes(
        rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, void* buf,
        size_t len, uint64_t snap_gen = gen_infinity
    );

    // Unmap / TRIM logical range (frees physical AUs or preserves in active
    // snapshot history)
    rawstd::Task<bool> discard(
        rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, uint16_t len_aus
    );
    TryStatus try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus);

    // AU-addressed read from live (snap_gen == gen_infinity) or from a specific
    // RO snapshot.
    rawstd::Task<IoResult> read(
        rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, void* buf,
        uint16_t len_aus, uint64_t snap_gen = gen_infinity
    );

    // Versioned CoW rollback log primitives for EC:
    // Optimistic RoW write that updates live[lba] immediately and pins old_pba
    // until ec_trim_undo(obj_id, ..., >= seq). Idempotent on (epoch, seq).
    rawstd::Task<bool> ec_put(
        rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* buf,
        uint16_t len_aus, uint32_t epoch, uint64_t seq, uint32_t write_set,
        bool zero_data = false, uint64_t* sequence = nullptr
    );
    rawstd::Task<bool> ec_put_xor(
        rawio::Queue& q, uint32_t obj_id, uint32_t lba_au,
        const void* delta_buf, uint16_t len_aus, uint32_t epoch, uint64_t seq,
        uint32_t write_set, uint64_t* sequence = nullptr
    );
    // Atomic read-old + compute delta (D_old ^ D_new) + stage D_new in one RPC
    // for 1.5-RTT overlapped EC partial-stripe RMW
    // (RAWSTOR_EC_FLAG_SWAP_DELTA).
    rawstd::Task<bool> ec_put_swap_delta(
        rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
        void* out_delta_buf, uint16_t len_aus, uint32_t epoch, uint64_t seq,
        uint32_t write_set, bool zero_data = false, uint64_t* sequence = nullptr
    );
    rawstd::Task<bool>
    ec_rollback(rawio::Queue& q, uint32_t obj_id, uint32_t epoch, uint64_t seq);
    rawstd::Task<bool> ec_trim_undo(
        rawio::Queue& q, uint32_t obj_id, uint32_t epoch, uint64_t trimmed_seq
    );
    bool ec_list_undo(uint32_t obj_id, EcUndoState& out) const;

    // Linear RO snapshots (O(1) create, ZFS-style birth_gen/death_gen +
    // deadlist delete). Generations are local to one object lifetime.
    // Discard all snapshot references on object deletion. Recreating the
    // same object ID can reuse generations, so stale references may alias.
    rawstd::Task<bool>
    create_snapshot(rawio::Queue& q, uint32_t obj_id, uint64_t& out_snap_gen);
    rawstd::Task<bool>
    delete_snapshot(rawio::Queue& q, uint32_t obj_id, uint64_t snap_gen);
    TryStatus try_delete_snapshot(uint32_t obj_id, uint64_t snap_gen);
    // Returns an empty list for a missing object. Throws std::system_error
    // with EIO if the Store has faulted.
    std::vector<uint64_t> list_snapshots(uint32_t obj_id) const;

    // Suspends on q until compaction quiesce releases writers (or returns
    // immediately if writers are not quiesced).
    rawstd::Task<void> wait_writable(rawio::Queue& q);

    // A failed device write or barrier permanently stops mutations on this
    // instance. Only reopening the device can establish a new recovery point.
    bool faulted() const;

    // Durability flush: submits data + meta in parallel, then issues one FSYNC,
    // with automatic group-commit piggybacking across queues/threads.
    rawstd::Task<bool> flush(rawio::Queue& q);

    // Explicit incremental meta-log compaction (also triggered automatically on
    // flush)
    rawstd::Task<bool> compact_meta_log(rawio::Queue& q);

    const StoreFormatConfig& config() const;
    // Maximum naturally-aligned power-of-2 write size guaranteed atomic across
    // crash recovery and concurrent reads for this store's geometry.
    uint64_t atomic_write_max_bytes() const;
    StoreStats stats() const;

    struct Impl;

private:
    Store(int fd, uint64_t size_bytes, const StoreFormatConfig& cfg);
    std::unique_ptr<Impl> impl_;
};

} // namespace rawlog
