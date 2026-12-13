#pragma once

#include "block_device.hpp"
#include "types.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <vector>

namespace rawlog {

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
    bool is_flushed(uint64_t sequence) const;
    bool get_object_meta(uint32_t obj_id, std::vector<uint8_t>& out) const;

    // AU-addressed redirect-on-write write (buffered in staging until flush)
    bool
    write(uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus);

    // Unmap / TRIM logical range
    bool discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus);

    // Single read from live (snap_gen == kGenInfinity) or from a specific RO
    // snapshot
    bool read(
        uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
        uint64_t snap_gen = kGenInfinity
    );

    // Non-blocking async read onto caller's AsyncIoQueue
    void read_async(
        AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
        uint16_t len_aus, std::function<void(IoResult)> cb,
        uint64_t snap_gen = kGenInfinity
    );

    // Linear RO snapshots (O(1) create, ZFS-style birth_gen/death_gen +
    // deadlist delete)
    bool create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen);
    bool delete_snapshot(uint32_t obj_id, uint64_t snap_gen);
    std::vector<uint64_t> list_snapshots(uint32_t obj_id) const;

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

    struct Impl;

private:
    std::unique_ptr<Impl> impl_;
};

} // namespace rawlog
