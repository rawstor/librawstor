#pragma once

#include <cstddef>
#include <cstdint>

namespace rawlog {

static constexpr uint64_t kSuperblockMagic =
    0x5241574C4F475331ULL;                                         // "RAWLOGS1"
static constexpr uint64_t kMetaBatchMagic = 0x524C4D4241544348ULL; // "RLMBATCH"
static constexpr uint32_t kFormatVersion = 1;
static constexpr uint32_t kBlockAlign = 4096;

static constexpr uint32_t kInvalidPba = 0xFFFFFFFFu;
static constexpr uint64_t kGenInfinity = 0xFFFFFFFFFFFFFFFFULL;
static constexpr uint32_t kRegionAus = 256; // 1 MiB at 4 KiB AU
static constexpr uint32_t kDenseThreshold = 64;

struct StoreFormatConfig {
    uint32_t au_size = 4096; // Allocation unit in bytes (power of 2, >= 4096)
    uint32_t seg_aus = 1024; // AUs per segment (default 4 MiB at 4 KiB AU)
    uint64_t total_bytes = 64ULL << 20; // Total device size in bytes

    bool valid() const {
        if (au_size < kBlockAlign || au_size > (1u << 20) ||
            (au_size & (au_size - 1)) != 0)
            return false;
        if (seg_aus == 0 || seg_aus > 65536 || (seg_aus % 64) != 0)
            return false;

        const uint64_t seg_bytes = static_cast<uint64_t>(seg_aus) * au_size;
        // Keep a single META segment readable in one io_uring read
        // (<= INT32_MAX).
        if (seg_bytes > (1ULL << 30))
            return false;
        const uint64_t data_offset =
            ((2ULL * kBlockAlign + au_size - 1) / au_size) * au_size;
        if (total_bytes <= data_offset)
            return false;

        const uint64_t total_segments = (total_bytes - data_offset) / seg_bytes;
        const uint64_t total_aus = total_segments * seg_aus;
        // One initial META segment, two reserved segments and at least one DATA
        // segment.
        return total_segments >= 4 && total_aus <= UINT32_MAX;
    }
};

// On-disk Superblock (fits in 4 KiB, ping-pong at offset 0 and 4096)
struct alignas(8) Superblock {
    uint64_t magic;
    uint32_t version;
    uint32_t au_size;
    uint32_t seg_aus;
    uint32_t total_segments;
    uint64_t total_bytes;
    uint64_t data_offset;    // byte offset where segment 0 starts (always 8192
                             // aligned to au_size)
    uint64_t sb_seqno;       // monotonic superblock sequence number
    uint32_t meta_tail_seg;  // first active META segment ID
    uint32_t recovery_epoch; // highest recovery barrier epoch seen/issued
    uint64_t meta_tail_lsn;  // first LSN at offset 0 of meta_tail_seg
    uint64_t checksum;       // XXH3_64bits with this field zeroed
    uint64_t journal_seed;   // binds batches to this format
};
static_assert(sizeof(Superblock) <= kBlockAlign);

enum class MetaOp : uint8_t {
    PUT = 1,           // Committed single-phase write: (obj, lba, pba, len,
                       // aux0=birth_gen, data_hash)
    SNAP_CREATE = 2,   // Create RO snapshot (obj, aux0=snap_gen)
    SNAP_DELETE = 3,   // Delete RO snapshot (obj, aux0=snap_gen)
    OBJ_CREATE = 4,    // Create object/chunk (obj, aux0=cur_gen, aux1=size_aus)
    OBJ_DELETE = 5,    // Delete object/chunk (obj)
    COMPACT_LIVE = 6,  // Re-emitted live mapping during incremental meta
                       // compaction
    COMPACT_HIST = 7,  // Re-emitted snapshot history version during incremental
                       // meta compaction
    LINK_NEXT_SEG = 8, // End of current META segment: aux0 = next_meta_seg_id
    DISCARD = 9,       // Unmap/trim logical range: (obj, lba, len)
    OBJ_META = 10,     // Per-chunk metadata blob (stored in kBatchFlagObjMeta)
};

// OBJ_CREATE is provisional until the corresponding OBJ_META is replayed.
inline constexpr uint8_t create_requires_meta =
    1u << 1; // Bit 0 marks compacted creates.

// Batch flags in MetaBatchHeader::flags
static constexpr uint32_t kBatchFlagNormal =
    0; // payload = record_count * MetaRecord
static constexpr uint32_t kBatchFlagDenseRegion =
    1; // payload = record_count * CompactDenseRegion
static constexpr uint32_t kBatchFlagObjMeta =
    2; // payload = ObjMetaHeader + raw blob bytes

struct alignas(8) ObjMetaHeader {
    uint32_t obj_id;
    uint32_t blob_len;
};
static_assert(sizeof(ObjMetaHeader) == 8);

// Compact dense region record for incremental compaction (2064 B for 256 AUs vs
// 10 KiB!)
struct alignas(8) CompactDenseRegion {
    uint32_t obj_id;
    uint32_t reg_idx;       // region index (lba_base = reg_idx * kRegionAus)
    uint32_t has_birth_gen; // 0 = all birth_gen are 0; 1 = birth_gen[256] valid
    uint32_t reserved;
    uint32_t pba[kRegionAus];
    uint32_t birth_gen[kRegionAus];
};
static_assert(
    sizeof(CompactDenseRegion) == 16 + kRegionAus * 2 * sizeof(uint32_t)
);

// Fixed-size compact record (40 bytes) — ~100 records per 4 KiB meta-log block!
struct alignas(8) MetaRecord {
    uint8_t op;
    uint8_t flags;
    uint16_t len_aus;   // length in AUs (up to 65535 AUs = 256 MiB at 4K)
    uint32_t obj_id;    // chunk/object ID
    uint32_t lba_au;    // logical offset in AUs
    uint32_t pba_au;    // physical offset in AUs (from data_offset)
    uint64_t aux0;      // birth_gen / snap_gen / next_meta_seg_id
    uint64_t aux1;      // death_gen / size_aus
    uint64_t data_hash; // XXH3_64bits of data payload for crash recovery
};
static_assert(sizeof(MetaRecord) == 40);

// 4 KiB-aligned header for each batch appended to a META segment
struct alignas(8) MetaBatchHeader {
    uint64_t magic;
    uint64_t lsn; // strictly monotonic (1, 2, 3, ...)
    uint64_t
        durable_lsn; // highest LSN guaranteed to have survived a prior FLUSH
    uint32_t record_count;
    uint32_t total_bytes; // total 4 KiB-aligned size of this batch (header +
                          // payload + padding)
    uint32_t flags;       // kBatchFlag* payload type
    uint32_t epoch; // monotonic recovery epoch (bumped by recovery barriers)
    uint64_t header_and_body_hash; // XXH3_64bits over header (with this field =
                                   // 0) + payload
};
static_assert(sizeof(MetaBatchHeader) == 48);

struct StoreStats {
    uint64_t writes_total = 0;
    uint64_t write_aus_total = 0;
    uint64_t reads_total = 0;
    uint64_t flushes_total = 0;
    uint64_t meta_batches = 0;
    uint64_t meta_compactions = 0;
    uint64_t meta_segments = 0;
    uint64_t dense_compactions = 0;
    uint64_t append_allocs = 0;
    uint64_t threaded_allocs = 0;
    uint64_t slab_allocs = 0;
    uint64_t degraded_allocs = 0;
    uint64_t gang_allocs = 0;
    uint64_t quarantine_flushes = 0;
    uint64_t free_segments = 0;
    uint64_t holey_segments = 0;
    uint64_t degraded_segments = 0;
    uint64_t live_aus = 0;
    uint64_t quarantined_aus = 0;
    uint64_t extent_regions = 0;
    uint64_t dense_regions = 0;
    uint64_t map_ram_bytes = 0;
    uint64_t bitmap_ram_bytes = 0;
    uint64_t history_entries = 0;
    uint64_t history_ram_bytes = 0;
};

} // namespace rawlog
