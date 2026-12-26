# RawLogStore v1 — Local Redirect-on-Write Storage Engine

RawLogStore gives `rawstor-ost` direct control over block placement, snapshot
lifetimes and the order in which data and metadata reach disk. With `file://`,
ZFS or LVM, the underlying filesystem or volume manager controls allocation.
The `raw://` backend manages a shared pool for chunk data and metadata
so it can batch updates across chunks and reclaim overwritten blocks without
copying live data during log compaction.

Controlling when writes become visible and how they survive a crash also
lets Rawstor build stronger write guarantees. For erasure coding (EC),
each OST could stage a new data or parity fragment while keeping the old
version readable. A coordinator could then use the local prepare,
commit and abort operations to resolve the stripe update across OSTs.

The same control could support atomic multi-block writes in a future
client API. The v1 design guarantees atomicity for one aligned 4 KiB
block. A larger write can complete partially.

## Status

[PR #884](https://github.com/rawstor/librawstor/pull/884) contains the design.
✅ means implemented at this revision. ❌ means unavailable at this revision.
The implementation stages below link to the corresponding PRs.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Non-blocking `submit()` | 1 | ✅ | `librawio/src/uring_queue.cpp`, `librawio/tests/test_basics.cpp` |
| `RAWLOGS1` format, `IoUringDevice` and `AdaptiveMap` | 2 | ✅ | `librawlogstore/include/rawlogstore/{types,block_device,adaptive_map}.hpp`, `librawlogstore/tests/test_store.cpp` |
| Bounded TLA+ recovery and snapshot models with TLC CI | 3 | ✅ | `spec/RawLogStore*.tla`, `.github/workflows/logstore-tla.yml` |
| Store lifecycle, allocation, object metadata, discard, group commit and crash recovery | 4a | ✅ | `librawlogstore/src/{store,io,flush,recovery}.cpp` |
| O(1) snapshot creation and incremental metadata compaction | 4b | ✅ | `librawlogstore/src/{snapshot,compaction}.cpp` |
| Sub-AU I/O, local two-phase EC primitives, fast paths and queue adapter | 4c | ✅ | `librawlogstore/src/{io,transaction}.cpp`, `librawlogstore/include/rawlogstore/rawio_adapter.hpp` |
| `raw://` backend and OST integration | 5 | ✅ | `src/raw_backend.cpp`, `ost/src/main.cpp`, `tests/test_raw_backend.cpp` |
| Detect a rolled-back `CLEAN` replica with matching `epoch` and `sync_id` | Future | ❌ | [Recovery and mirroring](#recovery-and-mirroring) |

### Implementation stages

1. **Stage 1 ([#885](https://github.com/rawstor/librawstor/pull/885))** adds best-effort `submit()` to flush queued SQEs without waiting or dispatching completions (needed to keep double-buffered write pipelining overlapped with RAM staging).
2. **Stage 2 ([#886](https://github.com/rawstor/librawstor/pull/886))** adds the library build, format types, direct device I/O with exclusive locking, the extent and dense mapping modes, and unit tests.
3. **Stage 3 ([#887](https://github.com/rawstor/librawstor/pull/887))** checks bounded replay and snapshot models in CI, including negative controls.
4. **Stage 4** builds the storage engine in three steps.
    - **4a ([#891](https://github.com/rawstor/librawstor/pull/891))** implements format and open, redirect-on-write, object metadata, discard, double-buffered staging, group commit, quarantine and recovery.
    - **4b ([#892](https://github.com/rawstor/librawstor/pull/892))** adds snapshot creation, deletion and space reclamation, plus incremental compaction and replay of compacted records.
    - **4c ([#893](https://github.com/rawstor/librawstor/pull/893))** adds byte-granular I/O, sub-AU caching, local prepare/commit/abort operations, direct I/O fast paths, `RawioQueueAdapter` and the full crash test suite.
5. **Stage 5 ([#894](https://github.com/rawstor/librawstor/pull/894))** connects `raw://` to the queue adapter and fast paths, disables the OST metadata cache for this backend and adds end-to-end backend tests.

---

Standalone C++20 local storage engine for `rawstor-ost` built around **in-RAM hot metadata + compact metadata change log + Threaded Logging without mandatory GC**.

Source layout in `librawlogstore/`

- Format and types: `include/rawlogstore/types.hpp`
- Block layer (`io_uring`): `include/rawlogstore/block_device.hpp`, `src/block_device.cpp` (test devices in `tests/test_devices.{hpp,cpp}`)
- Adaptive RAM map: `include/rawlogstore/adaptive_map.hpp`, `src/adaptive_map.cpp`
- Store API, device lifecycle, allocation, discard and object metadata live in `include/rawlogstore/store.hpp` and `src/store.cpp`.
- `src/io.cpp` handles reads, writes and sub-AU caching.
- `src/flush.cpp` submits staged data and metadata and coordinates group commit.
- `src/compaction.cpp` compacts the metadata log. `src/recovery.cpp` replays it and rebuilds the allocator.
- `src/snapshot.cpp` tracks live mappings and snapshot history. `src/transaction.cpp` implements two-phase writes and EC updates.

---

## 1. On-Disk Layout (Unified Segment Pool — No Fixed Meta-Log Ring)

The underlying raw block device or regular file consists of **2 regions**: a ping-pong Superblock pair and a unified pool of fixed-size segments (`seg_aus * au_size`) from which both `DATA` and `META` segments are dynamically allocated.

```text
Offset 0          4 KiB             8 KiB          data_offset = align_up(8192, au_size)  total_bytes
+-----------------+-----------------+--------------+------------------------------------------------+
| Superblock #0   | Superblock #1   | AU alignment | Unified Segment Pool [0 .. N-1]                |
| (4 KiB, even)   | (4 KiB, odd)    | padding      | (seg_aus * au_size each)                       |
+-----------------+-----------------+--------------+------------------------------------------------+
                                     0 B at 4K AU   [META] -> [DATA:4K] -> [DATA:128K] -> [META]
  ping-pong via sb_seqno & 1                        META segments are linked via LINK_NEXT_SEG;
  updated when meta_tail_seg moves                  grow/shrink dynamically from the shared pool
```

### 1.1. Block Types and Addressing Granularity

RawLogStore separates **addressing units** from **on-disk block roles**:

| Unit | Size | Role |
|---|---|---|
| **Disk / Meta Block** (`kBlockAlign`) | `4 KiB` (fixed) | Minimum alignment for `Superblock`, `META` batches, `O_DIRECT` I/O, and client atomicity. |
| **Allocation Unit (AU)** (`au_size`) | `4 KiB` .. `1 MiB` (power of 2; default `4 KiB` NVMe, `64 KiB` HDD) | Minimum physical/logical addressing unit (`lba_au`, `pba_au`). 32-bit PBA caps a single device at `16 TiB` @ 4K AU. |
| **Logical Region** (`kRegionAus`) | `256 AUs` (`1 MiB` @ 4K AU) | `AdaptiveMap` granularity for switching between Extent and Dense representations. |
| **Segment** (`seg_aus * au_size`) | Default `1024 AUs` (`4 MiB` @ 4K AU) | Unified pool allocation unit shared by `DATA` and `META` segments. |

On disk, every 4 KiB block belongs to one of three physical block types:

1. **Superblock blocks** (2 × 4 KiB at offsets `0` and `4096`): ping-pong volume header (`sb_seqno & 1`). Updated only on `format()` and when compaction advances `meta_tail_seg`.
2. **DATA blocks** (inside `DATA` segments): raw client payload with **zero inline headers** (100% payload density, Data WA = `1.00x`). Every physical AU in a `DATA` segment is in one of five lifecycle states tracked in RAM:
   - **Free** (`used_bitmap_ == 0`): available for allocation.
   - **Live**: currently mapped by `ObjectState::live` (`AdaptiveMap`).
   - **Snapshot-retained (History)**: overwritten or discarded version still pinned by one or more RO snapshots (`HistoryPool` + `deadlists`).
   - **Prepared (Pending TX)**: staged physical extent written by `PREPARE` for a two-phase EC transaction, not yet committed or aborted.
   - **Quarantined**: logically retired (overwritten, discarded, deleted, or aborted) but physically pinned until its retirement is proven durable (`reusable_lsn`) and `active_readers_ == 0`.
3. **META blocks** (4 KiB-aligned batches appended inside `META` segments): self-checksummed journal batches (`MetaBatchHeader::flags`):
   - **Normal (`flags = 0`)**: array of 40-byte `MetaRecord` entries (`PUT`, `PREPARE`, `COMMIT`, `ABORT`, `SNAP_CREATE`, `SNAP_DELETE`, `OBJ_CREATE`, `OBJ_DELETE`, `COMPACT_LIVE`, `COMPACT_HIST`, `DISCARD`, `LINK_NEXT_SEG`), or a **zero-record barrier** (`record_count = 0`) used to advance `reusable_lsn` and fence recovery epochs.
   - **DenseRegion (`flags = 1`)**: array of `CompactDenseRegion` (2064 B per 256 AUs) emitted during compaction of fragmented dense regions.
   - **ObjMeta (`flags = 2`)**: `ObjMetaHeader` (8 B) followed by a per-chunk binary metadata blob (mirror state, ballots, EC metadata).

Within the Unified Segment Pool, each segment dynamically assumes one of three roles: **`FREE`** (bucket `0`), **`DATA`** (assigned a slab class `cls 0..5` in buckets `1..30` or `FULL` in bucket `31`), or **`META`** (flagged `kSegFlagMeta`, bucket `31`, linked via `LINK_NEXT_SEG`).

### 1.2. Superblock (80 bytes, padded to 4 KiB)
Two copies at offsets `0` and `4096` (ping-pong by `sb_seqno & 1`). The superblock is written on `format()` and when advancing `meta_tail_seg` after incremental compaction of the oldest `META` segment.

```cpp
struct alignas(8) Superblock {
    uint64_t magic;            // 0x5241574C4F475331 ("RAWLOGS1")
    uint32_t version;          // 1
    uint32_t au_size;          // 4096 (NVMe) or 16384..65536+ (cold HDD)
    uint32_t seg_aus;          // AUs per segment (e.g. 1024 -> 4 MiB at 4K AU)
    uint32_t total_segments;   // total segments in the unified pool
    uint64_t total_bytes;
    uint64_t data_offset;      // start of segment 0: align_up(8192, au_size)
    uint64_t sb_seqno;         // monotonic sequence number (selects active copy)
    uint32_t meta_tail_seg;    // ID of the oldest active META segment
    uint32_t recovery_epoch;   // highest recovery barrier epoch seen/issued
    uint64_t meta_tail_lsn;    // first LSN at offset 0 of meta_tail_seg
    uint64_t checksum;         // XXH3_64bits over the struct (with checksum = 0)
    uint64_t journal_seed;     // nonzero random seed chosen on format
}; // 80 bytes (padded to 4096 bytes)
```

Formatting replaces both superblocks and chooses a fresh 64-bit seed. Every META batch checksum, including LINK and recovery barriers, uses this seed. Reusing an LSN and disk offset cannot by itself make a previous journal entry valid. Formatting does not erase the data area.

The format uses the RAWLOGS1 signature and version 1. Opening an unsupported format returns `OpenStatus::UnsupportedVersion` without reformatting the device.

### 1.3. Meta-Log Batch (48-byte header, batch aligned to 4 KiB)
Sequential stream of batches inside the current `META` segment. The last 4 KiB of each `META` segment is reserved for `LINK_NEXT_SEG(next_meta_seg_id)` — when space runs out, the allocator takes a segment from the free list in O(1) time, `LINK_NEXT_SEG` is written at the tail of the old segment, and writes continue at offset `0` of the new segment in the same `io_uring` batch.

```text
META Segment (e.g. 4 MiB = 1024 x 4 KiB)
+-----------------------+-----------------------+-----+-----------------+------------------+
| Batch LSN=101 (4 KiB) | Batch LSN=102 (8 KiB) | ... | free (zeroes)   | last 4 KiB       |
| [Hdr 48B][RecxN][pad] | [Hdr 48B][RecxM][pad] |     |                 | LINK_NEXT_SEG -> |
+-----------------------+-----------------------+-----+-----------------+------------------+
```

```cpp
struct alignas(8) MetaBatchHeader {
    uint64_t magic;                // 0x524C4D4241544348 ("RLMBATCH")
    uint64_t lsn;                  // strictly monotonic: 1, 2, 3, ...
    uint64_t durable_lsn;          // max LSN guaranteed to have passed FSYNC earlier
    uint32_t record_count;         // number of records (MetaRecord or CompactDenseRegion)
    uint32_t total_bytes;          // total batch size, multiple of 4 KiB
    uint32_t flags;                // 0 = Normal, 1 = DenseRegion, 2 = ObjMeta
    uint32_t epoch;                // monotonic recovery epoch (bumped by recovery barriers)
    uint64_t header_and_body_hash; // XXH3_64bits_withSeed(header[hash=0] + payload, journal_seed)
}; // 48 bytes
```

### 1.4. MetaRecord (40 bytes) and CompactDenseRegion (2064 bytes per 256 AUs)

```cpp
enum class MetaOp : uint8_t {
    PUT           = 1,  // Standard write (obj, lba, pba, len, aux0=birth_gen, data_hash)
    PREPARE       = 2,  // Staged write for EC (aux0=tx_id, aux1=ordinal, obj, lba, pba, len, data_hash)
    COMMIT        = 3,  // Atomic transaction commit (aux0=tx_id)
    ABORT         = 4,  // Transaction rollback (aux0=tx_id)
    SNAP_CREATE   = 5,  // O(1) RO snapshot creation (obj, aux0=snap_gen)
    SNAP_DELETE   = 6,  // RO snapshot deletion (obj, aux0=snap_gen)
    OBJ_CREATE    = 7,  // Chunk creation (obj, aux0=cur_gen, aux1=size_aus)
    OBJ_DELETE    = 8,  // Chunk deletion (obj)
    COMPACT_LIVE  = 9,  // Live extent emitted during incremental compaction (aux0=birth_gen)
    COMPACT_HIST  = 10, // Snapshot history entry (aux0=birth, aux1=death)
    LINK_NEXT_SEG = 11, // End of META segment: aux0 = next_meta_seg_id
    DISCARD       = 12, // Logical range unmap / TRIM (obj, lba, len)
    OBJ_META      = 13, // Per-chunk metadata blob
};

struct alignas(8) MetaRecord {
    uint8_t op;         // MetaOp
    uint8_t flags;
    uint16_t len_aus;
    uint32_t obj_id;
    uint32_t lba_au;    // logical offset in AUs
    uint32_t pba_au;    // physical offset in AUs from data_offset
    uint64_t aux0;      // operation-specific fields, see MetaOp
    uint64_t aux1;
    uint64_t data_hash; // XXH3_64bits of data for recovery
};
static_assert(sizeof(MetaRecord) == 40);

struct alignas(8) CompactDenseRegion {
    uint32_t obj_id;
    uint32_t reg_idx;               // lba_base = reg_idx * 256
    uint32_t has_birth_gen;         // 0 = all birth_gen == 0; 1 = birth_gen[] valid
    uint32_t reserved;
    uint32_t pba[256];              // 1024 B (vs 256 * 40 B = 10 KiB per-extent)
    uint32_t birth_gen[256];        // 1024 B
}; // 2064 bytes -> ~5x more compact than per-extent dump on 100% random 4K
```

---

## 2. In-Memory Structures

All hot metadata is kept in RAM and rebuilt from the `META` log on `Store::open()`.

```text
Store::Impl
+-- objects_[obj_id] -> ObjectState
|   +-- live: AdaptiveMap             (current LBA -> {PBA, birth_gen} mapping)
|   +-- alive_snaps: vector<uint32_t> (strictly ascending live snapshot generations)
|   +-- history: HistoryPool          (flat slab pool of snapshot-retained versions)
|   +-- deadlists[snap_gen]           (blocks pinned by each snapshot for O(retained) delete)
|   +-- meta: ObjMetaValue            (per-chunk metadata blob + LSN)
|
+-- Allocator (rebuilt from META log on open)
|   +-- used_bitmap_                  (1 bit / AU: 32 MiB per 1 TiB @ 4K AU)
|   +-- segments_[N]                  (SegmentInfo, 16 B/seg: live_aus, bucket, slab_class, free_slots)
|   +-- bucket_head_[32] + nonempty_bucket_mask_ (32-bit bitmask for O(1) bucket selection)
|   +-- open_heads_[8]                (8 active append heads by (obj_id, slab_class))
|   +-- quarantine_                   (retired runs pinned until reusable_lsn & readers == 0)
|
+-- Write Buffers & Concurrency
    +-- staging_[2]                   (double-buffered write staging, up to 1024 AUs / 8 MiB each)
    +-- sub_au_cache_                 (64 MiB write-back cache for 4 KiB slices when au_size > 4K)
    +-- pending_txs_[tx_id]           (uncommitted PREPARE extents for EC)
    +-- rmw_locks_[2048]              (striped per-(obj_id, lba) locks for sub-AU & EC RMW)
```

### 2.1. `AdaptiveMap` (Logical-to-Physical Map)

Each object's logical space is divided into **256-AU regions** (`1 MiB` at 4 KiB AU). Region descriptors are allocated lazily in 64-region pages (`direct_pages_` up to `256 GiB` without hashing, `overflow_pages_` above that). Each region dynamically selects the most compact representation:

```text
Logical Region (256 AUs = 1 MiB @ 4K AU)

  [Extent Mode] (default)                         [Dense Mode] (promoted at > 64 extents)
  vector<Extent> (12 B/extent):                   DenseLeaf:
  +-----+-----+-------+-----------+               +-----------------------------------+
  | off | len |  pba  | birth_gen |               | pba[256]     (uint32_t, 1024 B)   |
  +-----+-----+-------+-----------+               +-----------------------------------+
  |  0  | 128 | 5000  |     0     |  --promote--> | base_gen (uint32_t)               |
  | 128 | 128 | 9200  |     1     |  <--demote--- | delta_gen[256] (uint8_t, 256 B)   |
  +-----+-----+-------+-----------+  (full over-  |   or nullptr (when no snapshots)  |
  ~24..768 B per 1 MiB of data       write/trim)  |   or wide_gen[256] (1024 B)       |
                                                  +-----------------------------------+
                                                  1.00 KiB/MiB (no snapshots)
                                                  1.25 KiB/MiB (live snaps, spread<=255)
```

- When the last snapshot of an object is deleted, `collapse_birth_gen()` frees `delta_gen`/`wide_gen`, collapsing worst-case map RAM back to `1.00 GiB/TiB`.
- `lookup_pbas()` resolves an entire multi-AU live read with one region lookup per 256-AU region.

### 2.2. `HistoryPool` and `deadlists` (Zero-Malloc Snapshot History)

Overwritten or discarded blocks still needed by live snapshots are stored in a flat slab pool (`HistoryPool`) rather than per-entry heap allocations:

```text
buckets_ (open-addressing, 8 B/slot)       nodes_ (flat vector, 24 B/node + free_head_)
+------+------+                            +-----+------+-------+-------+-------------+
| lba  | head | -------------------------> | pba | next | birth | death | compact_lsn |
+------+------+                            +-----+------+-------+-------+-------------+
                                                    |
                                                    v (older version of the same LBA)
                                           +-----+------+-------+-------+-------------+
                                           | pba |  -1  | birth | death | compact_lsn |
                                           +-----+------+-------+-------+-------------+
```

Each displaced version is also appended to `deadlists[last_alive_snap_gen]` (`DeadlistEntry`, 16 B). Deleting snapshot `G` walks only `deadlists[G]`: versions with `birth_gen > g_prev` are removed from `history` and quarantined; older versions are transferred to `deadlists[g_prev]`.

### 2.3. Double-Buffered `staging_[2]`

Two 4 KiB-aligned staging buffers (`min(1024 * au_size, 8 MiB)`, i.e. `4 MiB` at 4 KiB AU) overlap RAM staging with `io_uring` submission. Each buffer maintains a lock-free `slot_cursor` and an open-addressing `hash_tab[4096]` (`pba -> {slot, meta_idx}`) so repeated writes to the same `lba` in the same generation coalesce in-place in RAM and reads of unflushed blocks are served directly from memory.

---

## 3. Slab Segment Allocator (Threaded Logging Without Mandatory GC)

Instead of running background data GC to compact fragmented segments (which multiplies write amplification and causes tail-latency spikes), RawLogStore combines **size-classed slabs** with **threaded logging**:

1. Every `DATA` segment is assigned one of **6 power-of-two slab classes**:

| Class | Slot Size | Typical Workload | Slots per 4 MiB Segment |
|---:|---:|---|---:|
| `cls 0` | `1 AU` (`4 KiB`) | random 4K, small DB/metadata writes | 1024 |
| `cls 1` | `2 AU` (`8 KiB`) | PostgreSQL 8K pages | 512 |
| `cls 2` | `4 AU` (`16 KiB`) | InnoDB / MySQL 16K pages | 256 |
| `cls 3` | `8 AU` (`32 KiB`) | medium writes | 128 |
| `cls 4` | `16 AU` (`64 KiB`) | large writes | 64 |
| `cls 5` | `32 AU` (`128 KiB+`) | sequential / bulk writes | 32 |

2. Each `SegmentInfo` (16 B) lives in one of **32 doubly-linked bucket lists**. A single 32-bit bitmask (`nonempty_bucket_mask_`) lets the allocator pick the least-occupied matching segment in **O(1)** via a single `std::countr_zero` (`tzcnt`) instruction:

```text
nonempty_bucket_mask_ (32 bits = 32 buckets):

Bucket:  0       1..4     5..8     9..12    13..16   17..20   21..24    25..30        31
       +------+--------+--------+--------+--------+--------+--------+------------+----------+
       | FREE | cls 0  | cls 1  | cls 2  | cls 3  | cls 4  | cls 5  |   HOLEY    |   FULL   |
       | (0%) | (4K)   | (8K)   | (16K)  | (32K)  | (64K)  | (128K) | (cls 0..5) | (100% /  |
       |      | 4 occ. | 4 occ. | 4 occ. | 4 occ. | 4 occ. | 4 occ. | free_slots |  META)   |
       |      | quart. | quart. | quart. | quart. | quart. | quart. |    == 0    |          |
       +------+--------+--------+--------+--------+--------+--------+------------+----------+
         ^        ^                                                       ^
         |        +-- 4 occupancy quartiles [0-25%, 25-50%, 50-75%,       +-- has free AUs,
         |            75-100%]; countr_zero always picks the emptiest         but no aligned
         |            segment in that slab class                              slot of size cls
         +-- reserved for META log: max(2, 2.5% of pool - meta_chain.size())
```

### Aligned Slots, `HOLEY` Segments, and Clean Demotion

For `cls >= 1`, `SegmentInfo::free_slots` tracks completely free aligned slots in `used_bitmap_`:

```text
Example segment (cls 2, slot = 4 AUs = 16 KiB):
  Slot 0      Slot 1      Slot 2      Slot 3
[1 1 1 1]   [0 0 0 0]   [1 0 0 1]   [1 1 1 1]
  full       FREE SLOT   partial      full
             (free_slots = 1) -> bucket 9..12 (cls 2: O(1) 16K allocation)

If Slot 1 becomes partially used and no full 4-AU slot remains:
[1 1 0 0]   [1 0 0 0]   [1 0 0 1]   [1 1 1 1]
  partial     partial     partial     full
             (free_slots = 0, live_aus < seg_aus) -> bucket 27 (HOLEY for cls 2)
```

When a smaller-class write arrives (e.g. 8 KiB PostgreSQL pages writing into a pool previously prefilled with 128 KiB extents), step **3b** cleanly **demotes** a `HOLEY` larger-slab segment into the smaller class and recomputes `free_slots` instead of fragmenting clean slabs.

### 5-Tier Allocation Ladder (`alloc_aus_locked`)

```mermaid
flowchart TD
    A["Request want_aus -> cls = want_slab_class(want_aus)"] --> B["1. OpenHead Append (O(1))\n8 heads with soft (obj_id, cls) affinity"]
    B -->|full or miss| C["2. Fresh FREE Segment (O(1))\nbucket 0 if above meta reserve"]
    C -->|no FREE| D["3. Tier 1: Exact-Slab Threaded (O(1))\nemptiest bucket of cls with free_slots > 0"]
    D -->|none| E["3b. Demote HOLEY Larger Slab\nreclassify HOLEY seg from class > cls into cls"]
    E -->|none| F["4. Tier 2: Degraded Fallback\nsmaller slab classes (cls-1..0) or HOLEY holes for 4K"]
    F -->|none| G["5. Tier 3: Emergency Scan (buckets 1..30)\nguarantees zero false ENOSPC when free_aus >= want"]
```

- **Low/medium utilization:** tiers 1–2 (`append_allocs`) place writes sequentially per `(obj_id, cls)` without mixing hot and cold streams.
- **High utilization (80%+):** tier 3 (`threaded_allocs`) reuses exact-size freed slots in-place without background GC.
- **Extreme fragmentation:** tiers 4–5 split the allocation into multiple `PhysRun` extents (`gang_allocs`), guaranteeing zero false `ENOSPC` whenever physical free AUs exist.

### Contiguous, Holey, and Gang Allocations

Depending on pool fragmentation, a logical write and the underlying physical segments appear in three distinct forms:

```text
1. Contiguous (Full / Single-Run) Block — normal fast path (tiers 1-3):
   Logical write [LBA 0..7] (32 KiB)
     -> 1 PhysRun [PBA 400..407] inside one DATA segment
     -> 1 MetaRecord (PUT), 1 pwrite / 1 contiguous pread

2. Holey Segment (buckets 25..30) — physical free space fragmented into sub-slot holes:
   Segment (cls 3 = 8-AU slots): [1111 00 11] [1 000 1111] [11 00 1111] ...
     -> live_aus < seg_aus, but free_slots == 0 (no intact 8-AU slot)
     -> demoted into a smaller slab class (tier 3b) or scavenged for 4K / gang runs

3. Gang Block (gang_allocs) — multi-run write assembled across holes / segments (tiers 4-5):
   Logical write [LBA 0..7] (32 KiB, 8 AUs)
     |
     +--> PhysRun[0]: Seg 12 [PBA 12004..12005] (2 AUs)  \
     +--> PhysRun[1]: Seg 12 [PBA 12011..12013] (3 AUs)   > all PUTs kept in 1 MetaBatch
     +--> PhysRun[2]: Seg 19 [PBA 19002..19004] (3 AUs)  /  for atomic recovery
```

- **Full (contiguous) blocks** are the common case: `1 PhysRun`, `1 MetaRecord`, and zero-allocation single-I/O reads on the live aligned fast path.
- **Holey blocks / segments** occur when partial overwrites, discards, or mixed-size writes punch holes smaller than a segment's slab slot size (`free_slots == 0`). Instead of triggering data-copying GC, they are either reclassified to a smaller slab class (tier 3b) or reused directly by smaller / gang allocations.
- **Gang blocks (`gang_allocs`)** allow a large write to succeed even when no single contiguous slot of size `want_aus` exists anywhere on disk. `alloc_aus_locked()` returns a `SmallRuns` list of physical runs (`PhysRun`), `flush` keeps all `PUT` records of the same request in one `MetaBatch` so crash recovery validates them atomically, and `read` gathers the runs back into the caller's buffer.
- *(Unmapped / `DISCARD`ed logical ranges form **logical holes**: they consume zero physical AUs and read back as zeroes without disk I/O.)*

---

## 4. Write Path, Read Path, and Durability Model

### 4.1. Write Paths
1. **Staged write (`< 128 KiB`):** reserves slots in `staging_[active]`, copies data, computes `XXH3`, and updates `AdaptiveMap`. Repeated writes to the same LBA in the same generation coalesce in RAM. Overflowing `staging_` submits data + metadata without `FSYNC`.
2. **Large Direct Write (`>= 128 KiB`, 4 KiB-aligned buffer and offset):** bypasses `staging_` and `memcpy` — allocates physical extents immediately, submits `pwrite` directly from the caller's aligned buffer via `io_uring`, and appends only the 40-byte `MetaRecord` entries to `staging_.meta`. Under low free space (`free_aus_ < reserved + 4 * staging_slots_`), triggers a single-writer proactive quarantine reclaim.
3. **Sub-AU write (`au_size > 4 KiB`, e.g. 64 KiB HDD):** accumulates dirty 4 KiB slices in `sub_au_cache_` and flushes full AUs under striped `rmw_locks_[2048]`.

### 4.2. Read Path
- **Live aligned fast path (up to 256 AUs = 1 MiB):** acquires `ReadGuard`, resolves `lookup_pbas()`, pins `active_readers_`, and when all PBAs are contiguous and not staged/cached, issues a single zero-allocation `pread` directly into the caller's buffer.
- **Staged / cached reads:** hits in `staging_[0/1]` or `sub_au_cache_` are served directly from RAM without disk I/O.
- **Snapshot reads (`snap_gen != kGenInfinity`):** `resolve_pba(lba, snap_gen)` checks `live` (`birth_gen <= snap_gen`) and falls back to `HistoryPool::lookup(lba, snap_gen)`. Unmapped AUs return zeroes without disk I/O.

### 4.3. Group Commit and Quarantine Lifecycle

```text
Wave 1: [Data + Meta LSN=10] -> FSYNC -> durable_lsn = 10  (reusable_lsn still < 10)
                                           | retired PBAs from LSN=10 stay quarantined
                                           | until a later durable batch vouches for LSN=10

Wave 2: [Data + Meta LSN=11 (header.durable_lsn = 10)] -> FSYNC -> reusable_lsn = 10
                                                                     | + active_readers_ == 0
                                                                     +-> quarantine <= 10 drained!
```

```mermaid
flowchart LR
    W["write() / prepare()"] -->|"reserve slots"| S["active staging buffer (up to 8 MiB, 4 MiB at 4 KiB AU)"]
    S -->|"buffer full"| SUB0["submit data and metadata\nFSYNC if needed for compaction"]
    F["flush()"] -->|"already flushed?"| RET["instant return (0 I/O)"]
    F -->|"else swap staging 0/1"| SUB1["1 io_uring submit:\ndata runs + metadata batches"]
    SUB1 --> FSYNC["1x IORING_FSYNC_DATASYNC"]
    FSYNC --> Q["release quarantined blocks only through\na durable journal proof"]
    Q -->|"over target or rollover below reserve"| COMP["Incremental Meta-Log Compaction\n+ Superblock ping-pong"]
```

`flush()` and `flush_async()` drive the same coroutine-based flush and compaction state machines. The synchronous API uses an inline `AsyncIoQueue` adapter over `BlockDevice`; the asynchronous API uses the caller's queue. Both preserve the same staging, group-commit, and barrier semantics. The `raw://` backend uses the caller's queue for all reads, writes (including optimistic versioned async RMW for byte-unaligned ranges), snapshots, discards, and metadata updates without blocking or nested event-loop polling.

After a nonempty durable wave, automatic compaction runs while the chain exceeds
`2 + 2 * floor(compact_bytes / segment_bytes)`. On rollover it also tries to
restore two free segments. Each step retires the oldest segment. A pass stops
when the occupied journal space stops decreasing or all originally closed
segments have been visited. If a copy cannot fit, automatic compaction rolls
back the unsubmitted copy and leaves the durable wave intact. Manual compaction
reports failure in that case.

Each staging buffer keeps only the last OBJ_META per object. Flush and replay
record its LSN in RAM so older segments can discard superseded values. A
relocated value retains its original LSN as a lower bound because compaction
retires segments in order. The reserve is shared with journal growth. A wave
of distinct updates can still exceed available space before compaction.

The client atomicity unit is one aligned 4 KiB block for all allocation sizes. Larger writes can complete partially. The two staging buffers each hold at most 1024 AUs and at most 8 MiB of data. The sub-AU cache has its own 64 MiB limit.

With 4 KiB allocation units, `write_bytes()` and `write_bytes_async()` reserve one contiguous range of staging slots for an aligned request of up to 4 MiB. A full buffer triggers submission before hashing or copying that range. If submission fails or allocation runs out of space, no prefix of the rejected range becomes visible. Even when allocation spans physical segments, the journal keeps all PUT records for the request in one batch so recovery can validate them together.

A successful write is buffered. Call `flush()` or `flush_async()` for durability. Requests larger than 4 MiB can leave a completed prefix if a later part fails.

A device write or sync failure, including a submission exception during compaction, permanently faults the current Store. All handles sharing it reject reads, catalog requests, mutations and flushes with EIO. Pending disk reads retain their buffers until completion and report the failure. On a healthy store a read through a removed snapshot returns ENOENT, even if its UUID has since been reused. Close all handles and reopen the device to recover the durable state before retrying an operation. Read errors, invalid requests and space exhaustion alone do not trigger this transition.

An asynchronous writer that repeatedly finds the buffer full can reserve slots in the next buffer. After eight unsuccessful retries it requests priority, or after sixteen if the range occupies more than half the buffer. This leaves room for other writers during short bursts. Reservations expire on the next buffer switch after activation. A delayed event loop cannot block a flush or claim stale slots when the same buffer is reused. Priority is best effort and gives no strict bound on waiting time.

| Operation | Data Area Writes | Meta-Log Writes | `FSYNC` Barriers | Notes |
|---|---|---|---|---|
| **`write()` (no flush)** | **0** (buffered in RAM, up to 1024 AUs; 4 MiB at 4 KiB AU) | **0** (staged in RAM) | **0** | Repeated 4K writes to the same `lba` in the same generation coalesce **in-place in RAM** (0 allocs, 0 disk writes). Overflowing the staging buffer submits data+meta without `FSYNC`. |
| **`flush()`** | All dirty slots from the outgoing buffer (coalesced contiguous runs) | Data/metadata batches; an empty barrier batch if a flush that takes the lane must release quarantine | **1** (or **0** with group-commit piggybacking) | The `FSYNC` makes the wave durable. Quarantined blocks are freed only when a durable batch carries a sufficient `durable_lsn` proof; a piggybacked flush does not force reclamation. |
| **`prepare(tx_id)`** | Written to new RoW `pba` (via the staging buffer) | 1 `PREPARE` (40 B) | **0** (until `flush`) | Old `lba` is **not overwritten** and stays readable until `commit`. |
| **`commit(tx_id)` / `abort(tx_id)`** | **0** | 1 `COMMIT` / `ABORT` (40 B) | **0** (until `flush`) | On `abort`, staged `pba` extents are quarantined. |
| **`create_snapshot()`** | **0** | 1 `SNAP_CREATE` (40 B) | **0** (until `flush`) | O(1), increments the object generation. |
| **`delete_snapshot()`** | **0** | 1 `SNAP_DELETE` (40 B) | **0** (until `flush`) | Walk only the deleted snapshot’s list of retained blocks. Quarantine blocks born after the previous snapshot and transfer the rest to that snapshot. |
| **Meta-Log Compaction** | **0** (data blocks never move) | Compact dump of surviving metadata from oldest segment + `FSYNC`, then ping-pong `Superblock` + `FSYNC` | **up to 2 per segment** | Triggered automatically inside `flush()` / `flush_async()`. |

Each prepared extent carries a one-based ordinal within its transaction.
Compaction preserves it because moving an older segment to the tail can
reverse overlapping writes. Replay orders extents by ordinal and applies
an identical copy only once if a crash leaves both segments visible.
Transaction IDs can be reused after commit or abort. During compaction, a PREPARE
that does not match a pending extent is checked against live mappings
and snapshot history like a PUT.

Compaction can move an object's creation record and older snapshots
past a COMMIT. Replay keeps committed ranges in a sparse map until a
PUT, an original SNAP_CREATE or a compacted OBJ_CREATE establishes
their generation. Discards trim that map. A delete or a fresh object
creation drops it, so a commit for a deleted object cannot recreate it.

If PREPARE rotates out before COMMIT, compaction also copies the
snapshot version displaced by that extent. The surviving COMMIT alone
cannot identify the overwritten range. For a given object, LBA and PBA,
COMPACT_HIST supplies the exact lifetime, replacing any interval inferred
from the surviving operations. It also ends any overlapping inferred
mapping for a different PBA at the same LBA. Otherwise an intervening PUT
can keep a block already reused by another transaction. This also handles a crash that leaves
both copies visible after deleting the last snapshot changed the live
birth generation.

`durable_lsn` tracks data durability, while `reusable_lsn` is the greatest `durable_lsn` value carried by a batch that has itself passed `FSYNC`. Only `reusable_lsn` releases quarantine: a later crash may lose every newer non-durable batch and make its predecessor's header the recovery proof. An empty flush that takes the flush lane with pending quarantine appends a zero-record barrier batch before `FSYNC`. A flush whose sequence was already covered by another wave piggybacks instead and may leave quarantine pending. This keeps group commit independent of space reclamation. Allocation under space pressure explicitly takes a non-piggybacking flush lane and retries until reclamation makes progress; recovery also rebuilds the allocator from live metadata after its durable barrier.

### Write Amplification (WA)

For aligned writes to distinct 4 KiB AUs, each data block is written once.
A normal batch of `N` PUT records uses `align_up(48 + 40 × N, 4096)` bytes
of metadata. The 4 KiB alignment applies once per batch. Up to 101 records
fit in the first 4 KiB.

| Workload | Data | META | Total WA |
|---|---:|---:|---:|
| One write, then wait for flush | 4 KiB | 4 KiB | 2.00× |
| Two writes in one batch | 8 KiB | 4 KiB | 1.50× |
| 101 writes in one batch | 404 KiB | 4 KiB | 1.010× |
| 1024 writes in one batch | 4 MiB | 44 KiB | 1.011× |

Serial 4 KiB writes with a flush after each write give the worst case
for this PUT-only workload. Group commit can share the cost across writers.
For large batches the record payload adds about 1% (40 B per 4096 B).
These figures exclude segment links, separate barriers and compaction.

### Crash Recovery (`Store::open`)
1. Read `Superblock #0` and `#1`; select the valid copy with the highest `sb_seqno` (returning `OpenStatus::Unformatted` only when all 8 KiB are zero, and `OpenStatus::Corrupt` / `IoError` / `UnsupportedVersion` on errors so existing stores are never wiped).
2. Stream the active `META` segment chain starting from `meta_tail_seg` with `expected_lsn = meta_tail_lsn`, verifying `magic`, `lsn`, and `header_and_body_hash`. The first invalid or missing batch ends recovery; never apply a later batch past a gap.
3. A zero-record normal batch ends a flush wave with `FSYNC`. Every subsequent batch must carry a `durable_lsn` at least as high as that barrier's LSN. A lower value ends replay because a discarded suffix can still have matching LSNs and checksums after recovery fills a gap. Advance `proven_durable` with each accepted header. A later batch carries the LSN that had passed `FSYNC` before that batch was submitted. A checksummed header whose `durable_lsn` decreases or reaches its own LSN contradicts this ordering. Open returns `OpenStatus::Corrupt` before writing a recovery barrier.
4. For all batches with `lsn <= proven_durable`, data is guaranteed to have survived an earlier `FSYNC` — apply without reading data blocks.
5. For the remaining tail (`lsn > proven_durable`), read the referenced physical blocks from the Data Area and verify `XXH3_64bits(data) == rec.data_hash`. If any block in a batch did not reach disk (power loss / reorder / torn write), **that batch and everything after it is cleanly discarded**. Previously durable data remains intact thanks to RoW + quarantine up to `reusable_lsn`.
6. Rebuild the allocator while retaining every PBA referenced by the accepted journal prefix, including overwritten versions. Flush the device so all accepted data is persistent, then append a zero-record recovery barrier carrying the recovered tail as `durable_lsn` and `FSYNC` again. This orders the proof after the data. If the barrier starts a new META segment, persist it with a separate `FSYNC` before publishing the link. Otherwise a second crash could expose a discarded batch at the same LSN in that segment. The barrier may allocate META space, but cannot overwrite any block still needed by the recovered log. The barrier also fences discarded batches after an empty prefix or a failed data hash check. When the prefix already ends with a complete barrier, inspect the unused part of the buffered segment for later headers carrying that proof. Append a fresh barrier only if such headers could reappear as the journal grows. This check never applies records or follows links beyond the gap.
7. After the barrier is durable, rebuild the allocation bitmap and O(1) segment buckets from live objects, snapshots and pending transactions. Subsequent crashes retain the barrier and can use its proof without verifying already durable predecessors again.

The durability guarantee covers process crashes and power loss on a device that honors `FSYNC` and preserves previously written metadata. Recovery deliberately uses **point-in-time WAL semantics**: the first invalid or missing batch is treated as the logical end of the journal, and `open()` succeeds with the valid prefix even if a later batch had already been acknowledged by `flush()`. The format does not distinguish an unfinished crash tail from corruption of an older batch and never replays a suffix past a gap. There is one exception: an invalid first batch of a compacted tail (`meta_tail_lsn > 1`) makes `open()` fail with `OpenStatus::Corrupt`, because that batch was required to be durable before the superblock could select the tail.

Consequently, if storage corrupts an already durable batch outside the compacted-tail guard (or fails to honor `FSYNC`), that batch and every later acknowledged batch are discarded. This is outside the durability guarantee and requires restoration from a replica or external backup rather than an automatic `OpenStatus::Corrupt`. After such a recovery, the valid prefix becomes the new consistency point and later writes may overwrite the discarded suffix. `proven_durable` controls data-hash verification only within the valid prefix; it is not a persisted global watermark for every batch that may have passed `FSYNC`.

### Recovery and mirroring

The journal covers every chunk on the device. The `raw://` backend stores
each copy’s mirror state and configuration in `OBJ_META`, so losing a
durable journal suffix can roll back both data and mirror state across
multiple chunks.

The client [mirror layer](mirroring.md) chooses the source for repair.
At writable open with no other writers, it prefers a `CLEAN` in-sync data
copy and heals other non-`CLEAN` copies. A stale member requires resync.
An OST restart alone does not force a full resync of every chunk.

For example, a damaged journal can restore an earlier `CLEAN` copy with
the same `epoch` and `sync_id` as its peers if membership stayed unchanged.
The OST cannot distinguish this case from an incomplete crash tail in v1.
The mirror can skip repair or even select the rolled-back copy as its source.
If durable metadata corruption is suspected, keep the affected device
offline until all affected chunks can be restored from a trusted source.

**Not implemented in v1.** The mirror layer should detect this rollback
before serving reads or choosing a repair source. It should exclude a
known stale copy and resync it from a verified current replica. If it cannot
establish which copy is current, it should stop automatic repair.

One option is to compare a shared per-chunk write generation across replicas.
Device-local LSNs cannot order writes across replicas because each journal
also contains unrelated chunks.

---

## 5. RAM Budget

Formulas per OST disk (`seg_aus = 1024`, i.e. 4 MiB segments at 4K AU and 64 MiB segments at 64K AU):

| RAM Structure | Formula | 1 TiB NVMe (4K AU) | 4 TiB NVMe (4K AU) | 16 TiB NVMe (4K AU) | 16 TiB HDD (64K AU) |
|---|---|---|---|---|---|
| **Allocation bitmap** | `1 bit / AU` | 32 MiB | 128 MiB | 512 MiB | 32 MiB |
| **Segment descriptors (O(1) buckets)** | `16 B / segment` | 4 MiB | 16 MiB | 64 MiB | 4 MiB |
| **Two staging buffers + hash tables** | `2 * (min(1024 * au_size, 8 MiB) + 48 KiB)` | 8.1 MiB | 8.1 MiB | 8.1 MiB | 16.1 MiB *(at 128 slots)* |
| **`AdaptiveMap` (seq / large extents)** | `~70-200 B / 256-AU region` *(~70-200 KiB/GiB at 4K AU, 16x less at 64K AU)* | **~70-200 MiB** | **~0.3-0.8 GiB** | **~1.1-3.2 GiB** | **~70-200 MiB** |
| **`AdaptiveMap` (worst-case 100% rand AU, no snaps)** | `1 KiB / 256-AU region` (`uint32_t[256]`) *(1 MiB at 4K AU, 16 MiB at 64K AU)* | **1.00 GiB** | **4.00 GiB** | **16.0 GiB** | **1.00 GiB** |
| **`AdaptiveMap` (dense with live snapshots, 8-bit generation deltas)** | `1.25 KiB / 256-AU region` *(collapses to `1.00` when the last snapshot is deleted)* | **1.25 GiB** | **5.00 GiB** | **20.0 GiB** | **1.25 GiB** |
| **Total RAM (typical / worst-case no snaps)** | — | **0.2-1.05 GiB** | **0.6-4.15 GiB** | **2.0-16.6 GiB** | **0.2-1.05 GiB** |
| **Additional snapshot history per TiB retained** | 40 B per retained AU (24 B `HistoryPool::Node` + 16 B `DeadlistEntry`), before buckets and spare capacity | **10 GiB** | **10 GiB** | **10 GiB** | **640 MiB** |

**Recovery memory.** Replay reads one segment at a time and applies batches in journal order. It retains the suffix starting at the first unproven batch that requires data verification. Even metadata-only batches behind it must wait because a hash mismatch discards the entire suffix. A long interval without a new durability proof can still require memory proportional to that interval. It uses the allocator bitmap to protect all physical blocks referenced by the accepted prefix, including overwritten and discarded blocks. This prevents a recovery barrier that extends the log from reusing data needed to verify that prefix after another crash. Once the barrier is durable, recovery rebuilds the allocator from the surviving mappings, snapshot history, pending transactions and META chain.

**Snapshot generations.** Each chunk assigns increasing 32-bit generations. Deletion never reuses a generation. Snapshot creation stops before the counter wraps. Dense leaves store a shared base and optional 8-bit deltas, falling back to 32 bits per AU for a wider spread. Each retained block occupies a 24-byte history node and a 16-byte deadlist entry, plus hash buckets and spare capacity. Count only old block versions still pinned by snapshots. Several snapshots sharing one version incur this cost once.

---

## 6. Architectural Items Status

- **Open — Mirror rollback detection.** A `CLEAN` copy can have the same `epoch` and `sync_id` as its peers while missing flushed writes. [Detecting this case before reads and repair](#recovery-and-mirroring) remains outside the current implementation plan.
- **Implemented (Stages 4a and 4b) — Dynamic META segments:** Replaces a fixed meta-log ring with dynamic `META` segments from the unified pool (`LINK_NEXT_SEG`, 2 reserved `FREE` segments) + bounded compaction of the oldest segments + `CompactDenseRegion` (2064 B per 256 AUs) + replay with a one-segment read buffer (decoded batches and the recovery reference array remain in RAM as described above).
- **Implemented (Stage 4a) — 32-bit PBA limit:** `uint32_t pba` caps a single device at 16 TiB with 4 KiB AU; `format()` and `open()` reject configurations whose AU index space overflows (30-60 TiB QLC drives will need a 40-bit PBA or `au_size >= 8-16 KiB`).
- **Implemented (Stages 2 and 4b) — Snapshot history and dense maps.** A slab allocator stores history nodes. Dense regions use a shared generation base and per-AU deltas when possible. Full-region overwrites can convert dense mappings back to extents. Region descriptors are allocated on demand in 64-region pages.
- **Open — Threaded-mode fragmentation:** Large sequential overwrites in Threaded mode can fragment across free holes; an optional idle defragmenter can be added later if needed.
- **Implemented (Stages 4a and 4b) — Discard / TRIM:** `Store::discard()` (`MetaOp::DISCARD`) preserves blocks needed by active snapshots and auto-demotes empty dense regions back to extent mode.
- **Open — Read-path checksum verification:** `XXH3` data hashes are verified during crash recovery (`Store::open`). Regular live reads skip this check.

## 7. Bounded replay checks

> **Note:** Check the [stage status](#status) before running these commands. The TLC checks require **Stage 3**. `librawlogstore/tests/test_all` starts with primitive tests in **Stage 2**. **Stage 4a** adds core recovery tests, **4b** adds snapshot and compaction tests, and **4c** adds the full recovery suite described below.

### TLA+ models (Stage 3)

Once Stage 3 lands, run `.github/tools/check-logstore-tla.sh /path/to/tla2tools.jar` with TLC
1.7.4 and Java 21. The workflow pins the JAR checksum. The two physical
models check up to three writes and one compaction with one or two LBAs.
Their negative controls must violate `RecoveryLegal`.

`RawLogStoreSnapshots` checks logical replay independently of PBA allocation.
It enumerates up to five operations on two LBAs, one snapshot and one
oldest-segment rotation. Writers may stage changes during the segment read
and after filtering. The model checks both superblock choices against the
previous durable view, then checks the flushed state against a snapshot
image taken at creation. Skipping the drain or losing history must violate
`CrashReplay`. The model abstracts the drain and metadata writes as atomic
steps. It does not cover torn records, multiple generations or EC transactions.

### C++ recovery checks (Stages 4a–4c)

Once Stage 4c lands, run `librawlogstore/tests/test_all` with tests enabled. The crash matrix
enumerates every subset of pending 4 KiB sectors before each device flush
in a bounded workload and again during `Store::open`. Surviving writes to
the same sector retain submission order. Dropping the remaining writes
also covers cuts earlier in the wave. The simulator is test-only.

The reference model copies logical blocks at snapshot creation. Each
modeled update wave fits in one normal batch. The recovered objects,
snapshot images and prepared transactions must agree with one complete
state before or after that wave. Committing transactions on a disposable
copy checks their payloads. Interrupting recovery must preserve its
chosen state. The matrix also writes, flushes and reopens after recovery.
Separate gap tests cover multiple object metadata batches. These checks
assume atomic 4 KiB sectors and successful flushes. The matrix covers a
bounded sequence of operations.

To run more mixed histories or replay a single failing seed, use
`librawlogstore/tests/test_all --history-seed 83`. For a larger sweep run
`seq 1 1024 | xargs -P 8 -n 1 librawlogstore/tests/test_all --history-seed`.
Each process uses its own in-memory device.

A separate queue test runs every event order for one delayed read and
two flushes with a snapshot between writes. It checks the recovered
image at each successful flush callback. In test builds, `stats()`
also reconstructs physical ownership from the META chain, live blocks,
snapshot history, pending transactions and quarantine. It checks for
duplicate owners and compares the result with allocator bookkeeping.
