# RawLogStore v1 — Local Redirect-on-Write Storage Engine

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* refers to the implementation stages below.

| Feature | Stage | Status | Where |
|---|---|---|---|
| `librawio` nested completion dispatch & `submit_pending()` | 1 | ✅ | `librawio/src/uring_queue.cpp`; `test_multiplex` |
| On-disk format types (`RAWLOGS1`), `IoUringDevice` (`O_DIRECT`, `flock`), `AdaptiveMap` | 2 | ✅ | `librawlogstore/include/rawlogstore/{types,block_device,adaptive_map}.hpp`, `librawlogstore/src/{block_device,adaptive_map}.cpp` |
| Bounded TLA+ recovery and snapshot models + TLC workflow | 3 | ✅ | `spec/RawLogStore*.tla`, `.github/workflows/logstore-tla.yml` |
| `Store` core engine: staging, group commit, quarantine, crash recovery | 4a | ✅ | `librawlogstore/src/{store,io,flush,recovery}.cpp`; `librawlogstore/tests/test_all` |
| O(1) snapshots (`HistoryPool`, deadlists) and incremental metadata compaction | 4b | ✅ | `librawlogstore/src/{snapshot,compaction}.cpp`; `librawlogstore/tests/test_all` |
| Sub-AU coalescing, 2-phase EC primitives, fast paths & `RawioQueueAdapter` | 4c | ✅ | `librawlogstore/src/{io,transaction}.cpp`, `librawlogstore/include/rawlogstore/rawio_adapter.hpp`; `librawlogstore/tests/test_all` |
| `raw://` backend, `RawioQueueAdapter`, zero-alloc read/write fast paths, OST integration | 5 | ✅ | `src/raw_backend.{hpp,cpp}`, `librawlogstore/include/rawlogstore/rawio_adapter.hpp`, `ost/src/main.cpp`; `RawBackendTest.*` |

### Implementation stages

1. **Stage 1 (`librawio`)** — keep `uring::Queue` completion tokens alive across nested `wait()` calls and add `submit_pending()`.
2. **Stage 2 (Primitives)** — introduce `librawlogstore` build wiring, `RAWLOGS1` format structs, `IoUringDevice` with exclusive `flock`, and two-level `AdaptiveMap` (extents ↔ dense leaves).
3. **Stage 3 (Formal checks)** — add bounded TLA+ recovery and snapshot models (positive and negative controls) plus TLC CI workflow.
4. **Stage 4 (Storage engine)** — implement `Store` (RoW threaded logging, double-buffered staging, group commit, quarantine, incremental metadata compaction, O(1) snapshots, sub-AU coalescing, 2-phase EC primitives) and crash-recovery test suite.
5. **Stage 5 (`raw://` & OST)** — expose `librawlogstore` through `raw://`, wire `RawioQueueAdapter` and zero-allocation direct read/write fast paths, disable `MetaCache` for `raw://` in `rawstor-ost`, and add end-to-end backend tests.

---

Standalone C++20 local storage engine for `rawstor-ost` built around **in-RAM hot metadata + compact metadata change log + Threaded Logging without mandatory GC**.

Source layout:
- Format and types: `include/rawlogstore/types.hpp`
- Block layer (`io_uring`): `include/rawlogstore/block_device.hpp`, `src/block_device.cpp` (test devices in `tests/test_devices.{hpp,cpp}`)
- Adaptive RAM map: `include/rawlogstore/adaptive_map.hpp`, `src/adaptive_map.cpp`
- Store API, device lifecycle, allocation and object metadata live in `include/rawlogstore/store.hpp` and `src/store.cpp`.
- `src/io.cpp` handles reads, writes, discard and sub-AU caching.
- `src/flush.cpp` submits staged data and metadata and coordinates group commit.
- `src/compaction.cpp` compacts the metadata log. `src/recovery.cpp` replays it and rebuilds the allocator.
- `src/snapshot.cpp` tracks live mappings and snapshot history. `src/transaction.cpp` implements two-phase writes and EC updates.

---

## 1. On-Disk Layout (Unified Segment Pool — No Fixed Meta-Log Ring)

The underlying raw block device or regular file consists of **2 regions**: a ping-pong Superblock pair and a unified pool of fixed-size segments (`seg_aus * au_size`) from which both `DATA` and `META` segments are dynamically allocated.

```text
Offset 0          4 KiB             8 KiB          align_up(8192, au_size) = data_offset       total_bytes
+-----------------+-----------------+--------------+---------------------------------------------+
| Superblock #0   | Superblock #1   | AU alignment | Unified Segment Pool [0 .. N-1]            |
| (4 KiB, even)   | (4 KiB, odd)    | padding      | (seg_aus * au_size each)                    |
+-----------------+-----------------+--------------+---------------------------------------------+
                                     0 B at 4 KiB AU  [META] -> [DATA] -> [DATA] -> [META] -> ...
  ping-pong via sb_seqno & 1          META segments are linked via LINK_NEXT_SEG;
  updated when meta_tail_seg moves    grow/shrink dynamically from the shared pool (2 FREE reserved)
```

### 1.1. Superblock (80 bytes, padded to 4 KiB)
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
    uint32_t reserved0;
    uint64_t meta_tail_lsn;    // first LSN at offset 0 of meta_tail_seg
    uint64_t checksum;         // XXH3_64bits over the struct (with checksum = 0)
    uint64_t journal_seed;     // nonzero random seed chosen on format
}; // 80 bytes (padded to 4096 bytes)
```

Formatting replaces both superblocks and chooses a fresh 64-bit seed. Every META batch checksum, including LINK and recovery barriers, uses this seed. Reusing an LSN and disk offset cannot by itself make a previous journal entry valid. Formatting does not erase the data area.

The format uses the RAWLOGS1 signature and version 1. Experimental RAWLOGS0 images are incompatible. Opening an unsupported format returns `OpenStatus::UnsupportedVersion` without reformatting the device.

### 1.2. Meta-Log Batch (48-byte header, batch aligned to 4 KiB)
Sequential stream of batches inside the current `META` segment. The last 4 KiB of each `META` segment is reserved for `LINK_NEXT_SEG(next_meta_seg_id)` — when space runs out, an O(1) `FREE` segment is allocated from `bucket_head_[0]`, `LINK_NEXT_SEG` is written at the tail of the old segment, and writes continue at offset `0` of the new segment in the same `io_uring` batch.

```cpp
struct alignas(8) MetaBatchHeader {
    uint64_t magic;                // 0x524C4D4241544348 ("RLMBATCH")
    uint64_t lsn;                  // strictly monotonic: 1, 2, 3, ...
    uint64_t durable_lsn;          // max LSN guaranteed to have passed FSYNC earlier
    uint32_t record_count;         // number of records (MetaRecord or CompactDenseRegion)
    uint32_t total_bytes;          // total batch size, multiple of 4 KiB
    uint32_t flags;                // 0 = Normal, 1 = DenseRegion, 2 = ObjMeta
    uint32_t reserved;
    uint64_t header_and_body_hash; // XXH3_64bits_withSeed(header[hash=0] + payload, journal_seed)
}; // 48 bytes
```

### 1.3. MetaRecord (40 bytes) and CompactDenseRegion (2064 bytes per 256 AUs)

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

## 2. Write Path and Durability Model

```mermaid
flowchart LR
    W["write() / prepare()"] -->|"reserve slots"| S["active StagingBuffer (up to 8 MiB, 4 MiB at 4 KiB AU)"]
    S -->|"buffer full"| SUB0["submit_batch(data + MetaBatch)\nno FSYNC"]
    F["flush()"] -->|"piggyback: flushed_seq >= want_seq?"| RET["instant return (0 I/O)"]
    F -->|"else swap staging 0/1"| SUB1["1 io_uring submit:\ndata runs + metadata batches"]
    SUB1 --> FSYNC["1x IORING_FSYNC_DATASYNC"]
    FSYNC --> Q["drain quarantine_ only through\na durable journal proof"]
    Q -->|"meta_chain > target"| COMP["Incremental Meta-Log Compaction\n+ Superblock ping-pong"]
```

`flush()` and `flush_async()` drive the same coroutine-based flush and compaction state machines. The synchronous API uses an inline `AsyncIoQueue` adapter over `BlockDevice`; the asynchronous API uses the caller's queue. Both preserve the same staging, group-commit, and barrier semantics. The `raw://` backend also uses the caller's queue for 4 KiB-aligned reads and writes on every AU size. Byte-unaligned RMW keeps its synchronous disk read under the per-AU serialization lock to avoid a separate AU-versioning protocol.

The client atomicity unit is one aligned 4 KiB block for all allocation sizes. Larger writes can complete partially. The two staging buffers each hold at most 1024 AUs and at most 8 MiB of data. The sub-AU cache has its own 64 MiB limit.

With 4 KiB allocation units, `write_bytes()` and `write_bytes_async()` reserve one contiguous range of staging slots for an aligned request of up to 4 MiB. A full buffer triggers submission before hashing or copying that range. If submission fails or allocation runs out of space, no prefix of the rejected range becomes visible. Even when allocation spans physical segments, the journal keeps all PUT records for the request in one batch so recovery can validate them together.

A successful write is buffered. Call `flush()` or `flush_async()` for durability. Requests larger than 4 MiB can leave a completed prefix if a later part fails.

A device write or sync failure, including a submission exception during compaction, permanently faults the current Store. All handles sharing it reject reads, catalog requests, mutations and flushes with EIO. Pending disk reads retain their buffers until completion and report the failure. On a healthy store a read through a removed snapshot returns ENOENT, even if its UUID has since been reused. Close all handles and reopen the device to recover the durable state before retrying an operation. Read errors, invalid requests and space exhaustion alone do not trigger this transition.

An asynchronous writer that repeatedly finds the buffer full can reserve slots in the next buffer. After eight unsuccessful retries it requests priority, or after sixteen if the range occupies more than half the buffer. This leaves room for other writers during short bursts. Reservations expire on the next buffer switch after activation. A delayed event loop cannot block a flush or claim stale slots when the same buffer is reused. Priority is best effort and gives no strict bound on waiting time.

| Operation | Data Area Writes | Meta-Log Writes | `FSYNC` Barriers | Notes |
|---|---|---|---|---|
| **`write()` (no flush)** | **0** (buffered in RAM `staging_`, up to 1024 AUs; 4 MiB at 4 KiB AU) | **0** (in RAM `stg.meta`) | **0** | Repeated 4K writes to the same `lba` in the same generation coalesce **in-place in RAM** (0 allocs, 0 disk writes). Overflowing the staging buffer submits data+meta without `FSYNC`. |
| **`flush()`** | All dirty slots from `flushing` (coalesced contiguous runs) | Data/metadata batches; an empty barrier batch if a flush that takes the lane must release quarantine | **1** (or **0** with group-commit piggybacking) | The `FSYNC` makes the wave durable. Quarantined blocks are freed only when a durable batch carries a sufficient `durable_lsn` proof; a piggybacked flush does not force reclamation. |
| **`prepare(tx_id)`** | Written to new RoW `pba` (via `staging_`) | 1 `PREPARE` (40 B) | **0** (until `flush`) | Old `lba` is **not overwritten** and stays readable until `commit`. |
| **`commit(tx_id)` / `abort(tx_id)`** | **0** | 1 `COMMIT` / `ABORT` (40 B) | **0** (until `flush`) | On `abort`, staged `pba` extents are quarantined. |
| **`create_snapshot()`** | **0** | 1 `SNAP_CREATE` (40 B) | **0** (until `flush`) | O(1), increments `obj.cur_gen`. |
| **`delete_snapshot()`** | **0** | 1 `SNAP_DELETE` (40 B) | **0** (until `flush`) | Walks only `deadlists[snap_gen]`: blocks with `birth > g_prev` are quarantined; others move to `deadlists[g_prev]`. |
| **Meta-Log Compaction** | **0** (data blocks never move) | Compact dump of surviving metadata from oldest segment + `FSYNC`, then ping-pong `Superblock` + `FSYNC` | **2** (infrequent, incremental 1 seg at a time) | Triggered automatically inside `flush()` / `flush_async()`. |

Each prepared extent carries a one-based ordinal within its transaction.
Compaction preserves it because moving an older segment to the tail can
reverse overlapping writes. Replay orders extents by ordinal and applies
an identical copy only once if a crash leaves both segments visible.
Older records with ordinal zero retain journal order. Their original
order cannot be inferred if compaction already changed it. Transaction
IDs can be reused after commit or abort. During compaction, a PREPARE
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
- **Data WA = 1.00x** (no double data write to WAL, no GC data copying).
- **Meta WA:** on random 4K, `40 B / 4096 B ≈ 1.0%` per record, plus ~1-2% amortized from meta-log compaction.
- **Total WA** is workload- and flush-frequency-dependent; RoW avoids the 2x data journaling multiplier of WAL stores.

### Crash Recovery (`Store::open`)
1. Read `Superblock #0` and `#1`; select the valid copy with the highest `sb_seqno` (returning `OpenStatus::Unformatted` only when all 8 KiB are zero, and `OpenStatus::Corrupt` / `IoError` / `UnsupportedVersion` on errors so existing stores are never wiped).
2. Stream the active `META` segment chain starting from `meta_tail_seg` with `expected_lsn = meta_tail_lsn`, verifying `magic`, `lsn`, and `header_and_body_hash`. The first invalid or missing batch ends recovery; never apply a later batch past a gap.
3. A zero-record normal batch ends a flush wave with `FSYNC`. Every subsequent batch must carry a `durable_lsn` at least as high as that barrier's LSN. A lower value ends replay because a discarded suffix can still have matching LSNs and checksums after recovery fills a gap. Advance `proven_durable` with each accepted header. A later batch carries the LSN that had passed `FSYNC` before that batch was submitted. A checksummed header whose `durable_lsn` decreases or reaches its own LSN contradicts this ordering. Open returns `OpenStatus::Corrupt` before writing a recovery barrier.
4. For all batches with `lsn <= proven_durable`, data is guaranteed to have survived an earlier `FSYNC` — apply without reading data blocks.
5. For the remaining tail (`lsn > proven_durable`), read the referenced physical blocks from the Data Area and verify `XXH3_64bits(data) == rec.data_hash`. If any block in a batch did not reach disk (power loss / reorder / torn write), **that batch and everything after it is cleanly discarded**. Previously durable data remains intact thanks to RoW + quarantine up to `reusable_lsn`.
6. Rebuild the allocator while retaining every PBA referenced by the accepted journal prefix, including overwritten versions. Flush the device so all accepted data is persistent, then append a zero-record recovery barrier carrying the recovered tail as `durable_lsn` and `FSYNC` again. This orders the proof after the data. If the barrier starts a new META segment, persist it with a separate `FSYNC` before publishing the link. Otherwise a second crash could expose a discarded batch at the same LSN in that segment. The barrier may allocate META space, but cannot overwrite any block still needed by the recovered log. The barrier also fences discarded batches after an empty prefix or a failed data hash check. When the prefix already ends with a complete barrier, inspect the unused part of the buffered segment for later headers carrying that proof. Append a fresh barrier only if such headers could reappear as the journal grows. This check never applies records or follows links beyond the gap.
7. After the barrier is durable, rebuild `used_bitmap_` and O(1) `segments_` buckets from live objects, snapshots and pending transactions. Subsequent crashes retain the barrier and can use its proof without verifying already durable predecessors again.

The durability guarantee covers process crashes and power loss on a device that honors `FSYNC` and preserves previously written metadata. Recovery deliberately uses **point-in-time WAL semantics**: the first invalid or missing batch is treated as the logical end of the journal, and `open()` succeeds with the valid prefix even if a later batch had already been acknowledged by `flush()`. The format does not distinguish an unfinished crash tail from corruption of an older batch and never replays a suffix past a gap. There is one exception: an invalid first batch of a compacted tail (`meta_tail_lsn > 1`) makes `open()` fail with `OpenStatus::Corrupt`, because that batch was required to be durable before the superblock could select the tail.

Consequently, if storage corrupts an already durable batch outside the compacted-tail guard (or fails to honor `FSYNC`), that batch and every later acknowledged batch are discarded. This is outside the durability guarantee and requires restoration from a replica or external backup rather than an automatic `OpenStatus::Corrupt`. After such a recovery, the valid prefix becomes the new consistency point and later writes may overwrite the discarded suffix. `proven_durable` controls data-hash verification only within the valid prefix; it is not a persisted global watermark for every batch that may have passed `FSYNC`.

---

## 3. RAM Budget

Formulas per OST disk (`seg_aus = 1024`, i.e. 4 MiB segments at 4K AU and 64 MiB segments at 64K AU):

| RAM Structure | Formula | 1 TiB NVMe (4K AU) | 4 TiB NVMe (4K AU) | 16 TiB NVMe (4K AU) | 16 TiB HDD (64K AU) |
|---|---|---|---|---|---|
| **`used_bitmap_`** | `1 bit / AU` | 32 MiB | 128 MiB | 512 MiB | 32 MiB |
| **`segments_` (O(1) buckets)** | `16 B / segment` | 4 MiB | 16 MiB | 64 MiB | 4 MiB |
| **`staging_[2]` + hash tables** | `2 * (min(1024 * au_size, 8 MiB) + 48 KiB)` | 8.1 MiB | 8.1 MiB | 8.1 MiB | 16.1 MiB *(at 128 slots)* |
| **`AdaptiveMap` (seq / large extents)** | ~70-200 KiB / GiB | **~70-200 MiB** | **~0.3-0.8 GiB** | **~1.1-3.2 GiB** | **~70-200 MiB** |
| **`AdaptiveMap` (worst-case 100% rand 4K, no snaps)** | `1 KiB / 1 MiB` (`uint32_t[256]`) | **1.00 GiB** | **4.00 GiB** | **16.0 GiB** | **1.00 GiB** |
| **`AdaptiveMap` (worst-case + live snaps, `delta_gen` 8-bit)** | `1.25 KiB / 1 MiB` *(collapses to `1.00` when snaps deleted)* | **1.25 GiB** | **5.00 GiB** | **20.0 GiB** | **1.25 GiB** |
| **Total RAM (typical / worst-case no snaps)** | — | **0.2-1.05 GiB** | **0.6-4.15 GiB** | **2.0-16.6 GiB** | **0.3-1.17 GiB** |

**Recovery memory.** Replay reads one segment at a time and applies batches in journal order. It retains the suffix starting at the first unproven batch that requires data verification. Even metadata-only batches behind it must wait because a hash mismatch discards the entire suffix. A long interval without a new durability proof can still require memory proportional to that interval. It uses the allocator bitmap to protect all physical blocks referenced by the accepted prefix, including overwritten and discarded blocks. This prevents a recovery barrier that extends the log from reusing data needed to verify that prefix after another crash. Once the barrier is durable, recovery rebuilds the allocator from the surviving mappings, snapshot history, pending transactions and META chain.

**Snapshot generations.** Each chunk assigns increasing 32-bit generations. Deletion never reuses a generation. Snapshot creation stops before the counter wraps. Dense leaves store a shared base and optional 8-bit deltas, falling back to 32 bits per AU for a wider spread. Each retained block occupies a 16-byte history node and a 16-byte deadlist entry, plus hash buckets and spare capacity. At 4 KiB per AU these entries alone cost 8 MiB per GiB of retained data.

---

## 4. Architectural Items Status

- **Done — Dynamic META segments:** Replaced fixed meta-log ring with dynamic `META` segments from the unified pool (`LINK_NEXT_SEG`, 2 reserved `FREE` segments) + incremental compaction of 1 oldest segment + `CompactDenseRegion` (2064 B per 256 AUs) + replay with a one-segment read buffer (decoded batches and the recovery reference array remain in RAM as described above).
- **Enforced — 32-bit PBA limit:** `uint32_t pba` caps a single device at 16 TiB with 4 KiB AU; `format()` and `open()` reject configurations whose AU index space overflows (30-60 TiB QLC drives will need a 40-bit PBA or `au_size >= 8-16 KiB`).
- **Done — Compact snapshot history & dense-leaf RAM:** Moved `history` to flat slab `HistoryPool` (zero per-entry `malloc`, `snap_delete` ~1.0 ms), compressed `DenseLeaf` generations to `base_gen + uint8_t delta_gen[256]` (1.25 GiB/TiB with live snapshots, collapsing to 1.00 GiB/TiB via `collapse_birth_gen()` once the last snapshot is deleted), and added dense-to-extent demotion on full-region overwrites (`kDenseThreshold = 64`). Region descriptors are allocated on demand in 64-region pages, so sparse object size does not determine map RAM usage.
- **Open — Threaded-mode fragmentation:** Large sequential overwrites in Threaded mode can fragment across free holes; an optional idle defragmenter can be added later if needed.
- **Done — Discard / TRIM:** Implemented `Store::discard()` (`MetaOp::DISCARD`) preserving blocks needed by active snapshots and auto-demoting empty dense regions back to extent mode.
- **Open — Read-path checksum verification:** `XXH3` data hashes are currently verified during crash recovery (`Store::open`), not on regular live `read()` calls (for bitrot / EC Stage 4).

## 5. Bounded replay checks

Run `.github/tools/check-logstore-tla.sh /path/to/tla2tools.jar` with TLC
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

### C++ recovery checks

Run `librawlogstore/tests/test_all` with tests enabled. The crash matrix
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
