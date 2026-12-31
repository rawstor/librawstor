# MDS on PolarDB-on-RawStor

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet.

| Feature | Phase | Status | Where |
|---|---|---|---|
| Pluggable `db::Database` abstraction (`--db URI`) | 0 | ✅ | `mds/src/database.hpp`, `mds/src/database.cpp` |
| Generic `rawstd::caspaxos` (`Acceptor<V>`, `Proposer<V>`, 1-round `next` ballot) | 0 | ✅ | `librawstd/include/rawstd/caspaxos.hpp`, [CASPaxos](caspaxos.md) |
| PolarDB-on-RawStor prototype (`rawstor-pgfsd`, 2-object Extent-FS, `LeaseBlock`, PG 17 logical replication) | 0 | ✅ | `PolarDB-for-PostgreSQL/external/rawstor_pgfsd` |
| Cross-DBMS SQL cleanup in `mds/src/store.cpp` + `PostgresDatabase` (`libpq`, `--db postgres://...`) | 1 | ❌ | `mds/src/postgres_database.cpp` |
| DB worker thread pool + in-transaction `authorize()` (`SELECT ... FOR UPDATE`) | 1 | ❌ | `mds/src/store.cpp`, `mds/src/client.cpp` |
| Active-Passive MDS leader election (`pg_advisory_lock`) | 1 | ❌ | `mds/src/main.cpp` |
| Shared-OST registration & protection of `meta_obj`/`data_obj` | 1 | ❌ | `mds/src/store.cpp` |
| `rawstor-pgfsd --direct` (comma-separated `ost://` mirrors, fixed sparse `data_obj`) | 1 | ❌ | `rawstor_pgfsd.cpp` |
| Etcd-free PolarDB Primary failover & bootstrap OST map via `rawstd::caspaxos` (`PolarClusterState`) | 1 | ❌ | `rawstor_pgfsd.cpp` |
| In-place OST replacement under live `rawstor-pgfsd` (local `MembershipResolver`) | 1.5 | ❌ | `rawstor_pgfsd.cpp` |
| Active-Active stateless MDS (`UNLOGGED` `ost_leases`/`ost_ballots`, controller advisory lock, RO replica reads) | 2 | ❌ | `mds/src/store.cpp`, `mds/src/main.cpp` |

Status: **proposed**. Supersedes the earlier v2 custom primary+log replication note in [MDS design](mds.md#mds-server-v1-single-instance) while keeping SQLite supported for single-node deployments.

---

## Motivation and goals

Today [`rawstor-mds`](mds-server.md) persists chunk layouts, versions, migration plans and local witness records in a single SQLite file (`WAL`, `synchronous=FULL`) behind a process-wide mutex ([MDS database schema](mds-database.md), `mds/include/mds/store.hpp`). That leaves a single point of failure (recovering from host loss requires a cluster-wide `rawstor-mds --reconstruct` scan) and serializes all metadata operations on one connection.

With **PolarDB-on-RawStor** (`rawstor-pgfsd` exposing a 2-object Extent-FS with RW Primary + shared-storage RO replicas and monotonic `LeaseBlock` fencing), `rawstor-mds` can run on PostgreSQL / PolarDB for high availability and higher control-plane concurrency without introducing an external consensus service (`etcd` or ZooKeeper).

### Phase 1 goals (Active-Passive HA)

- Eliminate the single-file SQLite SPOF by storing MDS state in a PolarDB-on-RawStor cluster (RW Primary + 1–2 RO replicas) backed by **shared cluster OSTs** (3 replicas across failure domains).
- **No `etcd` or external DCS:** reuse `rawstd::caspaxos` ([CASPaxos](caspaxos.md)) inside `rawstor-pgfsd` for linearizable Primary election, lease fencing, and atomic storage of the bootstrap OST map for MDS's own objects.
- Implement `PostgresDatabase` (`--db postgres://...`) behind the existing `db::Database` interface (`mds/src/database.hpp`) while keeping `sqlite://` intact for unit tests, CI, and single-node setups.
- Decouple blocking `libpq` calls from `io_uring` worker loops via a DB worker pool and allow concurrent read-only `RESOLVE_OBJECT`/`LIST` queries.
- Register PolarDB-MDS's own `meta_obj` and `data_obj` inside MDS tables so `Reconciler`, `rawstor object list --held-by`, and `--reconstruct` stay consistent on shared OSTs.

### Non-goals for Phase 1

- **Active-Active multi-MDS** (multiple serving `rawstor-mds` instances and RO-replica reads for `RESOLVE_OBJECT`) — designed for here so the schema and locking rules carry over cleanly, enabled in Phase 2.
- **Multi-MDS client/OST failover** (`mds://h1:7776,h2:7776,...` in `librawstor` and multiple `--mds` endpoints in `rawstor-ost`) — tracked separately; Phase 1 routes clients and OSTs to a single endpoint (VIP / L4 LB / DNS).
- **Online in-place OST replacement under live `rawstor-pgfsd`** via a local `ChunkMove` membership resolver — accommodated in `PolarClusterState`, deferred to Phase 1.5/2 (Phase 1 uses PG 17 logical replication for permanent OST replacement).

### Decision revalidation (vs `docs/mds.md` v2 plan)

In [MDS design](mds.md#mds-server-v1-single-instance), v2 originally planned a custom primary + replicated log over SQLite and rejected PostgreSQL (*"An external server and its operational surface for kilobytes of state; breaks 'MDS = one binary'"*). PolarDB-on-RawStor changes that trade-off:

| Earlier decision in `docs/mds.md` | Verdict | Rationale |
|---|---|---|
| SQLite (`sqlite://`) for single-node MDS | **Keep** | Preserves "MDS = one binary" for dev, CI, and small block-only clusters without S3 |
| Custom `primary + replicated log` for HA MDS | **Replace with `PostgresDatabase` (`postgres://`) + PolarDB-on-RawStor** | Avoids designing, proving, and maintaining a custom Raft/log-shipping engine over SQLite; reuses PolarDB-on-RawStor already shipped with the platform (e.g., S3); `--db postgres://...` also works against any external PostgreSQL 17 |
| Replica reads with `revision` lag detection | **Keep for Phase 2** | Maps naturally onto PolarDB RO replicas; clients already validate object `revision` and chunk `epoch` against OSTs |

---

## Architecture and breaking the bootstrap cycle

Today `rawstor-pgfsd` opens its two storage objects (`meta_obj` and `data_obj`) through `mds://<host>:<port>/<uuid>`. Placing `rawstor-mds`'s own database on `mds://` would create a circular dependency on cold start and during recovery.

### Direct `ost://` bootstrap for PolarDB-MDS

`librawstor` already provides client-side N-way mirroring with CASPaxos quorum, online resync, and auto-rejoin **without an MDS**, using comma-separated target URIs (`ost://host1:7777/<uuid>,ost://host2:7777/<uuid>,ost://host3:7777/<uuid>` — see [Mirroring](mirroring.md)). We separate the two planes cleanly:

- **PolarDB-MDS** runs `rawstor-pgfsd --direct`, addressing `meta_obj` and `data_obj` directly on 3 shared cluster OSTs without talking to `rawstor-mds`.
- **All other PolarDB clusters** (such as the S3 metadata plane and user databases) and block volumes run normally over `mds://`.

```mermaid
flowchart TB
    subgraph Clients ["Data and App Plane"]
        VM["VM / VDUSE / vhost"]
        S3["S3 gateway + PolarDB-S3"]
    end

    subgraph Control ["Control Plane (3 nodes)"]
        MDS1["rawstor-mds (Active)<br/>pg_advisory_lock"]
        MDS2["rawstor-mds (Standby)"]
        PG1["PolarDB-MDS Primary (RW)"]
        PG2["PolarDB-MDS Replica 1 (RO)"]
        PG3["PolarDB-MDS Replica 2 (RO)"]
        PFS1["rawstor-pgfsd (--direct)<br/>CASPaxos peer 1"]
        PFS2["rawstor-pgfsd (--direct)<br/>CASPaxos peer 2"]
        PFS3["rawstor-pgfsd (--direct)<br/>CASPaxos peer 3"]

        MDS1 -- "libpq (pool)" --> PG1
        MDS2 -. "standby lock" .-> PG1
        PG1 <--> PFS1
        PG2 <--> PFS2
        PG3 <--> PFS3
        PFS1 <--> |"CASPaxos: PolarClusterState"| PFS2
        PFS2 <--> |"CASPaxos: PolarClusterState"| PFS3
        PFS1 <--> |"CASPaxos: PolarClusterState"| PFS3
    end

    subgraph Storage ["Shared Cluster OSTs (raw:// RawLogStore)"]
        OST1["rawstor-ost 1 (rack 1)<br/>meta_obj + data_obj + user chunks"]
        OST2["rawstor-ost 2 (rack 2)<br/>meta_obj + data_obj + user chunks"]
        OST3["rawstor-ost 3 (rack 3)<br/>meta_obj + data_obj + user chunks"]
        OSTN["rawstor-ost 4..N<br/>user chunks"]
    end

    VM -- "mds:// (control)" --> MDS1
    S3 -- "mds:// (control)" --> MDS1
    VM -. "ost:// (direct data)" .-> Storage
    S3 -. "ost:// (direct data)" .-> Storage

    PFS1 -- "direct ost:// (3-way CASPaxos)" --> OST1
    PFS1 -- "direct ost://" --> OST2
    PFS1 -- "direct ost://" --> OST3
    PFS2 -. "direct ost:// (RO)" .-> OST1
    PFS2 -. "direct ost:// (RO)" .-> OST2
    PFS2 -. "direct ost:// (RO)" .-> OST3
```

---

## Self-hosted MDS objects on shared OSTs

### Geometry and fixed sparse cap (`--direct`)

In `src/target.cpp`, `Target::resize()` returns `ENOTSUP` on plain (non-`mds://`) targets. For the MDS database this is not a bottleneck:

- Even with millions of chunks, the MDS layout tables fit in hundreds of MiB to a few GiB.
- `raw://` ([RawLogStore](rawlogstore.md)) is thin-provisioned and reclaims freed extents via `write_zeroes(..., unmap=true)`.
- During cluster bootstrap, `meta_obj` and `data_obj` are created as single-chunk (`chunk_size = 0`, `width = 3`) objects with a fixed logical cap:
  - `meta_obj`: `4 GiB` (Superblock, LeaseBlock, TopologyBlock, append-only extent journal).
  - `data_obj`: `64 GiB`–`256 GiB` (configurable via `--data-cap`; auto-resize is disabled in `--direct` mode, and physical usage reflects only allocated extents).
- Growing past the initial cap later is handled either by migrating to a larger `data_obj` via PG 17 logical replication or by adding multi-segment data objects in `rawstor-pgfsd`.

### Registration in MDS and mutation guards

To keep shared OSTs completely consistent with MDS bookkeeping:

1. Both objects are created under a dedicated system `account_id` (a well-known system UUID or the cluster's MDS UUID) with an initial `settled` membership record (`revision` UUIDv7).
2. On startup (and after `--reconstruct`), `rawstor-mds` reads `meta_obj_id`, `data_obj_id`, and their slots from the bootstrap manifest / `PolarClusterState` and idempotently upserts them into `objects`, `chunks`, and `slots`.
3. **Protection in `ObjectStore`:** for system objects (`{meta_obj_id, data_obj_id}`):
   - Client `OBJ_REMOVE`, `OBJ_RESIZE`, `OBJ_TRANSFER`, and `OBJ_BEGIN_VERSION` fail with `EPERM`.
   - Regular `OBJ_OPERATION_START` (`migrate`, `mirrors`, `drain`) fails with `EBUSY` to prevent a client-driven `ChunkMove` from deadlocking `rawstor-pgfsd` (see [OST replacement and migration](#ost-replacement-and-migration)).
   - Read-only inspection (`RESOLVE_OBJECT`, `LIST`, `LIST --held-by`) works normally, so operators see that those OSTs host the MDS database before draining or retiring a node.
4. **Compatibility with `Reconciler` and `--reconstruct`:**
   - The `MemberDigest` reported by the 3 OSTs matches `slots` in MDS, so `Reconciler` (`mds/src/reconciler.cpp`) reports zero false orphans.
   - `ObjectStore::reconstruct()` already reconstructs single-chunk objects (`chunk_size = 0`) byte-for-byte with plain objects ([MDS design](mds.md#reconstruct--dr)), so `meta_obj` and `data_obj` survive reconstruction cleanly.

### Shared-OST operational considerations

- **Disk exhaustion:** if user chunks fill one of the 3 shared OSTs to 100%, WAL writes to `data_obj` hit `ENOSPC`. In Phase 1, monitor capacity and set `weight = 0` ([rawstor-ost](ost.md#weight-0-no-new-chunks)) above 80–85% utilization; in Phase 2, add reserved headroom / I/O priority for the system `account_id` in `rawstor-ost`.
- **Single-OST loss:** 2 of 3 copies preserve the CASPaxos quorum, so PolarDB-MDS continues serving without interruption.

---

## Etcd-free coordination with `rawstd::caspaxos`

### Why the current `LeaseBlock` is insufficient for 3-node HA

In the initial PolarDB-on-RawStor prototype (`rawstor_pgfsd.cpp`), `LeaseBlock` updates use a plain `pread` + `pwrite` to offset `4096` of `meta_obj`. While adequate for a single manual failover, in a 3-node cluster (`Primary + 2 RO`) two RO replicas promoting concurrently (`POLAR_VFS_PAXOS_BYFORCE`) can read the same `epoch` and overwrite each other's `LeaseBlock`.

### The `PolarClusterState` register

`librawstd` already ships a generic, header-only, leaderless CASPaxos implementation ([CASPaxos](caspaxos.md), `librawstd/include/rawstd/caspaxos.hpp`) with a 1-round steady-state optimization (`accept` promising `next`). `rawstor-pgfsd` uses it for a single compact register (~1–2 KiB) that **atomically** holds both PolarDB Primary ownership and the current OST map of `meta_obj`/`data_obj`:

```cpp
struct PolarOstSlot {
    RawstdUUID ost_id;
    uint8_t    member_role;     // DATA / WITNESS
    char       location[128];   // "ost://host:7777"
};

struct PolarObjBootstrap {
    RawstdUUID   object_id;
    RawstdUUID   revision;      // current settled revision in MDS
    uint8_t      width;         // typically 3
    PolarOstSlot slots[8];
};

struct PolarClusterState {
    uint32_t format_version;

    // 1) PolarDB Primary lease & fencing
    uint64_t epoch;             // strictly incremented on each Primary change
    uint64_t primary_hostid;    // 0 = unowned
    uint64_t lease_duration_ms; // fencing window (e.g. 10000 ms)
    uint64_t lease_seq;         // monotonic heartbeat counter within epoch

    // 2) Bootstrap OST map (used in --direct mode; empty in --mds mode)
    uint64_t          bootstrap_gen;
    PolarObjBootstrap meta_obj;
    PolarObjBootstrap data_obj;
};
```

### Acceptor placement: 3 control-plane `rawstor-pgfsd` nodes

The 3 control-plane nodes running `rawstor-pgfsd` (Primary + 2 RO replicas, or 2 PolarDB nodes + 1 lightweight witness acceptor without PostgreSQL) act as the CASPaxos acceptors. Each acceptor persists `(promised, accepted, PolarClusterState)` to a small local ping-pong 4 KiB file (`fsync` before reply) and serves a minimal peer RPC over `rawio` + mTLS.

Why control-plane acceptors rather than acceptors on `rawstor-ost`:

1. **Zero changes** to `rawstor-ost` and the RawStor wire protocol.
2. Works identically for `--mds` PolarDB clusters (such as PolarDB-S3) and `--direct` PolarDB-MDS — one etcd-free HA mechanism across the entire platform.
3. When `meta_obj`/`data_obj` migrate to a new OST triple, **the acceptor quorum does not move**, so the transition from the old OST map to the new one is committed atomically in `PolarClusterState`.

### Lease renewal, failover fencing, and cold start

```mermaid
sequenceDiagram
    autonumber
    participant P1 as "pgfsd-1 (Old Primary, frozen)"
    participant P2 as "pgfsd-2 (RO candidate A)"
    participant P3 as "pgfsd-3 (RO candidate B)"
    participant OST as "3x OST (meta_obj / data_obj)"

    Note over P1: epoch=5, lease_seq=42 (SIGSTOP / partition)
    Note over P2,P3: lease_seq unchanged for > lease_duration_ms
    par Concurrent promote
        P2->>P2: CASPaxos prepare(b2)
        P2->>P3: CASPaxos prepare(b2)
        P3->>P2: CASPaxos prepare(b3)
        P3->>P3: CASPaxos prepare(b3)
    end
    Note over P2,P3: Single winner (b3 > b2): epoch=6, primary_hostid=3, lease_seq=1
    P3->>OST: write LeaseBlock(epoch=6, owner=3) + fsync
    Note over P3: Wait remaining safety window (lease_duration_ms)
    P3->>P3: pg_ctl promote -> RW Primary (epoch=6)
    Note over P1: SIGCONT: monotonic lease expired
    P1->>OST: verify_lease_before_write() reads epoch=6 != 5
    P1->>P1: trigger_self_fence() -> EIO -> PolarDB PANIC
```

1. **Steady-state renewal (1 RTT):** every `lease_duration_ms / 3` (e.g. 3 s for a 10 s lease), the Primary calls `Proposer::change()` to increment `lease_seq`. Thanks to `next` ballot reservation in `rawstd::caspaxos`, this completes in a single round-trip. Upon quorum ack, the Primary extends its local `CLOCK_MONOTONIC` deadline `lease_valid_until_ms_ = t_start + lease_duration_ms`. Data-path `pread`/`pwrite` operations check only the local monotonic deadline — zero network overhead per I/O.
2. **Linearizable failover (`promote`):** an RO replica that observes no change in `(epoch, lease_seq)` for `lease_duration_ms` on its own `CLOCK_MONOTONIC` runs `Proposer::change()` guarded by `state.epoch == observed_epoch && state.lease_seq == observed_seq`. Exactly one candidate wins `epoch + 1`, writes `LeaseBlock(epoch + 1, owner)` to `meta_obj`, waits out any remaining safety margin (`lease_duration_ms + drift_margin`), and promotes PostgreSQL to RW. Any paused old Primary hits `verify_lease_before_write()`, observes `epoch + 1`, and self-fences (`EIO` → `PANIC`).
3. **Cold start & stale node catch-up:** on boot, `rawstor-pgfsd` performs a linearizable CASPaxos read (`Proposer::change(nullopt)`) to fetch the latest `bootstrap_gen` and `meta_obj`/`data_obj` slots, updating its local cache. A backup copy of `PolarObjBootstrap` is also written to `TopologyBlock` (offset `8192`, 4 KiB) in `meta_obj`. If all local control-plane files are lost, `rawstor-pgfs-cli discover --meta-id <uuid> --data-id <uuid> --ost ...` rebuilds the manifest with one `META` RPC per OST.

!!! note "Clock-skew immunity"
    `PolarClusterState` never compares wall-clock timestamps across hosts. Expiration is measured strictly by each node's local `CLOCK_MONOTONIC` since it last observed `(epoch, lease_seq)` advance, making failover immune to NTP jumps.

---

## OST replacement and migration

### Why standard `ChunkMove` deadlocks in `--direct` mode

Per-slot `META` on OSTs stores the chunk's `revision` UUID, not peer OST addresses ([Migration](migration.md#membership-and-local-slot-records)). When a regular `ChunkMove` advances a chunk into `add` → `joint`, an open client calls `Chunk::_resolve_membership(*_mds, ...)` (`src/chunk.cpp`) on `ESTALE`.

Because `rawstor-pgfsd --direct` has `_mds == std::nullopt`, running `rawstor object migrate mds://.../<data_uuid>` against the live MDS database would deadlock:

> `ChunkMove` bumps `revision` → `rawstor-pgfsd` cannot resolve the new membership → `EIO` → PolarDB `PANIC` → MDS goes down → `ChunkMove` cannot commit `plan_publish`.

### Safe OST recovery paths

| Scenario | Mechanism | Control-plane downtime |
|---|---|---|
| **Transient OST outage / reboot / disk swap on same OST** | Built-in client-side CASPaxos degrade → online resync → auto-rejoin in `rawstor-pgfsd` | **0 s** |
| **Permanent OST loss (Phase 1)** | Provision a new `meta_obj'`/`data_obj'` pair on a healthy OST triple, sync a new PolarDB-MDS instance via **PG 17 logical replication**, cut over `rawstor-mds`, atomically commit the new OST map in `PolarClusterState` (`bootstrap_gen++`), and remove the old system objects | **< 1 s** |
| **Permanent OST loss (Phase 1.5/2 — online in-place)** | Add a local `MembershipResolver` inside `rawstor-pgfsd` holding the 4 transition records (`source`/`add`/`joint`/`settled`) in memory without calling MDS, driven by `rawstor-pgfs-cli replace-ost --from ostX --to ostY`. `rawstor-pgfsd` executes `ChunkMove`, reopens `Chunk` seamlessly on the new OST set, updates `PolarClusterState`, and `rawstor-mds` reconciles `chunks`/`slots` in its DB | **0 s** |

---

## `PostgresDatabase` in `rawstor-mds`

### URI scheme, build, and wire encoding

- `db::Database::open(uri)` and `db::Database::validate(uri)` (`mds/src/database.cpp`) accept `postgres://` and `postgresql://` alongside `sqlite://`.
- `configure.ac` adds an optional `PKG_CHECK_MODULES([LIBPQ], [libpq])` (`--with-libpq=auto|yes|no`). Builds without `libpq` return `ENOTSUP` for `postgres://`.
- `mds/src/postgres_database.{hpp,cpp}` uses `libpq` in binary mode (`PQprepare` + `PQexecPrepared` with `paramFormats=1`, `resultFormat=1`): 16-byte UUIDs flow directly as raw `BYTEA` with zero hex encoding, and 64-bit integers convert via `htobe64`/`be64toh`.

### SQL dialect audit of `mds/src/store.cpp`

An audit of `mds/src/store.cpp` (5,128 lines) shows only 7 SQLite-specific constructs:

| SQLite construct in `store.cpp` | Occurrences | Cross-DBMS / PostgreSQL adaptation |
|---|---|---|
| `WITHOUT ROWID` | 9 (DDL) | Move schema creation into virtual `Database::init_schema()` |
| `BLOB` / `INTEGER` | DDL | PostgreSQL DDL uses `BYTEA` and **`BIGINT`** (PostgreSQL `INTEGER` is 32-bit; `store.cpp` stores 64-bit offsets, sizes, `lease_until`, and `members_hash`) |
| `INSERT OR REPLACE` | 2 (`applied_mutations`, `operations`) | Standard `INSERT ... ON CONFLICT (...) DO UPDATE SET ...` (supported by SQLite ≥ 3.24 and PostgreSQL) |
| `zeroblob(16)` | 5 (DDL + 3 queries) | PostgreSQL DDL `DEFAULT '\x00000000000000000000000000000000'::bytea`; bind a static nil UUID parameter in queries |
| `IFNULL(a, b)` | 1 | Standard `COALESCE(a, b)` |
| `WHERE published` (partial index) | 1 (DDL) | `WHERE published <> 0` (valid in both) |
| `PRAGMA user_version` | 2 (`sqlite_database.cpp`) | `mds_meta (key TEXT PRIMARY KEY, value BIGINT NOT NULL)` in `PostgresDatabase` |
| `?` placeholders | All prepared queries | Translate `?` → `$1, $2, ...` outside string literals inside `PostgresDatabase::prepare()` |
| `changes()` | 2 | Parse `PQcmdTuples()` in `PostgresDatabase` |

**SQLSTATE mapping (preserving `database.hpp` error contract):**

- `23505` (`unique_violation`), `23503` (`foreign_key_violation`), `23514` (`check_violation`) → `EEXIST` (preserving `EBUSY` handling for `objects.origin_id` `ON DELETE RESTRICT`).
- `40001` (`serialization_failure`), `40P01` (`deadlock_detected`), `55P03` (`lock_not_available`) → `EAGAIN`.
- Connection errors (`CONNECTION_BAD`) and other errors → `EIO` (with connection reconnect in the pool).

**Required PostgreSQL session settings:**

- `synchronous_commit = on` — mandatory for durable witness votes (`sync_prepare`/`sync_accept`) and layout mutations (matching SQLite `synchronous=FULL`).
- `lock_timeout = '5s'`, `statement_timeout = '30s'`.

### Concurrency model, DB worker pool, and in-transaction `authorize()`

Currently, `rawstor-mds` worker threads (`mds/src/server.cpp`) invoke synchronous `ObjectStore` methods directly on the `io_uring` loop under a single `std::recursive_mutex _mutex`, and `ObjectStore::authorize()` relies on holding that mutex until the mutation finishes.

Over a networked PostgreSQL / PolarDB connection, blocking an `io_uring` worker thread on a 0.3–1 ms SQL round-trip would stall every client socket on that worker.

**Phase 1 execution model:**

1. **DB worker thread pool** (`--db-workers`, default `16`, one dedicated `PGconn` and prepared-statement cache per worker):
   - Client coroutines enqueue DB tasks onto the pool and `co_await` completion (via `eventfd` / `io_uring`), keeping the network event loops non-blocking.
   - For `sqlite://`, the pool size defaults to `1` to preserve existing single-connection semantics.
2. **Parallel reads and row-level write locking:**
   - Remove the database-wide `_mutex`; keep a lightweight `std::shared_mutex` only for in-memory `_seen` and `_digests`.
   - Read-only RPCs (`RESOLVE_OBJECT`, `RESOLVE_MEMBERSHIP`, `LIST`, `LIST_VERSIONS`, `LIST_LOCATIONS`, `INFO`) run concurrently across the pool in `BEGIN READ ONLY`.
   - Mutating RPCs (`create`, `remove`, `transfer`, `commit_version`, `operation_*`, `plan_*`, `sync_prepare`/`sync_accept`) lock the root row via `SELECT ... FOR UPDATE` (`objects`, `witnesses`, or `plans`).
3. **In-transaction authorization:**
   - Move ownership verification (`account_id`) inside the SQL transaction right after `SELECT account_id FROM objects WHERE id = $1 FOR UPDATE`, eliminating reliance on process-local locking and preparing `ObjectStore` directly for Phase 2 Active-Active.

### Active-Passive MDS leader election (`pg_advisory_lock`)

In Phase 1, exactly one `rawstor-mds` serves traffic against PolarDB Primary while 1–2 standby instances stand ready:

- Each `rawstor-mds` opens a dedicated control connection to PolarDB with `target_session_attrs=read-write` and aggressive TCP keepalives (`tcp_keepalives_idle=2`, `tcp_keepalives_interval=1`, `tcp_keepalives_count=3`).
- On startup it attempts `SELECT pg_try_advisory_lock($MDS_LEADER_KEY)`:
  - **Acquired (Active):** opens the client listener, starts `Reconciler` and `PlanEnder`, ensures system `meta_obj`/`data_obj` are registered, and signals `sd_notify(READY=1)`.
  - **Busy (Standby):** keeps the client listener closed and retries with backoff.
- If the control connection drops, the active `rawstor-mds` immediately self-demotes (closes the listener / exits to standby); PostgreSQL automatically releases session advisory locks on disconnect.
- After a PolarDB failover, `target_session_attrs=read-write` routes `rawstor-mds` to the newly promoted Primary, where one instance acquires `MDS_LEADER_KEY` and OSTs re-register within one heartbeat interval.

---

## In-memory state and Phase 1 → Phase 2 transition

Five pieces of state in `rawstor-mds` currently live outside SQLite (`mds/include/mds/store.hpp`, `mds/src/ballot_box.cpp`, `mds/src/main.cpp`). Phase 1 leaves their protocols unchanged; Phase 2 moves them cleanly to Active-Active:

| State | Phase 1 (Active-Passive) | Phase 2 (Active-Active Stateless MDS) |
|---|---|---|
| **OST liveness (`_seen`)** | Process RAM of the active MDS; OSTs re-register within 1 heartbeat (~1–3 s) after failover | `UNLOGGED TABLE ost_leases (ost_id BYTEA PRIMARY KEY, seen_at BIGINT, leaving BOOLEAN)` in PolarDB + 1 s local TTL cache |
| **`BallotBox` (`OST_BALLOTS`/`OST_VOTE`)** | Process RAM of the active MDS | `UNLOGGED TABLE ost_ballots` in PolarDB so any MDS instance can deliver ballots and collect votes |
| **`PlanEnder`, `Reconciler`, `clean_up`, `_digests`** | Run on the single active MDS | Single controller elected via a separate `pg_try_advisory_lock(MDS_CONTROLLER_KEY)`; other MDS instances are pure RPC servers |
| **Hosted witness (`--advertise`)** | `witnesses` table is durable in PolarDB; standby takes over the same logical witness after failover | All MDS instances share **one** logical HA witness (single `--id` and the PolarDB cluster's failure domain — never advertised as independent failure domains) |
| **`--reconstruct` state** | In-memory flag on the active MDS (run under `MDS_LEADER_KEY`) | Persistent `reconstructing` flag in `mds_meta` so every MDS rejects non-registration RPCs with `EAGAIN` |
| **Read scaling (`RESOLVE_OBJECT`)** | Connection pool to PolarDB Primary | Optional read routing to PolarDB RO replicas (clients already catch lagging layouts via object `revision` and chunk `epoch`) |

---

## Failure matrix

| Failure | Behavior | Client data path | Control path (`mds://`) |
|---|---|---|---|
| **Active `rawstor-mds` crash** | Control PG session closes → `pg_advisory_lock` released → standby takes over; OSTs re-register within 1 heartbeat | Unaffected | 1–3 s pause |
| **PolarDB Primary node loss** | RO replicas detect stagnant `lease_seq` > `lease_duration_ms` → CASPaxos elects one new Primary (`epoch + 1`) → `pg_ctl promote` → `rawstor-mds` reconnects | Unaffected | ~10–15 s pause |
| **Concurrent `promote` by 2 RO replicas** | `rawstd::caspaxos` guarantees a single winner for `epoch + 1`; loser remains RO | Unaffected | ~10–15 s pause, no split-brain |
| **Frozen (`SIGSTOP`) / partitioned old Primary** | New Primary wins CASPaxos, writes `LeaseBlock(epoch + 1)`, waits `lease_duration_ms`; old Primary hits `verify_lease_before_write()` → `trigger_self_fence()` → `EIO` → `PANIC` | Unaffected | Database integrity preserved |
| **Loss of 1 of 3 shared OSTs** | `rawstor-pgfsd` continues on 2-of-3 CASPaxos quorum; transient loss auto-resyncs; permanent loss migrates via PG 17 logical replication (Phase 1) or local `ChunkMove` (Phase 1.5/2) | Unaffected (for width ≥ 3 user objects) | **0 s** |
| **Full DC cold start** | `rawstor-ost` starts → `rawstor-pgfsd --direct` reads `PolarClusterState` from peer quorum (or local manifest) → opens `meta_obj`/`data_obj` without MDS → PolarDB starts → `rawstor-mds` starts | Restored on boot | No circular dependency |
| **Catastrophic DB loss (≥ 2 of 3 DB OSTs lost)** | Bootstrap fresh PolarDB-MDS on surviving OSTs → `rawstor-mds --reconstruct` rebuilds layout from surviving OSTs | Surviving objects intact | Full DR layout recovery |

---

## Implementation and verification plan

### Step 1 — `PostgresDatabase` in `librawstor`

1. Apply the cross-DBMS SQL adjustments in `mds/src/store.cpp` (`ON CONFLICT`, `COALESCE`, `published <> 0`, bound nil UUID, virtual `Database::init_schema()`).
2. Implement `PostgresDatabase` / `PostgresStatement` (`libpq` binary protocol, `?` → `$N`, `mds_meta`) and `--with-libpq` in `configure.ac`.
3. Run the entire existing `mds/tests/` suite parameterized over both `sqlite://` and `postgres://` (against PostgreSQL 17 and PolarDB-on-RawStor).

### Step 2 — Concurrency and Active-Passive HA in `rawstor-mds`

1. Offload `ObjectStore` operations from `io_uring` workers onto a DB worker thread pool with per-worker `PGconn`.
2. Move `authorize()` checks into the SQL transactions (`SELECT ... FOR UPDATE`) and drop the database-wide `_mutex`.
3. Add `pg_advisory_lock(MDS_LEADER_KEY)`, `target_session_attrs=read-write`, and startup registration/protection of system `meta_obj`/`data_obj`.

### Step 3 — `rawstor-pgfsd --direct` and `rawstd::caspaxos`

1. Add `--direct` mode to `rawstor-pgfsd` (comma-separated `ost://` URIs, fixed sparse `data_obj` without `resize`), plus `rawstor-pgfs-cli init --direct` and `discover`.
2. Integrate `rawstd::caspaxos` across 3 control-plane `rawstor-pgfsd` peers for `PolarClusterState` (1-RTT lease renewal, atomic failover, `TopologyBlock` sync).
3. End-to-end and fault-injection verification:
   - Cold cluster bootstrap on shared OSTs → PolarDB-MDS → `rawstor-mds` → client `mds://` I/O.
   - `Reconciler` check (zero false orphans) and `--reconstruct` check (system objects preserved).
   - `SIGKILL` of active `rawstor-mds` → standby takeover.
   - `SIGSTOP` of PolarDB Primary + concurrent `promote` on 2 RO replicas → single winner and zombie self-fence.
   - Killing 1 of 3 shared OSTs + live migration of PolarDB-MDS onto a 4th OST via PG 17 logical replication.
