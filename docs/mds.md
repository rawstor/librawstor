# RawStor MDS design (block storage)

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is this
document's own numbering (see *Implementation stages*); [Mirroring](mirroring.md)
numbers its stages separately.

| Feature | Stage | Status | Where |
|---|---|---|---|
| `rawstor-mds` server, `-w/--workers` threads | 1 | ✅ | `mds/src/main.cpp`, `mds/src/server.cpp` |
| SQLite store (WAL, `synchronous=FULL`) | 1 | ✅ | `mds/src/store.cpp`, `mds/src/sqlite_database.cpp` |
| `OBJ_CREATE` / `RESOLVE_OBJECT` / `OBJ_REMOVE` | 1 | ✅ | `mds/src/client.cpp`, `src/mds_backend.cpp` |
| Immutable membership records per chunk, `RESOLVE_MEMBERSHIP` | 1 | ✅ | `mds/src/store.cpp`, `mds/src/client.cpp`; [Migration](migration.md#immutable-membership-records-in-mds) |
| Explicit chunk layout, client-side routing by chunk | 1 | ✅ | `src/mds_backend.cpp`, `src/object.cpp` |
| Weighted HRW placement, `failure_domain`, `stripe_width` | 1 | ✅ | `mds/src/placement.cpp` |
| Unsatisfiable topology hard-fails | 1 | ✅ | `mds/src/placement.cpp` |
| Topology in the database, entered by OST registration (`OST_REGISTER`), heartbeat lease | 1 | ✅ | `mds/src/store.cpp`, `ost/src/registrar.cpp`, [OST registration](#ost-registration) |
| Idempotent mutations (`idempotency_key`, `applied_mutations`, 1-day expiry) | 1 | ✅ | `mds/src/store.cpp` |
| Grow-only resize | 1 | ✅ | `mds/src/store.cpp` (shrink refused) |
| `revision` per object: the version of its layout, not a fence | 1 | ✅ | stored and returned by `OBJ_*`; [revision](#revision) |
| `updatePlacement` / migration / rebalance | 1 | ❌ | [Migration design](migration.md) |
| One connection per (OST, object) serving all its chunks | 1 | 🟡 | one connection pool per chunk slot (`SET_OBJECT` with the chunk offset) |
| `--reconstruct`: rebuild the live layout from `LIST` + `META` | 1 | ✅ | `mds/src/main.cpp` |
| `LIST` limited to one location of the topology, told by its URI: the objects with a slot or a version member on it | 1 | ✅ | `mds/src/store.cpp`, `rawstor_location_list_held()`, [Migration](migration.md#mds-side) |
| `--reconstruct`: register the versions of the database and the marked ones | 2 | ✅ | `mds/src/store.cpp`, [plan](#a-version-the-database-lost) |
| `--reconstruct`: collect the leftovers of failed creations and removals | 2 | ❌ | — |
| Scrub: full MDS serving the same scan from its own index | — | ❌ | — |
| `OBJ_BEGIN_VERSION` / `OBJ_COMMIT_VERSION` / `OBJ_REMOVE_VERSION` / `LIST_VERSIONS` | 2 | ✅ | `mds/src/client.cpp`, `src/mds_backend.cpp` |
| Client-generated `version_id`, CoW in descending chunk order | 2 | ✅ | `src/mds_backend.cpp` |
| Write barrier across a version: `FREEZE`/`THAW` on every DATA member of every chunk, with a lease | 2 | ✅ | `ost/src/freeze_gate.cpp`, `src/target.cpp`, `src/mds_backend.cpp` |
| Commit marks on native copies (`COMMIT_VERSION`) | 2 | ✅ | `src/mds_backend.cpp`, `src/chunk_move.cpp` |
| Native CoW: `zfs://` | 2 | ✅ | `src/zfs_backend.cpp` |
| Native CoW: `lvm://` (classic snapshot) | 2 | ✅ | `src/lvm_backend.cpp` |
| Native CoW: `lvm://` (thin) | 2 | ❌ | — |
| `file://` fake snapshots (full copy of `data`) | 2 | ✅ | `src/file_backend.cpp` |
| Object removal removes its versions; the MDS refuses with `-EBUSY` only for a version created meanwhile | 2 | ✅ | `src/mds_backend.cpp`, `mds/src/store.cpp` |
| Version redundancy status surfacing | 2 | ❌ | TODO |
| vhost/QEMU flush hook for versions | 2 | ❌ | the CLI assumes no concurrent writer |
| Space samples sent by the OSTs, `LOCATION_INFO` from them | — | ✅ | `ost/src/registrar.cpp`, `mds/src/store.cpp` |
| Member digest against the layout; a lasting disagreement lists the OST and logs the difference | — | ✅ | `mds/src/store.cpp`, `mds/src/reconciler.cpp`, [Member digest](#space-and-the-member-digest) |
| `LIST_LOCATIONS`: the locations of the topology, paged like `LIST`; `rawstor location list` | — | ✅ | `mds/src/client.cpp`, `src/wire_backend.cpp`, `cli/locations.c` |
| `HANDSHAKE`: feature bits, the first request of every connection (no protocol version) | — | ✅ | [Protocol](protocol.md), `src/wire_backend.cpp`, `ost/src/client.cpp`, `mds/src/client.cpp` |
| Unified response frame `{res, len, hash}` | — | ❌ | — |
| Witness: metadata-only members and quorum | 3 | ✅ | `src/chunk.cpp`, SQLite witness records |
| Witness: durable states, voting rules, synchronous barriers, re-attach | 3 | ✅ | `src/chunk.cpp` |
| Witness local-role records and per-copy recovery roles | 3 | ✅ | `ObjectStore::sync_accept()`, `RawstorObjectMeta.config.role` |
| MDS HA on PolarDB-on-RawStor (`PostgresDatabase`, `CASPaxos` failover) | v2+ | ❌ | [MDS on PolarDB](mds-polardb.md) |
| EC policy | v2+ | ❌ | — |
| Stored checksums / scrub, version redundancy repair | v2+ | ❌ | — |
| Authentication and authorization (mTLS, certificate roles) | — | ✅ | [Security](security.md) |
| Shrink | open | ❌ | — |

Metadata Storage Target (**MDS/MDT**) design, specialized for the **block
storage** use case: sparse (thin) allocation and large object chunks (1+ GiB).

Status: **approved**. Supersedes the earlier draft where the
*Decision revalidation* table below says so. Implementation progress is
tracked in the *Status* table above; see also *Implementation stages*.

See also: [Architecture](architecture.md), [Protocol](protocol.md),
`librawstor/docs/mirroring.md` (quorum rules the witness plugs into).

At a glance: the MDS only answers *where* an object's chunks live; data
never passes through it.

```mermaid
flowchart TB
    Client(["Client<br/>librawstor, mds://mds:7776/U"])
    MDS[("rawstor-mds<br/>object layout, versions<br/>(SQLite)")]
    Topo[/"topology table<br/>OST roster, domains, weights"/]
    subgraph OSTs ["rawstor-ost servers: the data"]
        direction LR
        A[("OST a")]
        B[("OST b")]
        C[("OST c")]
    end

    OSTs -. "OST_REGISTER every heartbeat:<br/>location, domain, weight, sample" .-> Topo
    Topo --- MDS
    Client -- "control: OBJ_CREATE / RESOLVE_OBJECT / OBJ_OPERATION_* /<br/>OBJ_REMOVE / OBJ_*_VERSION*" --> MDS
    MDS -- "chunk layout: slots + OST locations" --> Client
    Client == "data: READ / WRITE / ... to each chunk's OSTs<br/>(MDS not involved)" ==> OSTs
    MDS -. "reconstruct: LIST + META" .-> OSTs
```

The client-side `mds::Backend` and `ost::Backend` inherit their shared network
transport and member commands from `wire::Backend` (`src/wire_backend.*`).
MDS encodes object commands and decodes their responses directly in
`mds::Backend`, using that same connection and CID response dispatcher. MDS overrides whole-object operations to resolve
its chunk layout; `Target::open()` expands an `mds://` target through
`Backend::resolve_targets()` into the ordinary multi-chunk target of the
object's real members and opens that, so the MDS is not involved in the
object's I/O after open. Native witness metadata
uses the protected nonvirtual wire requests directly. OST implements its
virtual member operations by forwarding to those same requests. Shared
`set_state` and `info` implementations are final in the wire
base class. OST data I/O (`READ`, `WRITE`,
`DISCARD`, `WRITE_ZEROES`, `FLUSH`) is implemented in `ost::Backend`
(`src/ost_backend.cpp`); `mds::Backend` serves no data I/O (`ENOTSUP`).

## Requirements, in priority order

0. **Allocation and tracking** — answer "which OST hosts which part of which
   object" (`getObj` / `getObjPart` / `getFreeOst` of `architecture.md`, refined
   below) and generate placements at create/grow time. This is the reason MDS
   exists; everything else layers on top.
1. **Version registry** — register client-generated `version_id`s
   and remember which members hold each version.
2. **Witness** — metadata-only quorum member for client-side mirroring
   (restores auto-start for 2 data mirrors with one OST down; see
   `mirroring.md`, Quorum).

Implementation order follows the same list: chunking first, versions second,
witness third. All three are designed here so the later stages land without a
redesign.

## Principles

- **OST side is the durable ground truth.** Every chunk is *self-describing*:
  alongside the chunk data the OST keeps metadata about that chunk itself
  (`chunk_meta`). Losing the MDS layout is therefore **not** fatal — it can be
  rebuilt by scanning all OSTs.
- **MDS is an index over that truth.** It is the normal source for
  `openObject` and owns the complete membership records, but it is
  recoverable, so v1 runs a single instance. A slot keeps a fixed-size summary
  of its record's voter sets, enough to finish an interrupted membership
  change through the register after the database is lost.
- **MDS is off the hot path — including the moment of a disk failure.** The
  layout is read once at object open and cached; degrade decisions during I/O are
  made and recorded by the client on surviving members through synchronous
  configuration barriers, including the witness when declared. The witness
  is updated on first write, degradation, resync completion and clean close;
  see *Witness*.
- **Redundancy is the client's responsibility** (per `architecture.md`). MDS and
  placement only produce *slots*; the client decides what goes in them
  (mirror copies or erasure-coding shards) and does the encode/decode.
- **One wire protocol.** MDS commands are new opcodes in the existing OST
  protocol (`rstr` magic). An OST can therefore serve as a *partial MDS*
  (the shared metadata subset), and a full MDS is a server speaking the same
  protocol without the data opcodes.

Why the explicit layout works for block storage: with 1 GiB chunks a 1 TiB object
has **≤ 1024** layout entries (a few KiB), so the layout is stored **explicitly**
rather than computed (unlike Ceph/CRUSH). The deterministic placement function
is only the *generator* of placements at create/grow time and the reference
used when rebuilding by scan.

| | Ceph (4 MiB objects) | rawstor block (1+ GiB chunks) |
|---|---|---|
| 1 TiB object | ~256 000 objects | **≤ 1024 layout entries** |
| Per-object layout | huge, computed (CRUSH) | **tiny, stored explicitly** |
| MDS on hot path | — | **no, allocation only** |

## Compatibility stance

There are **no live installations yet**: breaking wire and on-disk formats is
free until the first one. The core decisions here do not lean on backward
compatibility (they would be the same greenfield), but this freedom is used
in four places and spent on one addition:

- **Response frame**: every response becomes `{ int32 res; uint32 len;
  uint64 hash }` + `len` bytes of body — an explicit length field instead of
  overloading `res`, resolving the standing TODO in `protocol.h`. (This is,
  amusingly, the response frame of the rejected separate MDS protocol — the
  frame survives, the magic does not.)
- **No legacy acceptance**: `chunk_meta` starts at `format_version` 1; the
  `.spec` v0 (size-only) acceptance/migration in librawstor is dropped rather
  than carried into the chunked world. Note: `sync_id == 0` is **not** a
  legacy shim and stays — it is the live "blank copy, never part of a sync
  set" marker written at create and relied on by F10 recreate (a blank copy
  with a random `sync_id` would read as split brain at the next open; with
  the current set's `sync_id` it would claim data it does not have).
- **Opcode space**: regrouped into reserved ranges per role (session / data /
  shared metadata / object) instead of appending to one enum — free today, a
  breaking change after the first install.
- The degenerate single-chunk unification (below) is kept as *design* — one
  schema, one code path — not as a migration bridge; there is nothing to
  migrate.
- **Spent on: capability negotiation.** This freedom ends at the first live
  install, so the mechanism for future breaks exists already: `HANDSHAKE`, the
  first request of every connection, negotiates feature bits (none is defined
  yet). There is no protocol version: a wire change goes behind a bit, and a
  client and a server that do not share it refuse each other instead of
  misreading a frame ([Protocol](protocol.md)).

## Decision revalidation (vs the earlier draft)

| Draft decision | Verdict | Why |
|---|---|---|
| Separate MDS wire protocol, distinct magic `rsmd` | **Changed: single protocol with OST** | An OST doubles as a partial MDS (the witness subset — `META` and the register's requests — already exists on OSTs today); one framing/parsing stack; misconnection safety comes from `-ENOSYS` on unknown opcodes instead of a magic mismatch |
| Explicit stored layout (not CRUSH-computed) | Keep | ≤ 1024 entries/TiB; placement function stays the generator |
| Weighted rendezvous (HRW) placement | Keep | deterministic, minimal reshuffle, stateless, O(N) fine at this scale |
| Hand-rolled packed structs, count prefixes, `format_version` | Keep | codebase idiom, no new dependency |
| Chunk identity rides `RawstorFrameBasicPayload` unchanged | Keep | see *Chunk identity* |
| Opaque stable `ost_id` (UUID), resolved via topology | Keep | required for HRW stability |
| epoch-fence (client cache vs per-chunk hard gate) | **Dropped** | the chunk's register epoch is the hard gate ([Migration](migration.md)); `revision` per object is only the version of the layout, see [revision](#revision) |
| Shard by `id`; primary + replicated log per shard; reads from any replica | **Replaced in v1: single MDS instance; v2: PolarDB-on-RawStor** | witness availability does not require MDS replication (a dead witness = one lost vote); the layout is rebuildable by scan; for HA in v2, [MDS on PolarDB](mds-polardb.md) replaces a custom replicated log with `PostgresDatabase` on PolarDB-on-RawStor while keeping SQLite for single-node installs |

## Chunk identity

```
logical chunk_id  = (id, chunk_offset, version)
physical chunk_id = (id, chunk_offset, version, slot_index)
```

A logical chunk has `width` slots (`slot_index` 0..width-1); see *Redundancy*.
`version` is a UUID (`version_id`, client-generated like every other id --
never a monotonic counter), carried in its own field of the one payload
every chunk-level command shares:

```c
struct RawstorFrameBasicPayload {
    uint8_t  object_id[16];  // = id
    uint64_t offset;         // = chunk_offset (logical_index * chunk_size)
    uint8_t  version_id[16]; // = version; nil = live
    uint64_t val;
} __attribute__((packed));
```

Every chunk-level command (SET_OBJECT, RELEASE, CREATE_VERSION, META, …) and
RESOLVE_OBJECT rides this payload; `version_id` nil means "live" -- RELEASE
removes the live version this way, and with a non-nil `version_id` the
same command removes that one version. Commands that never bind a version
leave it nil. OBJ_REMOVE, OBJ_REMOVE_VERSION and OBJ_BEGIN_VERSION ride
`RawstorFrameObjOpPayload { id[16]; idempotency_key[16]; version_id[16];
val; }` instead (see *Idempotent mutations*).
On-OST layout (the slot's home, also where `chunk_meta` lives). `version`
is part of the *logical* identity only: on CoW backends a version materializes as
a **native version of the slot's live volume**, not a separately named one —
naming a volume per version would contradict the version design (stage 2).
`version_id` is a UUID string wherever it appears in a name below, not a
number:

| Backend | Slot home + metadata | Versions (`version_id`) |
|---------|----------------------|----------------------|
| `file://` | dir `<id>/<offset>/`, `data` + `meta` inside it | fake snapshot: copy of `data` in `<id>/<offset>/<version_id>/data` |
| `lvm://`  | LV `<id>-<offset>`, meta in LVM tags | read-only snapshot LV `s<version_id>-<offset>`, carrying the live LV's tag as of the version |
| `zfs://`  | zvol `<id>:<offset>`, meta in user properties | `@s<version_id>` |

(The physical `<offset>` is never omitted, even "0" -- unlike the
target-string syntax's own offset path segment (docs/concepts.md, "Chunk
offset"), a physical name has no ambiguity to avoid by omitting it.
`slot_index` isn't part of the physical name at all: each
mirror of one chunk gets its own URI in the target string that
addresses it -- comma-separated, same as any plain mirrored target --
rather than a naming-scheme component; `-` is LVM's own separator since
its naming forbids `:`.)

For the physical SQLite tables and constraints, see the
[MDS database schema](mds-database.md).

### `chunk_meta` — one schema, two layers

Mirroring (implemented) already stores a per-copy consistency tuple on every
backend (`.spec` / LVM tags / ZFS user properties) and moves it over the wire
as `RawstorFrameMetaPayload { size, epoch, sync_history[5],
state, … }`. `chunk_meta` **extends** that record with placement identity instead
of inventing a second one:

```
chunk_meta {
  magic, format_version
  // placement identity. id/logical_index are not stored here:
  // object_id already *is* id (see above), logical_index is
  // chunk_offset / chunk_size, and chunk_offset rides the wire
  // unconditionally (RawstorFrameBasicPayload.offset above / its own
  // dedicated field on ALLOCATE) -- only chunk_size is stored (needed
  // to invert chunk_offset back into logical_index without a separate
  // lookup).
  chunk_size
  version                  // version_id this slot belongs to; nil = live
  redundancy               // mirror{R} | ec{k,m} — how to decode
  slot_index
  failure_domain, stripe_width  // the object's policy, for --reconstruct
  member_role              // DATA = 1 | WITNESS = 2; witnesses hold metadata only
  created_at, project_id
  // per-slot consistency (exists today, per mirroring.md)
  size, state, epoch, sync_history[5], role,
  resync_owner, promised, accepted
  // planned migration: local reference, guards and quorum summary, no peers
  revision                 // UUID of the immutable MDS membership; not a write fence
  phase                    // settled | add | joint
  plan_id, plan_gen        // UUID of the plan that changed the members, its owner's generation
  source, target           // {set, data, witnesses, member} of the record's voter sets
  data_checksum            // per-slot, v3+ (scrub); reserved
  versions[]               // version list present on this slot; reserved for stage 2
}
```

A present-day plain (non-`mds://`) target is the degenerate case: a
single chunk (`logical_index = 0`, `chunk_size = object size`,
`version = 0`), `width = N`.
One schema and one code path for both worlds — kept as design, not as a
migration bridge (no live installations, nothing to migrate; see
*Compatibility stance*).

`chunk_meta` feeds **two** consumers from one source: the OST's local in-RAM
index (`offset → local slot`, built by one backend scan at startup) and the
global MDS reconstruct.

## MDS data model

```
object_descriptor {
  id, logical_size, chunk_size,
  policy {
    redundancy    = mirror{ copies R } | ec{ data k, parity m },  // width = R | k+m
    failure_domain = ost | server | rack | row | dc,  // level at which slots must differ
    stripe_width  = K | all,               // locality: over how many OSTs spread
  },
  project_id,
  revision                              // monotonic, ++ on any layout or descriptor
                                         // change (incl. version, resize)
}

chunk_layout[logical_index] = {
  slots: [ {slot_index, ost_id} * width ] // who holds each copy/shard
  // physical existence ("materialized") is an OST fact, not tracked strictly
}

versions[version_id] = {                   // version_id: UUID, client-generated
  members: [ost_id],                     // who actually holds it (see Versions)
  view: { logical_index -> version }     // cache over OST-side versions
}

witness[id, chunk_offset] = {
  state,                                 // CLEAN | DIRTY | LOST
  sync_history[5], epoch,
  role,                             // this witness's role at its epoch
  resync_owner, promised, accepted
}
```

The same model as a diagram: one descriptor per object, a `chunk_layout`
entry per chunk with `width` slots, each slot naming one OST from the
topology; a version records which slots hold it.

```mermaid
classDiagram
    direction TB
    object_descriptor "1" *-- "1" policy
    object_descriptor "1" *-- "nchunks" chunk_layout : logical_index
    chunk_layout "1" *-- "width" slot
    object_descriptor "1" *-- "*" version : version_id
    version "1" o-- "*" slot : members
    object_descriptor "1" *-- "0..*" witness
    slot "*" --> "1" OST : ost_id
    class object_descriptor {
      <<MDS index, rebuildable>>
      id
      logical_size
      chunk_size
      revision
    }
    class policy {
      redundancy: mirror R | ec k+m
      failure_domain: ost..dc
      stripe_width
    }
    class chunk_layout {
      <<one per chunk>>
      logical_index
    }
    class slot {
      slot_index
      ost_id
    }
    class version {
      <<registered after CoW>>
      version_id
    }
    class witness {
      <<metadata-only member>>
      state
      sync_history
      epoch
    }
    class OST {
      <<from topology>>
      ost_id
      location
      weight, domain path
    }
```

Two classes of state, by recoverability:

- `object_descriptor` / `chunk_layout` / `versions` — an **index**; DR = rebuild
  by OST scan (below).
- `witness` records (SQLite `witnesses` table) — **not** rebuildable by scan (they *are* the extra vote).
  Losing them degrades availability (auto-start requires a data majority
  rules), never correctness; re-attach is defined in *Witness*.

The topology (OST roster, failure domains, weights, `ost_id -> location`) is
neither: each OST states its own entry and keeps it alive by registering
(see [OST registration](#ost-registration)), and the MDS keeps the entries in
its database, in the `topology` table. An entry stays as long as a slot or a
version member is on its OST, so no slot is ever left without an address.
Lost with the database, the roster comes back as the OSTs register again,
which is what *Reconstruct / DR* waits for.

## MDS API

| Method | When | Hot? |
|--------|------|------|
| `createObject(size, chunk_size, policy) -> {id, revision}` | once | no |
| `openObject(id) -> {descriptor, revision, chunk_layout}` | at open | **only hot read**, client-cached |
| `resizeObject(id, new_size)` | grow (v1: grow-only) | no |
| `version(id, version_id)` | version -- `version_id` is client-generated, like `id` itself | no |
| `updatePlacement(id, index, slots)` | rebalance/recovery | rare |
| `removeObject(id)` | delete | no |
| witness get/put | metadata at open, record before first write (incl. witness-assisted degraded open) / clean close / resync-complete / synchronous degrade | no (see Witness) |

Refines `getObj / getObjPart / getFreeOst` from `architecture.md`; `getFreeOst`
is subsumed by the placement function + topology (the client never picks OSTs
ad hoc).

> Optimization (optional, v2+): with deterministic placement the client can
> derive placement locally from `{descriptor + exception-list + topology}`,
> pushing MDS even further off the path. Base design returns the explicit layout.

## Idempotent mutations

A control connection can drop after the MDS committed a mutation but before
its reply reached the client. The client's `Slot` then reconnects and retries
the whole operation -- which, applied a second time, either fails for no real
reason (`OBJ_CREATE` -> `EEXIST`, `OBJ_REMOVE` -> `ENOENT`) or, worse, silently
does the wrong thing. So every mutating request is made idempotent:

- **`idempotency_key`.** `Slot` generates a UUID once per mutating call (create, remove,
  resize, create_version, remove_version, set_owner), before its retry loop,
  and every attempt carries that same one. `OBJ_CREATE`, `OBJ_REMOVE`, `OBJ_BEGIN_VERSION`, `OBJ_COMMIT_VERSION`, `OBJ_REMOVE_VERSION` and `OBJ_TRANSFER`
  send it ([protocol](protocol.md)).
- **The MDS records what it applied.** An `applied_mutations` table associates `idempotency_key` with the
  command, the object and the reply's result, written in the same SQLite
  transaction as the mutation itself -- a committed mutation always has its
  record. A request whose `idempotency_key` is recorded is not applied again: it gets the
  recorded result. An `idempotency_key` recorded for another command or object is
  `EINVAL`. Only successes are recorded (a failed request changed nothing, so a
  retry of it simply runs); records expire after a day, far beyond any retry.
- **Replies carry what a retry needs to finish.** `OBJ_REMOVE` returns the
  layout the object had, which is gone from the MDS's live state once the first
  attempt applied it.
- **The client's own part is resumable.**
  - *create*: a failure while creating the chunks rolls back (copies, then the
    object via its own `idempotency_key`); a retry of the original `idempotency_key` whose object is
    gone creates it afresh.
  - *resize*: an [operation](#resize), which a later resize of the same size
    joins and finishes.
  - *remove*: destroys the chunks of the returned layout (`ENOENT` tolerated).
  - *version*: a retry holds the reservation by the same `idempotency_key`; none
    follows one that copied anything ([Versions](#versions-stage-2)). A CoW
    copy that already exists (`EEXIST`) was taken by a repeat of the same
    request to that member.
  - *version remove*: destroys the replayed member set.

### One-chunk objects

An object created with `chunk_size = 0` is a single chunk at offset 0, as long
as the object, of any size. Its copies record `chunk_size = 0`, and it cannot
be resized (`-EINVAL`, its own size included): a resize adds whole chunks. A `chunk_size` of 1 is
refused, since the wire carries its logarithm.

### Resize

An object grows by a `RESIZE` [operation](migration.md#resize), so that its
size says which chunks have their copies:

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant M as rawstor-mds
    participant O as OSTs
    C->>M: OBJ_OPERATION_START(id, RESIZE, new_size)
    M->>M: place the new chunks, keep the size
    C->>M: RESOLVE_OBJECT(id, val = 1)
    M-->>C: layout with the new chunks
    C->>O: create the new chunks' copies and initialize their registers
    C->>M: OBJ_OPERATION_FINISH(id)
    M->>M: publish the new size
```

- A client that dies leaves the operation running. The next resize of the same
  size joins it, makes the copies that are missing and finishes it; another
  size, a migration and a change of the number of mirrors are `-EBUSY` until
  then.
- A copy that cannot be made gives the resize up: `OBJ_OPERATION_ABORT`, the
  release of the copies made, best effort, and `OBJ_OPERATION_FINISH`, which
  drops the reserved chunks. The object keeps its size.
- The membership record of a chunk a resize adds names the operation as its
  `plan_id`, and so does every copy once initialized. Copies are released only
  by a [bounded release](protocol.md#bounded-release): giving a resize up
  takes its own, and never what a later one has made under the same names.
- Every `OBJ_OPERATION_START` names a new operation id, so a late release of
  a given up attempt never matches a later one.
- A copy found where a new one is to be is kept if its record names the
  operation, or if it has no record yet and has the chunk's role, geometry
  and owner. Any other was left by a given up resize: it is released on its
  own plan's behalf and made anew. That takes the chunk to be read, after
  the copy, as unpublished and still reserved by the operation: the plan
  seen in the copy is then one of an operation that published nothing, never
  a later resize's or a plan of the published chunk.
- A resize to the size the object already has is answered `done` at its
  start: there is no operation to run or to wait for, whatever else the object
  is in the middle of.
- The owner does not change while an operation of any type is not done
  (`OBJ_TRANSFER` is `-EBUSY`): the copies it makes are not in the layout a
  transfer writes the owner to. A removal takes the reserved chunks with it.


## Wire protocol: one protocol, role subsets

Same `rstr` magic, same frame heads, one response frame for everything
(`{res, len, hash}` + body — see *Compatibility stance*). Opcodes live in
reserved ranges per role:

```
0x00, 0x07  session:     SET_OBJECT, HANDSHAKE         // every role
0x01..  data:            READ, WRITE, DISCARD, ALLOCATE, RELEASE, FLUSH
0x40..  object (MDS):    OBJ_CREATE, RESOLVE_OBJECT, OBJ_REMOVE,
                         OBJ_BEGIN_VERSION, OBJ_COMMIT_VERSION,
                         OBJ_REMOVE_VERSION,
                         OBJ_TRANSFER, OST_REGISTER, RESOLVE_MEMBERSHIP,
                         OBJ_OPERATION_*, OBJ_PLAN_*
```

- `HANDSHAKE` is the mandatory first request on **every** connection: the
  client offers feature bits and the server answers with those it accepts; any
  other first request is `-EPROTO` and closes the connection.
- `SET_OBJECT` follows it and uses `RawstorFrameSetObjectPayload` for the
  object/chunk/version binding and open flags. On control connections (object
  commands only) the binding is null — which is why both sit in their own
  *session* group, implemented by every role, not in the data group.
- A server answers `-ENOSYS` to any opcode outside its role — the existing
  convention; this is also the misconnection guard that the separate magic
  used to provide.

Role matrix:

| Opcode group | OST | OST as partial MDS | full MDS |
|---|---|---|---|
| session (`HANDSHAKE`, `SET_OBJECT`) | yes | yes | yes |
| data (`READ`,`WRITE`,`DISCARD`,`FLUSH`) | yes | yes | no (`-ENOSYS`) |
| member lifecycle (`ALLOCATE`,`RELEASE`) | yes | yes | witness members only |
| member metadata (`META`, `SYNC_PREPARE`, `SYNC_ACCEPT`) | yes | yes | witness members only |
| member listing (`LIST` + `META`) | yes | yes | yes |
| reconstruct scan (`LIST` + member `META`) | yes | yes | `LIST` serves registered objects and native witnesses |
| object commands (`CMD_OBJ_*`) | no | optional | yes |

Consequence: **a witness needs no new server.** A metadata-only
member on a plain `rawstor-ost` already speaks the witness subset.

Example `CMD_RESOLVE_OBJECT`:
```
req  body: { id[16], version_id[16] }                      // nil = live
resp: { res, len, hash }; body:
      { descriptor{...}, nchunks u32,
        entry[nchunks] { revision[16], plan_id[16], phase u8, width u8,
                         (ost_id[16], location_len u16, slot_index u8,
                          member_role u8, flags u8,
                          location[location_len]) * width } }
```

`ost_id` is an **opaque stable UUID** (not its location) — required for HRW
stability; resolved to a location URI via the topology and sent along with
it, so clients stay zero-config. The location is the single rawstor location
URI the OST registered (normally `ost://host:port`), handed to the client as
is: moving an OST only changes its location, never its id. A topology entry
holds exactly one URI (several are refused): an entry is one placement slot,
i.e. one member with one vote in the mirror quorum.

## Placement function

Role: `place(id, index, topology) -> [ (slot_index, ost_id) * width ]`.
Used only at create/grow (generate the plan) and at rebalance/recovery (where
to put a rebuilt slot). The MDS layout stays authoritative; the function is a
generator.

- **Algorithm: weighted rendezvous (HRW)** hashing — deterministic, capacity-
  weighted, minimal reshuffle on topology change, distinct slots = top-N, no
  state. O(N) per lookup is fine (small N, rare lookups). Scores hash with
  `rawstd_hash_stable()` (FNV-1a with a 64-bit finalizer), so placement is
  the same whether or not the MDS is built with libxxhash.
- **Topology = tree**: `root -> dc -> row -> rack -> server -> ost(leaf)`
  (an OST's `--domain-path` is `[[[dc/]row/]rack/]server`, root first,
  ending at the OST's server; only the server is required, and a leading
  level left out is one implicit domain shared by every entry leaving it
  out). Levels are numbered from
  the leaf up (`RAWSTOR_OBJ_DOMAIN_OST = 1` ... `DC = 5`, 0 = unset, i.e. the
  client's default, server), so a wider level such as a region only ever
  takes the next number. Weights
  aggregate up the tree; `ost_id -> host:port` resolved from the same source
  (v1: static config).
- **Hierarchical HRW** descends the tree, choosing `width` slots so that **no
  failure-domain holds more than `m` shards** (mirror: ≤ 1 copy per domain),
  making a domain loss survivable.

```
place(id, index):
  slots = HRW_choose(width, level=failure_domain, key)  // distinct domains
  for s in slots: ost = HRW_descend_to_leaf(s, key)
  return [(slot_index, ost) ...]
```

For example, `width = 2` with `failure_domain = rack`: HRW picks two
distinct racks, then descends each to one OST (highlighted), so losing a
whole rack loses at most one copy.

```mermaid
flowchart TB
    root(["root"])
    dc1["dc1"]
    row1["row1"]
    r1["rack1"]
    r2["rack2"]
    s1["server1"]
    s2["server2"]
    s3["server3"]
    o1[("ost a")]
    o2[("ost b")]
    o3[("ost c")]
    o4[("ost d")]
    root --> dc1 --> row1
    row1 --> r1 & r2
    r1 --> s1 & s2
    r2 --> s3
    s1 --> o1
    s2 --> o2
    s3 --> o3 & o4

    classDef chosen fill:#d4f7d4,stroke:#2e8b57,stroke-width:2px
    class r1,r2,o2,o4 chosen
```

- **Locality knob: `stripe_width` stays a number `K`** (the draft's
  alternative `locality_level` is dropped — `K` already spans the whole
  spectrum and a level form can be layered later as sugar over K + topology).
  Slot separation is the independent axis, always at `failure_domain`:

| stripe_width | HRW key | behavior |
|---|---|---|
| `K=1` (local) | `id` only | all chunks -> same OSTs (DRBD-like), still domain-separated |
| `K=all` (spread) | `(id, index)` | each chunk independent (Ceph-like) |
| `K` partial | pool of K by `id`, then `(id, index)` within | stripe over a subset |

- **Unsatisfiable topology hard-fails.** If `R`/`failure_domain` cannot be met
  (need 3 racks, have 2), `createObject` fails; it does not silently place an
  under-protected object. The same rule holds at recovery time: if a rebuilt
  slot cannot be placed without violating domain-distinctness, the chunk stays
  explicitly degraded and is reported — an operator may relax the policy, the
  system never does it silently. (Design-by-construction: "protected by
  policy" is an invariant, not a best effort.)
- **Slots added to a chunk** (a change of its members, see
  [migration](migration.md#mds-side)) are placed by the same function, given
  the members the chunk keeps and the slot each fills: the same HRW over the
  backends in failure domains none of them is in, with the key shape of
  `stripe_width` above. A new chunk is the case with none kept; a member that
  leaves is not kept, and its slot is placed again. A weight-0 location is
  never chosen, and the witness follows the parity of the width the chunk ends
  up with. With no free domain left the chunk's change fails and is reported.

## Redundancy

Placement produces `width` domain-distinct slots; the **client** fills and
reads them per the scheme (encode/decode is client-side):

| Scheme | width | slot content | write | read |
|--------|-------|--------------|-------|------|
| mirror R | `R` | full copy | write all R | read any 1 |
| EC k+m | `k+m` | shard (data/parity) | encode, write k+m | read any k, decode |

- Physical shard size under EC = `chunk_size / k` (e.g. 256 MiB at k=4 for a
  1 GiB logical chunk).
- `mirror` is implemented first; `EC` is a future **policy**, not a redesign —
  the slot model (`width` + `slot_index`) and `chunk_meta.redundancy` already
  carry it.

## I/O path (MDS not involved)

```
client holds the cached layout: which OST owns which (logical_index, slot)
  |
  |- splits the request at chunk boundaries ONLY to pick owning OST(s)
  |- encodes per redundancy (mirror: copy; EC: shards)
  '- one connection per (OST, object):
        SET_OBJECT(id, version_id; nil = live)              <- once
        READ/WRITE(offset = logical object offset, len)  <- many, pipelined by cid
              '- OST: offset -> local slot -> backing file/LV/zvol
```

- IO frame **unchanged** — `offset` stays the 64-bit logical object offset.
- **One connection per (OST, object)** serves all of that OST's chunks.
- Client needs `chunk_size` only for **routing**, not for addressing inside an OST.

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant M as rawstor-mds
    participant A as OST a
    participant B as OST b
    C->>M: RESOLVE_OBJECT(id)
    M-->>C: descriptor + chunk layout (slots, locations)
    Note over C: layout cached, MDS is off the I/O path from here
    par one connection per OST and object
        C->>A: SET_OBJECT(id, chunk_offset)
        C->>A: WRITE(offset, len) ... pipelined by cid
    and in parallel
        C->>B: SET_OBJECT(id, chunk_offset)
        C->>B: WRITE(offset, len) ... pipelined by cid
    end
    A-->>C: res
    B-->>C: res
```

## revision

The MDS advances `object.revision` when the object layout or descriptor
changes, for example on resize, version commit, or a change of members.
For planned reconfiguration, a chunk membership revision identifies both its
ordered slots and voting semantics; different phases may have equal addresses
but distinct revisions.

- It is the **compare-and-set token** of the MDS mutations.
- It is the **validator of a client's cached layout**: a client that sees a higher
  value than the one it holds knows its layout is older.
- Writes carry the chunk's register epoch. A stale writer receives
  `-ESTALE` and reads the register to adopt the current configuration.

**Planned reconfiguration.** An accepted slot record carries `revision`,
a reference to an immutable MDS membership record for that object and chunk.
MDS draws it, a fresh UUID, before proposal. Source, add,
joint, settled and aborted memberships use distinct revisions, even if they
share slot addresses. Health-only changes preserve revision and advance epoch
as needed. Changing local role or revision requires a higher epoch.
`plan_id` and `plan_gen` are local allocation/ownership guards; they do not
encode the member list. The record's phase (settled, add or joint) and a
summary of its source and target voter sets (their names, sizes and whether
the slot belongs to them) are accepted with the revision. Revisions and plan
ids are UUIDs, unique without the database that drew them: one it does not
know, from before a reconstruct or a restore, is simply stale.

MDS records contain ordered targets, allocation kinds, current voters and,
during joint commit, previous voters. Clients resolve peers and compute
quorums. OSTs store local consistency metadata, a revision reference and the
summary, not peer IDs, addresses, lists or voter masks. Their own registration
IDs identify the endpoints in a reconstruct scan. Revision is neither a quorum
certificate nor a substitute for epoch fencing.

Ordinary `RESOLVE_OBJECT` returns the published membership for bootstrap; exact
lookup uses object, chunk and revision; a revision the chunk does not have
returns `-ESTALE`. A client seeing an uncached revision
obtains its record before using it. Cached membership supports I/O without
MDS. Plan creation durably prepares records before register accepts; publish makes the
settled record the chunk's, and close/abort retires unused records. A retired revision
returns `-ESTALE`; the client bootstraps from the published membership and
rereads the register. Publication alone does not establish a decision.

A live leaving slot must accept the joint commit for fencing when needed by
the old quorum; it then refuses old-epoch I/O but continues serving register
requests. If that location is unreachable, migration proceeds only with the
required surviving quorums. A one-copy chunk cannot lose its sole data source.
A returning slot is checked before rejoining.

After database loss the scan restores the observed revision and phase.
The migration initiator handles any interrupted change. See [Migration](migration.md#membership-and-local-slot-records)
and [Reconstruct / DR](#reconstruct--dr).

## Versions (stage 2)

Versions are **OST-side CoW** (native zfs/lvm); the MDS only registers
them. Coordination is **client-driven**, per the mirroring identity model:
a write barrier first, so a version is a crash-consistent point across all
members and all chunks, and only IN-SYNC members participate. The barrier is
held by the **OST**, not by the writer: the process that takes a version (the
CLI, a script) is not the one writing, and the OST is the one place that
sees every writer of a member.

`version_id` is a UUID, generated by the client itself before any of this
starts -- the same single point of generation every other id comes from
(no round trip to reserve one: a client-generated id can't collide with a
crashed attempt's leftovers, because there is no shared counter to leave
a hole in):

```
create_version(id, version_id):
  MDS:    OBJ_BEGIN_VERSION -> reserve version_id for this creation, before any
                             copy is taken; EEXIST for a registered version,
                             ECANCELED for any other id already used
  client: FREEZE every IN-SYNC member of every chunk     (point-in-time barrier; in parallel,
          all chunks before the first CoW)                  token = version_id, lease 30 s)
  OST*:   FREEZE -> new writes wait, admitted ones drain, the member is flushed, then it answers
  OST*:   each IN-SYNC member -> backend CoW (zfs snapshot zvol@s<version_id> / lvcreate -s)
  client: THAW every member                               (writes resume; ESTALE = lease ran
                                                           out, the call fails)
  MDS:    OBJ_COMMIT_VERSION -> add objects[version_id] with origin_id = id and the
                             descriptor at commit, and slots for the IN-SYNC set
                             revision++ -- ECANCELED unless this creation holds
                             the reservation, EEXIST for a registered one,
                             EINVAL for a nil version_id (reserved for the live version),
                             ESTALE once a chunk's members changed since they were resolved
  read:   client SET_OBJECT(id, version_id) -> OST serves that version
```

```mermaid
sequenceDiagram
    autonumber
    participant C as Client
    participant A as OST a (IN-SYNC)
    participant B as OST b (IN-SYNC)
    participant M as rawstor-mds
    Note over C: version_id generated by the client
    C->>M: OBJ_BEGIN_VERSION(id, version_id)
    M-->>C: reserved
    C->>A: FREEZE(version_id): hold writes, drain, flush
    C->>B: FREEZE(version_id): hold writes, drain, flush
    A-->>C: frozen
    B-->>C: frozen
    C->>A: CREATE_VERSION(version_id): native CoW
    C->>B: CREATE_VERSION(version_id): native CoW
    C->>A: THAW(version_id)
    C->>B: THAW(version_id)
    C->>M: OBJ_COMMIT_VERSION(id, version_id, members = {a, b})
    M-->>C: revision++
    Note over C,M: later: SET_OBJECT(id, version_id) reads that version
```

A crash before commit leaves unregistered native versions on the OSTs —
the same garbage class as a crashed deletion. Nothing collects it yet; the
reconstruct scan does not register it
([A version the database lost](#a-version-the-database-lost)).

**A version id is used once.** A copy does not say which creation took it,
so a creation that found one under its id could register points of different
times as one version. The MDS therefore records the id before the first copy
(`OBJ_BEGIN_VERSION`), for the creation named by its `idempotency_key`, which
its retries repeat, and
refuses every other one: with `-EEXIST` while the id names a version or an
object, otherwise with `-ECANCELED` -- after a crash of the client, and after
the version was removed, since its removal may not reach every copy. No id is
freed: after a failed creation another one is used. The record goes with the
object.

### The write barrier

The barrier is a per-member gate in `rawstor-ost`, keyed by (object id, chunk
offset) and shared by all of the process's worker threads, since the writers
of one member may be connected to any of them.

- **`FREEZE`** (`token` = the `version_id`, `val` = lease in ms, 0 = the
  server default of 30 s, at most 10 min). From then on `WRITE`,
  `WRITE_ZEROES` and `DISCARD` (resync writes too) to that member *wait*: they
  neither fail nor are lost, the writer just sees latency. Reads, `META` and
  `FLUSH` are not held. `FREEZE` answers once the writes admitted before it
  are done and the member is flushed; if draining and flushing take longer
  than the lease it lifts the barrier and answers `-ETIMEDOUT` (the lease is
  checked again after the flush, so a frozen member is always a quiet one). A
  `FREEZE` still draining does not count as holding the member: a
  `CREATE_VERSION` naming its token does not start under it. A `FREEZE` by the token that
  already holds the member renews its lease; one by another token waits its
  turn, so two snapshots of one chunk are serialized.
- **`THAW`** (same `token`) lifts it, and the waiting writes go through. It
  answers `-ESTALE` when the barrier is no longer held, which means its lease
  ran out and writes were let through before every copy existed: the version
  is not a consistent point.
- **The lease length** of a whole object is 30 s plus 2 s per chunk (the CoW
  of the chunks runs one after another), at most the server's 10 min cap; an
  object so large that its CoW outlasts that fails with `-ESTALE` and registers
  no version (renewing the lease in flight is not implemented).
- **The lease** is what keeps a holder that died between `FREEZE` and `THAW`
  from stopping the writers for good: when it runs out the member thaws by
  itself, and the late `THAW` reports it.
- **One `CREATE_VERSION` of a version at a time.** A request without a `FREEZE`
  of its own takes the barrier itself and removes the version again if the
  barrier ran out before the version existed. Another request for the same
  version of the same member waits until it is done (`-ETIMEDOUT` after 30 s),
  so one that answers success, or `-EEXIST`, never has the version removed
  behind it. Nor does a request remove a version that was there before it: a
  `file://` store answers success for one.
- **Where it is taken.** `Target::create_version()` freezes all DATA members
  of its target around the CoW, a witness excluded (it holds no data). An
  `mds://` object needs more: `mds::Backend::create_version()` freezes every
  DATA member of **every chunk** first, in parallel — their leases tick
  meanwhile — and only then starts the descending-index CoW, so the version is
  one point in time across the object and not one per chunk (a write acked on
  chunk 1 before a write to chunk 0 is in the version only if the
  second one is too). It thaws once every copy is made, on failure too, and
  registers the version with `OBJ_COMMIT_VERSION` only after every `THAW`
  succeeded: a `THAW` answering `-ESTALE` (the lease ran out) or any other
  error (the member could not be asked, so it is unknown whether the lease
  held) fails the version. A failed freeze of any member thaws the ones
  already frozen and fails the version before anything is CoW'd.
- **The members may change after they are resolved.** The commit names the
  membership record each copy was taken under, and the MDS refuses it
  (`-ESTALE`) once another one is published: a member added since holds no
  copy, and one that left and came back no longer does.
- **A failed creation removes its copies.** When copying or a `THAW` fails, or
  the MDS refuses the commit, the client destroys them: the id is reserved for
  this creation, so no other call can have registered them. When the answer to
  the commit is lost or the call is cancelled while it waits for it
  (`-ECANCELED`, which the MDS answers too), the client asks the MDS, on a connection of its own,
  whether the version is there: if it is, the call has succeeded; if not, or if
  the MDS cannot be asked, the copies stay, as the commit may still arrive. A
  call that copied anything and failed does so for good (`-ECANCELED` where the
  cause could pass), and another version id is the way to try again; the
  version list says whether a commit of unknown outcome went through.
- **A bare `CREATE_VERSION`** (no `FREEZE` before it, e.g. an older client)
  takes the same barrier itself for the length of the call, so the OST never
  snapshots under a write either way; only the cross-member and cross-chunk
  cut is then up to the caller. If its lease ran out before the version
  existed, the OST removes the version again and answers `-ESTALE`.
- **Only members served by `rawstor-ost` have a barrier.** A member reached in
  process (`file://`, `lvm://`, `zfs://` as a location the client opens
  itself, e.g. a topology entry that is not an `ost://`) has no server that
  sees every writer: `freeze`/`thaw` are no-ops there. For a `zfs://` member
  that is a real gap, since `zfs snapshot` works: a version taken by one
  process (the CLI) while another process (a vhost on the same host) writes
  the zvol directly is not a consistent point, and nothing stops those
  writes. Serve such a zvol through `rawstor-ost` (an `ost://` location backed
  by `zfs://`) to get the barrier, or stop the writers first.

### A version the database lost

The MDS registers only versions whose barrier held. The OSTs do not know
which of their native copies those are: a `rawstor version create` that failed
or was abandoned may have left some behind. So once `OBJ_COMMIT_VERSION` has
registered a version, the client sets a commit mark on each of its copies
(`COMMIT_VERSION`), and a chunk move marks the copies it makes, asking the MDS
for the size. The mark records the logical size of the object the version is of, which the copies do
not tell. It is one more field, `version_size`, of the metadata record the
version's copy took from the live one (the `meta` file of `file://`, the
`rawstor.meta` tag of an LVM snapshot, the `rawstor:meta` property, then set on
the snapshot itself, of a ZFS one); `META` of the version reports it.

`--reconstruct` lists the versions of every copy it scans (`LIST_VERSIONS` and
`META`) and registers, for each object it rebuilds:

- the versions the database has, with the members it records. A marked copy
  on a member it does not name shows that the database is behind: the chunk
  then takes the marked copies and the recorded members, except those the
  scan has seen to have no copy. One whose `META` or `LIST_VERSIONS` failed
  stays;
- any other version with a marked copy, unless the database has it as
  removed. A mark on one copy is enough, since nothing is marked before the
  registration. Each chunk takes its marked copies only: one with none is left
  without members, as an unmarked copy may be what a failed move left, and
  opening the version fails until a mark is found there. Its size is the
  mark's: a chunk no copy of which is found is left without members, and
  opening the version fails. A mark is written by whoever may manage the
  object, so one larger than the rebuilt object, which only grows, is not
  taken: the version stays unregistered, its id used.

A version id is one for the whole store, while a copy may bear any. It goes to
the object the database has it for as a committed or a removed version, then to
the object a mark names it under; an unmarked copy elsewhere takes nothing from
them. An id marked under two objects is registered for neither.

A mark is trusted no further than a registration: whoever may manage the object
may write one on a copy that was never committed, and may as well register
that copy with `OBJ_COMMIT_VERSION`.

A version with no mark at all is not registered without the database, even if
`OBJ_COMMIT_VERSION` had registered it: the client died or lost the members
before it marked any. The id of every version the database or the scan knows
stays used. An id reserved by a creation that left no copy anywhere is lost
with the database, and so is the removal of a version: a copy the removal did
not reach brings the version back, to be removed again. An id used before must
not be passed to a creation again.

- **`version` in chunk identity = `version_id`** (nil = live). One namespace, no
  separate counter.
- **In-sync versions are immutable → they never resync.** A member that was
  STALE at version time simply does not have that version; rejoin/resync
  covers the live version only (v1).
- **Degraded objects:** the version is taken on the IN-SYNC members only (a
  member left out of the sync set or being healed is not one), as the members
  record it under the barrier, and `versions[version_id].members` records
  exactly who holds it. Every copy of a version therefore holds the same. Version reads
  route only to recorded members, and any reachable one serves whatever
  membership its record was taken under; without `RAWSTOR_FORCE` a majority
  of the version's copies has to be reachable. A version may therefore have less
  redundancy than the object policy; this is surfaced in status, not silently
  repaired (v1; a repair = copy of an immutable version, safe to add later).
- **Deletion:** MDS unregisters first (no new readers), then fan-out destroy
  on members. A crash between the two steps leaves copies that nothing refers
  to: the database keeps the id as removed, so the reconstruct scan does not
  register them.
- **`file://` backend has no CoW** → its versions are fake snapshots: under the
  write barrier, `rawstor version create` copies each member's `data` and `meta` to
  `<id>/<offset>/<version_id>/` (no sharing). The copy runs on the member's
  event loop one 1 MiB block at a time, keeps the source's holes, and is
  synced; both files are staged in a directory unique to the attempt, which is
  then renamed to the version's, so a version is there whole or not at all. The
  rename does not replace a directory that holds anything: a late attempt never
  replaces a version that is there. Such a version
  opens read-only like any other. Removing the live chunk removes its
  versions with it.

**v1 notes (shipped):**

- **LVM versions are classic (non-thin) snapshots.** A version is a
  read-only `lvcreate --snapshot` named `s<version_id>-<offset>`. The object
  is the snapshot's origin, which open, meta and remove check against the
  requested object (`ENOENT` otherwise); the name stays short because LVM
  refuses a device-mapper name over 127 characters, and the snapshot's `-cow`
  device doubles every `-`. It is created with `-l 100%ORIGIN`: the
  preallocated COW area holds every block of the origin being rewritten, so a
  version is never invalidated by overflow, at the price of reserving the
  origin's full size in the VG per version. Chunk creation leaves 20% of the
  VG free for them and fails with `ENOSPC` otherwise; the check and the
  allocation run under one per-VG lock, so it holds between the creates of one
  process, not between processes sharing a VG. A snapshot whose `lvcreate`
  failed halfway is removed, but only an LV that carries the attempt's own
  `rawstor.attempt=<uuid>` tag (set by that `lvcreate`); an LV of that name
  made by a concurrent request, or by anything else, is left alone. The
  snapshot carries the live LV's `rawstor.meta` tag as of the version
  (`lvcreate` does not copy tags). Removing the live LV removes its
  snapshots. A thin backend is not implemented. zfs versions are
  `<parent>/<uuid>@s<version_id>` (the `@s<id>` name *is* the version key —
  nothing stored twice; `snapdev=visible` is set with every version so
  each one that exists is also openable), read via
  `/dev/zvol/…@s<id>`, read-only at the device level too.
- **Reads:** a trailing version path segment on the regular open
  (`mds://host:port/<id>/<version_id>` for the whole logical object,
  `mds://host:port/<id>/0/<version_id>` for its first logical chunk, or
  `ost://…/<uuid>/0/<version_id>` for a physical chunk member), `version_id` a UUID
  string; the wire carries it in SET_OBJECT's/RESOLVE_OBJECT's own
  `version_id[16]` field (`RawstorFrameBasicPayload`), and META answers
  about that version's own copy the same way. A version opens read-only
  only, and **never takes part in the mirror's live state machine**: no
  barriers, no resync, no probe, no state recorded. Its members are the
  data copies of the chunk. The witness takes no snapshot, so a version has
  none. Each data copy retains its own role, common configuration fields
  and ballots from the live chunk at the version's creation. They agree on a sync set like those of a live read-only
  open, which needs the quorum of its members unless `RAWSTOR_FORCE` lifts
  it, and the version's frozen state, DIRTY because versions are taken
  mid-session, is never recovered from.
- **The id never aliases a leftover of a crashed attempt:** it is reserved
  before the first copy (`OBJ_BEGIN_VERSION`, above), and a used one is not
  reserved again.
- **Chunks are CoW'd in descending index order** (chunk 0 last). Nothing
  relies on it: the reconstruct scan tells a registered version by the mark on
  its copies ([above](#a-version-the-database-lost)).
- **Object deletion removes the versions first**: the client removes each
  of the object's versions as `remove_version` does (unregistered at the
  MDS, then destroyed on the members it recorded, found through the
  object's still-present layout), then the MDS unregisters the layout, then the
  chunk objects are destroyed. The MDS still refuses with `-EBUSY` *before*
  any data is touched if a version was created after the client removed
  them; a retry removes it. A crash in between leaves the object
  registered with the versions that remain.
- **Concurrent writers are safe**: the write barrier above is held by the
  OSTs, so a version may be taken while a vhost/vduse device writes the
  object. Version redundancy status surfacing is still TODO.

## Witness

Witness members use ordinary backend URIs: `ost://host:port`,
`ost://host:port` (including an MDS server), `file:///path`, `lvm://vg` or `zfs://pool/rawstor`.
The URI contains only the address. Creation makes the last location a
witness when the chunk has `width + 1`
locations and `width` is even and at least two. With `width` locations, all
members store data. The same width-and-count rule determines the last
member's expected role during opening and recovery, regardless of its
availability. Available `META.member_role` values are checked against this
layout, rather than used to find a witness. Unavailable members appear as
zero-filled `UNREACHABLE` entries in target metadata. The layout does not
depend on the recorded configuration, and no extra position field is stored.
One witness per chunk is supported, only alongside an even number of data
members (2, 4, 6, ...). Odd data-member counts are rejected with `EINVAL`.
The ordinary create path creates it with the other members; `width` counts
only data copies. The client's internal role vector includes the witness.
Metadata and register requests carry the receiver's own `config.role`. MDS witness records are independent of the object layout:
a witness can serve an explicitly addressed chunk without an MDS object
registration. New `mds://` chunks automatically receive one witness when
`width` is even; `width` continues to count DATA copies only.

For example, create a two-copy object with a witness on MDS:

```sh
rawstor object create -s 1G -m 2 'ost://10.0.0.11:9090,ost://10.0.0.12:9090,ost://10.0.0.13:9091'
```

The mirroring model supports several writer queues within one process and
several writer processes (see
[Model and assumptions](mirroring.md#model-and-assumptions)); this feature
does not add writer exclusion.

Use the returned complete target, including the witness, for subsequent
opens. Member ordering and the member set must stay fixed. Independently
attached writers coordinate through the configuration register
([multi-attach](multiattach.md)), not through this feature.

Chunk decides the configuration through the same register requests for DATA
and witness members. The caller decides whether quorum permits recreating a
missing member. The member role selects
the allocation type; it does not select a separate state-write operation.
After recreation, Chunk re-reads META to obtain the persisted member record.
The OST transports the requests as `SYNC_PREPARE`/`SYNC_ACCEPT`; MDS commits
them in SQLite WAL with `synchronous=FULL`. The block backends use their existing metadata format:
file witnesses keep an empty data file plus metadata, LVM witnesses use a
minimum-size LV and its tag, and ZFS witnesses use a minimum-size zvol and its
property. All BLK members persist the requested logical size in native
metadata (format version 1), independently of file length, LV extents or
zvol allocation. MDS witness records retain the same declared size. Witnesses
can answer spec queries when data members are unavailable, but receive no
data I/O and never participate in resync or snapshot CoW. Creating or removing
a witness snapshot through Slot is a no-op. Target snapshot creation skips an
unavailable trailing witness when a reachable member's width confirms its
expected role; unavailable data members still fail the operation. DATA opens
use the logical size returned by META without comparing physical capacity. An OST hosting a witness must have
one underlying location. MDS discovers witness records from metadata and
forwards their member operations through the same shared protocol; its
ordinary object placement API remains separate.

The witness is also a durable CASPaxos acceptor for each chunk's
configuration register ([multi-attach Stage 2](multiattach.md#implementation-stages)),
storing `promised`, `accepted` and the accepted configuration. On every
member type it confirms `SYNC_PREPARE` / `SYNC_ACCEPT` only after persisting
the transition; the MDS commits them in the same SQLite transaction as the
record read (`synchronous=FULL`).
Two data copies and their witness provide three register votes; any
two form a majority. The witness is omitted from data I/O; its role remains in the complete
configuration and target member numbering.

The recovery rules below describe shared in-process writer control.

In multi-attach Stage 2, excluding a failed data member needs this register
quorum before writes resume under the new epoch.

A witness is a **metadata-only member** of a chunk's quorum: it
stores the consistency tuple (`state`-like record, `sync_history`,
`epoch`) and holds no data. For N=2 data mirrors it
is the third vote that restores auto-start with one OST down. Implementation:
any server speaking the witness subset (`ALLOCATE`/`META`/`SYNC_PREPARE`/`SYNC_ACCEPT`/`RELEASE`) — a plain OST, an
OST doubling as partial MDS, or the MDS itself. The member appears in the
target list like any other member; data I/O and the data-copy phase of resync skip it. Its stored
record carries `member_role = WITNESS` (see `chunk_meta`), so the
reconstruct scan (`LIST` + per-object `META`) never mistakes the witness
host for a data slot.

### Membership barriers

The witness participates in the same synchronous configuration barriers as
other members. Every member stores `epoch`, `sync_id`, history and the
local role and common configuration fields. The client reconstructs
membership using IN_SYNC, SYNCING, HEALING and EXCLUDED roles;
CLEAN, DIRTY and LOST describe a copy's stored state, which the copy keeps
itself from its writer sessions; a witness has no copy and no writer
session, so its state stays as created. LOST remains sticky through
ordinary barriers and clean departure; the end of a resync or of a heal
clears it ([Clearing LOST](multiattach.md#clearing-lost)).

| Moment | Durable record before dependent acknowledgements |
|---|---|
| creation | identical initial CLEAN generation on all members |
| first write / read-repair | consistent configuration decided on all voters |
| runtime degradation | new generation and surviving composition decided on all remaining voters |
| resync start | the member syncing, the writer its owner, a new epoch |
| resync completion | configuration promoting the rejoined member, a new generation |

Configuration updates may run in parallel. The synchronous barrier waits
for all updates, excludes failed members, records the resulting composition
on survivors, and checks the majority. Ordinary data writes between barriers
issue no witness operation. A failed update has the same effect for DATA and
WITNESS: the member loses its vote until it rejoins. Writes below majority
freeze. Missing members may be recreated only with a surviving majority.

A decision reaches the witness only after every data member has answered it,
and only if at least one accepted: the witness never holds a sync id that no
data member holds. When the data members fail together while a decision is
under way, the witness stays behind them and the next open takes the data
members' sync set, rather than finding every data member older than the
witness. A witness left behind within their sync set stays a voter:
it holds no data, and without its vote the one data member left beside a
resync target would be no quorum.

Rejoin uses the same STALE → SYNCING → IN_SYNC transitions for both member
types. DATA members receive a full data copy and concurrent client writes;
a witness has no data regions to copy, but still completes the configuration
barriers before becoming a voter.

### Voting rule

With N data members and one witness, a quorum is strictly more than
(N + 1) / 2 members. Every current voter must match the recorded configuration:
`epoch`, `sync_id`, history, resync owner and role array, with its own role
IN_SYNC. CLEAN, DIRTY and LOST follow the same reconciliation rules for both
member roles. A missing, empty, excluded or mismatching member cannot vote;
a blank member recreated during this open must first complete its rejoin.
The one mismatch that still votes is a reachable witness in-sync under an
earlier epoch of the same `sync_id` history.

| Data copies | Minimum data copies with a valid witness | Minimum without witness |
|---|---|---|
| 2 | 1 | 2 |
| 4 | 2 | 3 |
| 6 | 3 | 4 |

These thresholds apply to writable opening and runtime writes. Opening can
include reachable nonempty stale records in its availability majority, then compares
histories to select the newest generation and an authoritative DATA source.
Runtime votes count only IN_SYNC members. A read-only open needs the same
quorum and performs no membership updates; with `RAWSTOR_FORCE` it retains
relaxed inspection semantics and reads from whatever members are reachable.

The metadata vote establishes which generation is current; it cannot replace
a data copy or recover data lost by every authoritative copy. The data
durability and flush contract still applies. Writer queues share MirrorControl
and its transition lock within one process; across processes the writers
coordinate through the register ([multi-attach](multiattach.md)).

History comparison includes every member. After A and W record S2, stale B
at S1 cannot start with W if A is unavailable: the newest generation has no
DATA source. A witness with four data copies can vote alongside two matching
DATA members; a later membership change updates all survivors synchronously
before acknowledging another write.

Metadata durability assumes acknowledged records are never rolled back.
When replacing an MDS database from backup, discard backed-up witness
records, reconstruct the object layout, and re-attach empty witnesses through a
valid surviving register quorum. For a chunk with planned reconfiguration the
quorum is counted from the slots' summaries, which name its voter sets and
their sizes; the surviving DATA count does not define it. Membership records
of the backup are discarded with its witnesses. Reconstructing a current
database preserves its witnesses.
`rawstor object resolve` records EXCLUDED for every non-winner before establishing
the operator's new generation, and aborts if an exclusion cannot be persisted.
Only DATA members can be selected as content winners.

### Witness in the chunked world

Witness records are per `(id, chunk_offset)` — chunks degrade
independently in general. With `stripe_width K=1` (all chunks on the same
OSTs) member loss degrades every chunk identically; the record may be stored
once per object with the index dimension collapsed (an optimization of the
same schema, decided at descriptor level).

## MDS server, v1: single instance

One `rawstor-mds` process, no replication in v1. Justification: the layout is
rebuildable by scan; witness loss costs one vote (availability), not
correctness; and a witness for the *data* quorum does not itself need to be
replicated. High availability for v2 is designed in
[MDS on PolarDB](mds-polardb.md) (`PostgresDatabase` on PolarDB-on-RawStor,
reusing the `revision`/chunk `epoch` model for Phase 2 RO-replica reads while
keeping single-binary SQLite for v1/single-node deployments).

Within that one process, `-w/--workers N` (default 4) worker threads each
run their own I/O queue and client sessions, all accepting on one listening
socket, like `rawstor-ost`. They share one store: a single database
connection, every store call serialized by a mutex. The database never sees
concurrent use of the connection, and a read-then-write mutation (e.g.
resize reading the descriptor before its transaction) can't race another
worker's; mutations are rare enough that serializing them costs nothing.

### Storage engine

Requirements: kilobyte-scale data, rare mutations, `fsync`-grade durability
per mutation (witness records above all), crash-atomicity, one deployable
binary.

| Option | Verdict |
|---|---|
| PostgreSQL | **Deferred in v1; planned for v2 HA.** Too heavy for single-binary v1 installs, so SQLite remains the default; for multi-node HA, [MDS on PolarDB](mds-polardb.md) adds a `postgres://` backend over PolarDB-on-RawStor behind the existing `db::Database` interface instead of building a custom replicated log |
| Own format (append-log + version, or per-object files à la `.spec`) | Viable, zero dependencies, codebase style — but the fsync-ordering / torn-write / atomic-rename protocol must be designed and proven by us, and every schema change is manual |
| **SQLite** (WAL mode; `synchronous=FULL` for witness and layout mutations) | **Chosen.** Crash-safety and transactional atomicity by construction rather than by our own proof; trivial schema migrations; ubiquitous, dependency-wise in the same class as liburing/xxhash. Mutations are rare and synchronous under the shared store mutex on the MDS worker handling the request |

The asymmetry of the two state classes (layout = recoverable cache, witness =
authoritative votes) does not force a hybrid: SQLite serves both, with the
witness tables being the reason `synchronous=FULL` is non-negotiable.

## Reconstruct / DR

```
rebuild the layout:
  wait a lease (three heartbeat intervals) for the OSTs to register
  for each registered OST: LIST -> live objects, then META for each chunk,
  LIST_VERSIONS for each data copy and META for each version
  keep DATA records and managed witnesses and group them by object ID and byte offset
  restore each object's owner UUID and placement slots from the chunk metadata
```

```mermaid
flowchart TB
    T[/"OSTs registered within a lease"/] --> Scan
    subgraph Scan ["for each OST"]
        direction LR
        L["LIST live objects"] --> Me["META for each chunk"]
    end
    Scan --> D{"DATA or managed witness?"}
    D -- yes --> G["Group by object ID and byte offset"]
    G --> DB[("MDS layouts and owner UUIDs")]
```

No dedicated batch scan opcode: this is the same `LIST` + per-object `META`
a caller composing the scan itself would do anyway, at O(n) round trips
per OST rather than one — an acceptable cost for a scan that only runs on
`rawstor-mds --reconstruct`, not a hot path -- no use case needs the
round-trip savings badly enough to justify a second code path.

This same scan doubles as a scrub / consistency check. A surviving OST witness votes
from its own record. A lost SQLite witness abstains and retains its place
in the denominator.

**Client compatibility.** Upgrade every client to 0.3.9 or later before
running `--reconstruct` with missing members. A 0.3.8 client rejects an
empty slot address with `EIO` before checking quorum. Keep compatible
clients in place until the layout has no addressless slots.

**Metadata format.** A copy written by a build with another record format is
unreadable: the scan logs and skips it, and upgrading does not convert it.
Without a database, an object all of whose copies are such is not rebuilt.

**Chunks with reconfiguration.** Stop writers and migration executors
before the scan. The MDS uses only `LIST` and `META` on OSTs. It restores
the revision, phase and plan ID from the highest accepted ballot it sees
for each managed chunk. It matches local votes by voter set UUID, keeping
missing votes as placeholders. A scan can rebuild the layout without a
quorum. Opening it for I/O still requires the appropriate quorums.

The MDS commits the layout in one database transaction. During the scan,
OST registrations update availability, but removal of unused topology
entries waits until publication. A rescan preserves any unexpired
idempotency records in the database. A fresh database has none.

An interrupted migration stays in its observed phase. The scan does not
renew or recreate lost leases, change epochs, or release copies. The initiator is
responsible for handling the lost plan. See [Reconstructing after loss of
the MDS database](migration.md#reconstructing-after-loss-of-the-mds-database).

**v1 notes (shipped as `rawstor-mds --reconstruct`, scan before serving):**

- **Wait for the OSTs, then scan.** The MDS listens from the start, so the
  OSTs can register, but answers every other request with `-EAGAIN` until the
  layout is rebuilt (witness records are not part of the layout and stay served).
  It waits one lease, three heartbeat intervals, in which every OST that runs
  registers (an OST gives each registration one interval, so it is back within
  two of the MDS), and scans the OSTs that have. One that has not is left out,
  as a dead one is while the MDS runs: the OSTs of the topology table — a
  database whose layout is corrupt still has it — that did not register are
  logged. An OST that was only down meanwhile comes back to a layout without its
  slots, and the members it holds are reported as the layout's disagreement with
  it ([Member digest](#space-and-the-member-digest)).
- **No partial scans, by construction:** every OST scanned must answer
  `LIST` or the reconstruct aborts outright, and the MDS exits. A half scan
  would silently drop the unanswered OST's live copies from the layout. One
  object's own `META` failing on an OST that otherwise answered is a softer
  case: that one record is skipped (logged), the same "salvage the readable
  copies" tolerance the next bullet's degraded-chunk handling already relies
  on.
- **What is left of the database is read.** The scan has the last word, and
  the database fills what the scan cannot tell:
  - the MDS's own witness records join the scan of the chunks that have a
    DATA copy;
  - a chunk takes the membership record of the revision its copies have
    accepted, with the addresses of the members that did not answer; for a
    chunk whose copies have accepted none, the published record. A record that
    does not name every member the scan has found, or has a member without an
    address, is not used;
  - `failure_domain` and `stripe_width` are the database's, and so is the
    logical size where it is the larger one. A chunk past that size, reserved
    by a resize that has not ended, is left out, the copies the resize has
    made for it included, unless a copy past the size has accepted a
    configuration: the resize has then ended since the database
    was written;
  - `width` is the one every chunk of the scan agrees on, and the database's
    where they differ, a change of it not having ended;
  - an object the scan finds no copy of stays as the database has it. A
    database restored from a backup may bring back removed objects so; they
    do not open.

  A part of the database that cannot be read is logged and left out.
- **Without a database the policy comes from the copies.** Each one records
  the `failure_domain` and `stripe_width` it was allocated under, and the
  rebuilt descriptor takes what most of them carry; with none, the weakest
  constraints (per-OST domain, spread). `width` comes from the records.
- A degraded managed chunk keeps its full voter counts. A surviving DATA
  copy plus a witness can form a majority of three. Without the required
  quorum, resolving the layout alone does not make the chunk usable.
- A missing intermediate chunk leaves a hole. Invalid voter summaries and
  memberships that exceed 255 slots after accounting for missing votes
  also leave holes. The MDS logs the affected offsets or missing count.
  Opening that object fails with `EIO`. Other objects remain available.
- Current members identify the owner. Retired copies can still name a
  previous owner. The MDS logs and skips an object if current members
  disagree on ownership. A scan cannot finish a partial transfer.
- The highest observed offset plus `chunk_size` gives the reconstructed
  logical size of an object the database does not have; with a `chunk_size` of
  0 it is the size its copies record, which must agree. A scan alone cannot
  detect missing trailing chunks or an object with no surviving records. An allocation's physical size may be
  rounded up by LVM or ZFS and does not determine the object size.
- Versions are registered as
  [A version the database lost](#a-version-the-database-lost) says. A version
  whose `LIST_VERSIONS` or `META` fails on a copy is logged, as a live copy is.
  The full MDS serving the
  same `LIST` + per-object `META` scan from its own index (the scrub
  comparison) is not implemented yet.

## Implemented protocol and deferred extensions

The authoritative layouts are in `include/rawstor/protocol.h` and
[Protocol](protocol.md). The current protocol has one `rstr` command space,
a response head plus `{hash, res}` body (`res` is the following payload's
length), a `HANDSHAKE` with feature bits as the first request of every
connection, and a `SET_OBJECT` binding with object/chunk/version and open
flags. I/O offsets are local to the chunk bound by `SET_OBJECT`.

Witness metadata uses the 128-byte Meta record. Each witness persists its
own `role`, the common configuration fields, and
the register ballots. Clients reconstruct membership from member records.
`SYNC_PREPARE`/`SYNC_ACCEPT` atomically persist the ballots and the
configuration using the SyncPropose request layout. Ordinary `LIST`
reports both registered objects and native witness records on MDS. Internally,
a listing group with empty offsets addresses a whole object; `{0}` addresses
one physical chunk at offset zero. Registered-object rows have empty offsets; native witness rows preserve
their chunk offsets. Logical MDS listings prefer the object when its local
witness shares the UUID. Native ost:// access lists the witness records. No data
I/O or CoW operation is issued to a witness.

`HANDSHAKE` feature bits describe optional operations. The current Config
and Meta layouts are defined in [Protocol](protocol.md). An I/O `revision` fence is not planned either: a member
change is fenced by the register epoch instead ([Migration](migration.md)).
Interprocess mirror coordination is [multi-attach](multiattach.md).

## Implementation stages

1. **Chunking**: `CMD_OBJ_CREATE/OPEN/RESIZE/REMOVE`, HRW placement + the topology the OSTs register in,
   explicit layout in MDS (SQLite), client-side routing, `revision`,
   `LIST` + per-object `META` reconstruct scan.
2. **Versions**: `CMD_OBJ_COMMIT_VERSION/REMOVE_VERSION/LIST_VERSIONS`, client-generated UUID
   `version`/`version_id` in chunk identity, member-set registry, deletion,
   fake snapshots (data copy) on `file://`.
3. **Witness**: metadata-only member in the target list, durable member states
   + voting rules in the client quorum logic, synchronous membership barriers,
   re-attach.
4. **v2+**: MDS HA on PolarDB-on-RawStor ([MDS on PolarDB](mds-polardb.md)), EC policy, persistent
   write-intent bitmap interplay, version redundancy repair, stored
   checksums / scrub.

## Open questions

- **EC details** — codec, read-repair, partial-stripe writes. Client-side
  mechanics; the slot model and `chunk_meta.redundancy` already reserve the
  room.
- **Resize: shrink** — v1 is grow-only; shrink interacts with placement GC
  and versions, revisit later.


## OST registration

An OST enters itself in the topology of the MDS of its cluster and keeps
itself there: `rawstor-ost --mds mds://host:port` sends `OST_REGISTER`
([Protocol](protocol.md#ostregister--64-bytes-then-the-location-and-the-domain))
with its id, the location the clients reach its store at (`--advertise`), its
failure domain (`--domain-path`, `[[[dc/]row/]rack/]server`) and its share of new
chunks (`--weight`, 100 by default), and sends it again every heartbeat
interval the MDS answers with. The MDS keeps no list of its own: any OST that
registers is in the topology, and every OST is a DATA and witness candidate.
With TLS the id is that of the OST's certificate (`spiffe://<trust
domain>/ost/<id>`): the MDS refuses any other id from it (`-EPERM`), and an OST
started with an `--id` that is not its certificate's does not start. Without
TLS the MDS takes the id as sent.

An OST is available for new chunks for three heartbeat intervals after it
registered last. The MDS keeps that in memory only, so a heartbeat that changes
nothing writes nothing; after an MDS restart every OST is unavailable until it
registers again, at most one interval later. An OST that stops registers once
more as leaving (`OST_LEAVING`) and is unavailable at once. An entry changes
with every registration that changes it:

- **Location.** An OST moved to another address registers there; the objects
  placed on it resolve to the new address. While an OST is available, a
  registration of its id at another location is refused (`-EEXIST`): one id
  is one OST.
- **Domain, weight.** Taken as the OST sends them and logged as a warning
  (`OST ... moved from failure domain ... to ...`). Chunks placed under the old
  domain stay where they are, even where two copies of one chunk now share a
  domain; only new chunks are placed under the new one.
- **Gone.** The entry of an OST that is unavailable and holds no slot and no
  version member is dropped: no chunk refers to it, and the OST registers
  again if it comes back. An OST holding chunks keeps its entry, unavailable,
  for as long as it does. One that has not registered since the MDS started
  gets one lease to do so first.

The witness the MDS hosts itself is entered by `rawstor-mds --advertise
ost://<this host>:<port> --domain-path PATH [--weight N]` (and `--id`, without
TLS): a witness candidate only, always available while the MDS runs, its id
that of the MDS. No OST may register under it (`-EEXIST`).

While registered, an OST also collects the copies ended plans left in its
store ([migration](migration.md#releases-an-ost-collects)).

### Space and the member digest

Every registration carries the OST's latest sample of its store: `used` and
`total`, as `LOCATION_INFO` reports them, and the **member digest**: how many
members the store holds and the sum, modulo 2^64, of
`rawstd_hash_stable(object id (16 bytes) ‖ chunk offset (8 bytes,
little-endian))` over them, as its `LIST` reports them. The sum does not depend
on the order of the members. The MDS never computes the space a slot takes:
that is the OST's business (sparse files, compression and so on).

The MDS compares the digest with its own over the slots its layout places on the
OST (every live chunk's, witnesses included: the store lists those too). It
reads the current slots from the database to compute its digest whenever a
registration carries a sample. A disagreement is reported only once it has
lasted three heartbeat intervals: between a create's reply and the
client creating the chunks, the layout places members the OST does not have yet.
Then the MDS logs it (`OST ... disagrees with the layout: ...`), lists the OST
with `LIST`, once -- an `ost://` location only, and with TLS only the server
there with that OST's certificate: the MDS opens no local path, nor another
OST, on an OST's word -- and logs the members it holds that the layout does not place on
it -- leftovers of a remove made while it was away, for one -- and the ones the
layout places there that it lacks, up to eight of each. A member created or
removed during the listing is not counted either way: the layout is read before
the listing and after it. Nothing is changed: the layout stays as it is, and so
does the OST. The OST is listed again only once the two digests have changed,
and `OST ... agrees with the layout again` is logged once they agree. All the
members of an OST registered with an MDS are taken to be of its cluster.

Planned for reconfiguration: a reported member whose revision the database does
not know is read and either bound back to a placeholder voter, released when its summary proves
it is not a voter, or kept and reported, as
[Migration](migration.md#idempotency) describes. Only that case changes the
layout; every other disagreement is still only logged.

An OST samples its store when it starts, every `RAWSTOR_MDS_OPTS_INFO_INTERVAL`,
and `RAWSTOR_MDS_OPTS_INFO_REFRESH_DELAY` after it created or removed a member
or a version, so that `rawstor location info` catches up with a create, grow or
remove well before the next regular sample. A further change before the
sample restarts the delay, so a client's burst of them is sampled once, after
the last. The MDS sends both values with every reply to `OST_REGISTER`.

`rawstor location info mds://host:port` sends `LOCATION_INFO` to the MDS and
reads the sums of the latest samples of the OSTs of the topology, available
or not, from its database. They are physical backend counters, without
dividing by mirror width. An OST that has sent no sample contributes zero, and
so does the MDS's own witness. A request never polls an OST.

| Environment variable | Default | Meaning |
|---|---|---|
| `RAWSTOR_MDS_OPTS_HEARTBEAT_INTERVAL` | `10000` | Milliseconds between two registrations of an OST; one that has not registered for three of them is unavailable. Must be positive. |
| `RAWSTOR_MDS_OPTS_INFO_INTERVAL` | `300000` | Milliseconds a sample is good for: an OST samples its store again this long after the last time. Must be positive. |
| `RAWSTOR_MDS_OPTS_INFO_REFRESH_DELAY` | `5000` | Milliseconds after an OST created or removed a member or a version before it samples its store again. `0` samples at once. |

Sampling walks the store (`file://` sums the sizes of its files), which is why
it runs once an interval rather than with every heartbeat. A systemd instance
(`rawstor-mds@<uuid>`) reads overrides from `/etc/rawstor/mds/<uuid>.conf`, and
the MDS logs the effective values at startup.

### Logical objects and physical members

`mds://host:port/UUID` resolves the registered object's placement layout.
`mds://host:port/UUID/OFFSET` selects one logical chunk and resolves its
physical members from that layout. Offsets are hexadecimal byte offsets.
`ost://host:port/UUID/OFFSET` addresses a physical member directly, including
when that member is a witness stored on the MDS server. MDS serves the native
member commands over the same wire protocol; the URI scheme selects the client
backend, not the server process. No witness-detection probe is needed.

Chunk enumeration returns physical targets at their actual backend locations,
using `ost://` for both data members and witnesses served by MDS. Listing an
`mds://` location preserves logical object URIs and emits native witness records
as `ost://` targets. Logical chunk URIs support metadata lookup, member
configuration, register voting and chunk-local I/O; object creation, removal,
version creation and resizing require a whole-object URI.


### Automatic witness placement

Creating or growing an MDS object with an even mirror count adds one witness
per new chunk. Both roles use ordinary weighted HRW placement over eligible
backends. Witness selection reserves enough other DATA domains for the required
width; DATA copies are then placed outside the witness domain. All DATA
members and the witness must occupy distinct domains at the requested level;
insufficient eligible domains fail the operation instead of omitting the vote.
Odd mirror counts do not add a witness. Existing chunk layouts are not rewritten.

DATA placement uses the OSTs, and witness placement the OSTs and the witness
the MDS hosts itself, which takes no data. A physical URI does not select the
role: the MDS witness is an `ost://` location at the MDS endpoint, given with
its failure domain so that placement knows it:

```bash
rawstor-ost ... --id ${OST1} --mds mds://host3:7776 --advertise ost://host1:7777 --domain-path dc1/row1/rack1/host1 file:///srv/ost
rawstor-ost ... --id ${OST2} --mds mds://host3:7776 --advertise ost://host2:7777 --domain-path dc1/row1/rack1/host2 file:///srv/ost
rawstor-mds ... -b 0.0.0.0:7776 --advertise ost://host3:7776 --domain-path dc1/row1/rack1/host3
```

Here `-m 2 --failure-domain server` places two DATA copies and a witness on
host3. The MDS witness is always available, and its capacity is not counted as
storage capacity. Returned physical witness URIs use
`ost://host3:7776/UUID/OFFSET`, including in `rawstor object slots`.

Witness slots are last in each live chunk layout and are created and removed with
their chunk. They take part in configuration barriers and quorum, but receive
no data I/O or CoW versions. Version layouts contain DATA members only. Witnesses
must not turn a failed DATA snapshot into a successful version.

On managed chunks, `--reconstruct` takes witness votes from the OSTs and from
the local witness records, and reserves missing voters without inventing their
ballots. The scan changes no witness record.
