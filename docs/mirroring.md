# Mirroring: Failure Model and Recovery

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is this
document's own numbering (see *Implementation stages*); [MDS design](mds.md)
numbers its stages separately.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Per-copy metadata (`state`, `epoch`, `sync_history`) on `file://` | 1 | ✅ | `src/file_backend.cpp` |
| Per-copy metadata on `lvm://` / `zfs://` (LVM tags, ZFS user properties) | 1 | ✅ | `src/lvm_backend.cpp`, `src/zfs_backend.cpp` |
| `META`, `LEAVE`, `FLUSH` opcodes | 1 | ✅ | `include/rawstor/protocol.h`, `ost/src/client.cpp` |
| Metadata transitions fsynced before the ack | 1 | ✅ | `src/chunk.cpp` |
| `rawstor_target_meta()` / `rawstor_target_sync_prepare()` / `rawstor_target_sync_accept()` | 1 | ✅ | `include/rawstor/target.h` |
| Quorum at open (> N/2), split-brain detection | 2 | ✅ | `src/chunk.cpp` |
| Degraded open, F10 recreate of a missing copy | 2 | ✅ | `src/chunk.cpp` |
| Degrade & continue (F1), write freeze below quorum | 2 | ✅ | `src/chunk.cpp` |
| Read failover and read-repair (F2) | 2 | ✅ | `src/chunk.cpp` |
| Copies keep their own `DIRTY`/`CLEAN`/`LOST`; clean close with `LEAVE`; `rawstor_object_abandon()` | 2 | ✅ | `src/slot.cpp`, `src/blk_backend.cpp`, `src/chunk.cpp` |
| Each copy persists its own `role`; clients reconstruct membership from local records | 2 | ✅ | `src/slot.cpp`, `src/blk_backend.cpp`, `Chunk::RegisterTransport::recover()` |
| A `rawstor-ost` data session opens one copy through a Slot | 2 | ✅ | `ost/src/client.cpp` |
| Online resync with in-memory bitmap, region locks, zero-region `write_zeroes` | 3 | ✅ | `src/chunk.cpp` (`RESYNC_CHUNK`) |
| Reconnect probe and automatic rejoin of STALE mirrors | 3 | ✅ | `src/chunk.cpp` (`_probe_watch()`) |
| Several writable opens in one process (multiqueue) | 3 | ✅ | `src/chunk.cpp` (`MirrorControl`), `tests/test_multiqueue.cpp` |
| Several writer processes (multi-attach) | — | ✅ | [Multi-attach](multiattach.md): stage 1 (protocol, member side) and stage 2 (several processes and machines) |
| `rawstor object chunks` / `rawstor object slots` per-chunk / per-slot state | — | ✅ | `cli/chunks.c`, `cli/slots.c` |
| `rawstor object resolve TARGET --winner=N` | — | ✅ | `cli/resolve.c` |
| Force-open below quorum, read-only (`RAWSTOR_FORCE \| RAWSTOR_READONLY`; `--force` in `rawstor object export` and `rawstor version export`, `--force` with `--readonly` in the vhost and vduse backends) | 2 | ✅ | `src/chunk.cpp` |
| Force-open below quorum for writing (CLI / opts) | — | ❌ | — |
| Heal of copies a vanished writer may have left different (F5) | 3 | ✅ | `src/chunk.cpp` (`_heal_maybe_start()`) |
| Heal of a copy a vanished writer left `LOST` while other writers go on: `HEALING` and protected copy, one copy at a time | 3 | ✅ | `src/chunk.cpp` (`_lost_watch()`) |
| Persistent write-intent bitmap (resumable resync, cheaper heal) | 4 | ❌ | — |
| OST start identity in `META`: the heal never takes an OST-restarted copy as its reference ([known limitation](#known-limitation-the-degrade-barrier-window)) | 4 | ❌ | — |
| Metadata-only witness on MDS, OST or local backend | 4 | ✅ | [Witness](mds.md#witness), `src/chunk.cpp` |
| Stored checksums / scrub | 4 | ❌ | — |
| Fastest-mirror read selection | 4 | ❌ | — |
| Member role `HEALING`: a copy that stays in the set while it is healed | 5 | ✅ | [HEALING role](#the-healing-role) |
| Resync and heal pacing: a byte rate for the copy, one limiter for the process | 6 | ✅ | `src/rate_pacer.hpp`, `src/chunk.cpp` (`_resync_run()`), [Resync rate](#copy-rate) |
| Adaptive pacing: the rate follows the foreground I/O between a floor and a ceiling | 7 | ❌ | [Planned](#planned-a-resync-rate-that-follows-the-foreground-io) |

## Overview

A comma-separated target list (see [Concepts](concepts.md)) makes the client keep N identical copies of a chunk on different backends -- each copy is a **slot**, addressed by one URI in the list. A plain (non-`mds://`) target is the degenerate single-chunk case: the whole object it addresses **is** that one chunk, so everything below applies to it directly; an `mds://` object's own chunks (`docs/mds.md`) each get this same treatment independently, possibly with different widths. This document defines the failure model for N-way mirroring: what can fail, how the client reacts, and how byte-for-byte identity of the copies is restored afterwards. Erasure coding is out of scope.

Status: stages 1-3, 5 and 6 are implemented (per-copy metadata, quorum open, degrade & continue, read failover/repair, clean close, online resync with automatic rejoin through a periodic reconnect probe) for all backends, including `lvm://`/`zfs://` (native ZFS user properties / LVM tags — see below). Not yet implemented: a persistent write-intent bitmap (a crashed resync restarts from scratch and an unclean shutdown costs a full heal), an OST start identity so the heal can tell an OST restart from a client crash (until then it may overwrite the one copy that kept acknowledged writes, see *Known limitation*), stored checksums/scrub. Witness members and their degraded-open voting rules are implemented; several writer processes coordinate through the configuration register ([Multi-attach](multiattach.md)).

Error codes: open without quorum (including the case where every mirror is unreachable, F3) fails with `-ENOTCONN`; split brain (or no trusted member) fails with `-ENOTRECOVERABLE`; a write that loses its write quorum, or every member, on an already-open chunk fails with `-EIO`.

---

## Model and assumptions

- **Several writer processes.** By default, an object may be open for writing by several client processes at once (e.g. both ends of a live migration, a mover beside the VM's own `rawstor-vhost`); their control transitions are agreed through the configuration register ([Multi-attach](multiattach.md)). Callers coordinate access to shared data. A single-chunk OST target can instead request `RAWSTOR_EXCLUSIVE_WRITER`, which refuses competing writers and requires intersecting data-session grants ([Exclusive writer](multiattach.md#exclusive-writer-for-an-append-allocator)). Inside one process the object may be open for writing several times -- every virtqueue of a multiqueue `rawstor-vhost`/`rawstor-vduse` device opens it on its own thread -- and those ordinary opens act as one writer (*Writers*).
- **Overlapping writes in flight at once** (two writes to the same blocks, the second issued before the first completed, through one open or several) leave those blocks unspecified, and the copies may differ there: each copy applies them in its own order. A guest never relies on that (page-cache writeback never has two writes of one page in flight); it is the same contract a single disk gives racing O_DIRECT writes.
- **Client-side replication.** The client fans out writes to all mirrors; OSTs do not know about each other and never talk to each other.
- **Identity** means: after recovery completes, all IN-SYNC copies are byte-for-byte equal. Writes that were never acknowledged to the caller may land on any subset of copies or none (RAID1 write-hole semantics — the application must not rely on them).
- **Write acknowledgement** to the caller requires completion on **all IN-SYNC mirrors** (latency = slowest mirror).

---

## Per-copy metadata

Each backend stores, next to the chunk's data, a metadata record (an extension of the current `.spec`, which today holds only `size`). The on-disk format is versioned.

| Field | Type | Meaning |
|-------|------|---------|
| `size` | uint64 | Logical chunk size (as today) |
| `state` | enum | `CLEAN` \| `DIRTY` \| `LOST`: the copy's own, kept by the copy (*DIRTY, CLEAN and LOST*) |
| `epoch` | uint64 | Monotonic counter; bumped on every change of mirror-set health/membership |
| `sync_history[5]` | uint64[] | Sync ids, newest first, DRBD-generation-UUID style: entry 0 is the `sync_id` of the current sync set, a random id regenerated only when the set's membership changes (see *When `sync_id` changes*); the others are its ancestors |
| `role` | RawstorObjectMemberRole | This copy's role at its recorded epoch, in-sync \| syncing \| healing \| excluded \| unknown |
| `resync_owner` | uint64 | Writer and run owning the resync or heal, zero when idle |
| `promised`, `accepted` | ballot | Durable promises and accepted configuration ballot |

`STALE` is not stored — it is derived by comparing copies. The epoch,
`sync_history` and `resync_owner` are the shared
configuration fields recorded by the copy. `role` is local to that
copy. Metadata and register requests contain `config.role`.
The client's internal `MirrorConfig`, defined in `src/chunk.cpp`,
contains a `RawstorObjectConfig` and a
`std::vector<RawstorObjectMemberRole>` for roles.

A copy's `state`, kept by the copy itself (the diagram is the table of
`sync_state_transitions` in `src/slot.cpp`):

```mermaid
stateDiagram-v2
    direction LR
    [*] --> CLEAN : created
    CLEAN --> DIRTY : first write (copy, fsync before the write)
    DIRTY --> CLEAN : last writer's LEAVE (copy, fsync)
    DIRTY --> LOST : a writer that wrote left without LEAVE
    LOST --> CLEAN : cleared once the copies are made equal (heal, resync), or explicitly (rawstor object resolve)
    LOST --> DIRTY : cleared while a session is open for writing
```

The writer keeps per-member state in `rawstd::Fsm<MemberState>` in
`src/chunk.cpp`, using the transitions below. Proposals represent `STALE`
and `LEAVING` members as excluded. An unreachable member retains its
preceding record until it returns.

```mermaid
stateDiagram-v2
    direction TB
    [*] --> IN_SYNC : open: reachable, matching configuration and in-sync role
    [*] --> STALE : open: unreachable, older epoch or ancestor sync_id
    IN_SYNC --> LEAVING : write/session failure (F1, F6): serves no I/O, exclusion not yet recorded
    LEAVING --> LEAVING : another failure while the exclusion is being recorded
    LEAVING --> STALE : exclusion recorded on the survivors
    STALE --> SYNCING : rejoin, resync starts (F7): role syncing (fsync)
    SYNCING --> IN_SYNC : resync done, set's new sync_id, role in-sync
    SYNCING --> LEAVING : the final record failed, or the copy failed again
    SYNCING --> STALE : resync aborted
    note right of STALE
        derived, never stored:
        an ancestor sync_id,
        excluded from I/O
    end note
```

A crash mid-resync leaves the copy's record syncing (F8); the next open
derives its member state from the records again, as at any open.

### States and roles

A copy's record says two independent things about it:

| | `state` | role |
|---|---|---|
| About | The copy's own data, as its writers left it | The writer's decision about the copy |
| Values | `CLEAN`, `DIRTY`, `LOST` | in-sync, syncing, healing, excluded (unknown: none recorded) |
| Written by | The copy itself, from the sessions it serves | The writer, through the register |
| Where | This copy's record only | This copy's `role`; full vector in client proposals |

They cannot be one field because they are written by different parties at
different places. A copy is excluded precisely when it cannot be reached,
so the reachable members advance to an epoch that excludes it. Its
record keeps the preceding epoch and role until it can be reached again.
`LOST` is set by the copy when a session drops, which the writer may
never learn of. Any pairing occurs:

| | in-sync | syncing | healing | excluded |
|---|---|---|---|---|
| `CLEAN` | closed cleanly | resync onto an idle copy | repair of an idle copy | went offline while idle |
| `DIRTY` | open, being written | resync with writes duplicated onto it | repair while receiving every client write | failed mid-write |
| `LOST` | a writer vanished: copies may differ in its unacknowledged writes | resync onto a copy a writer left `LOST` | repair has not completed yet | a writer vanished, then the copy was excluded |

The client keeps member order in its internal role vector. Each
`SYNC_ACCEPT` carries `config.role` with the common fields and ballots. A role change requires a higher epoch. An unreachable member
keeps its previous record. A syncing copy is untrusted at open and needs
resync (F8). A healing copy retains its vote but cannot serve reads or
source a copy until its repair completes. Internally it uses the IN_SYNC
member state for write fan-out and quorum, with the HEALING role retained
in the configuration.

### DIRTY, CLEAN and LOST

Data I/O changes the copy's `state` from the sessions it serves. Nothing
else writes it, except that accepting a configuration which ends the copy's
resync or a heal ends its `LOST` ([Clearing
`LOST`](multiattach.md#clearing-lost)). A witness has no copy and no writer
session: its `state` stays as created.

- **`DIRTY`**: before the first write into a `CLEAN` copy the copy marks
  itself `DIRTY` (fsync), under its record lock. Later writes see a cached
  flag and skip it.
- **`LEAVE`** is a session's clean departure: the writer has flushed and
  wants the copy to count it gone. `rawstor-ost` closes the session's
  object cleanly on `LEAVE`; a client's own direct open does the same at
  `rawstor_object_close()`.
- **`CLEAN`**: when the last session open for writing leaves cleanly, the
  copy marks itself `CLEAN` (fsync). Sessions are counted under the record
  lock, and a session joins before its first write, so the mark never
  races a write. `META` reports the count (`writers`).
- **`LOST`**: a session that wrote and goes without `LEAVE` -- its
  connection dropped, the client called `rawstor_object_abandon()`, or the
  chunk's close found its writes might not all have landed -- leaves a
  `DIRTY` copy `LOST`: the copies may differ in that writer's
  unacknowledged regions. `LOST` sticks: a later clean departure does not
  clear it, and neither does a new configuration. Only the end of a resync
  or of the heal that makes the copies equal (F5) does, as a rule on the
  configuration the copy accepts, and `rawstor object resolve`, for copies made
  consistent by hand.
- A copy found `DIRTY` by the first session to open it for writing in a
  process, with no writer of that process to account for the mark, is
  marked `LOST` before the session joins: whoever marked it is gone without
  a word -- its server was restarted, or its host went down -- and the
  copy may lack writes it acknowledged. Opening it read-only, or while a
  session of the process writes it, changes nothing. A backend that
  forwards its state to a server (`ost://`) leaves this to the server,
  whose own `Slot` opens the copy the same way.
- A session that never wrote leaves the state as it is, cleanly or not.
- A client that replaces a broken connection (a short write, a reset) opens
  the new one before closing the old, under the same session id (one per
  opened object, so per queue in `rawstor-vhost`)
  (`SET_OBJECT`, `docs/protocol.md`). An exclusive writer uses one ID
  across explicitly joined queues. Its reconnect must resume the same
  [grant](multiattach.md#reconnecting-a-writer). The new connection takes over the
  old one's writes: the client replays every write it has not seen
  acknowledged, so the copy is not `LOST`. A connection the server finds
  gone before its replacement has opened (it ended it itself, on a stream
  out of step after a short write) keeps the copy `DIRTY` for two seconds,
  the time the replacement is waited for; the copy is `LOST` only when none
  has opened by then, or at once if the server is stopping. A chunk that
  reconnects a member it had lost (the reconnect probe, or a resync another
  writer started) opens the new connection under the session of the one it
  replaces, which is closed once its operations have finished.

A copy marks itself `CLEAN` when its own last session leaves cleanly, so a
failed `LEAVE` on one member leaves that copy not `CLEAN`, and an open heals
it from a `CLEAN` one.

The chunk's `close()` sends `LEAVE` to every in-sync member only when its
flush succeeded, none of its writes failed outright and every exclusion is
recorded; otherwise it closes without one, and the members it wrote go
`LOST`. An open reads `LOST` as `DIRTY` and heals the copies (F5).

The state, the session count and the record lock live in the process that
opens the copy (`Slot::CopyState`, shared by all its sessions to that copy):
a copy is a member of whichever process stores it.

Witnesses have no data snapshots. Removing a snapshot from a witness Slot
succeeds without changing its live metadata record. Target dispatches snapshot removal
to every member; the Slot handles metadata-only members locally.

### Versions and the write barrier

A version of a mirrored object is taken on the IN-SYNC data copies only
([docs/mds.md](mds.md#versions-stage-2)). While it is taken, each of those
copies holds its new writes at its OST (`FREEZE`/`THAW`, [the write
barrier](mds.md#the-write-barrier)). Which copies are IN-SYNC is read under
that barrier. A version of a degraded mirror named by its locations is missing
on the others, so while they are half or more of the locations it opens only
with `RAWSTOR_FORCE`; an `mds` object lists the holders only.

The barrier is not a copy state. It is held in the memory of the OST process
serving the copy, shared by all its sessions, and appears in no record: the
copy stays `DIRTY` or `CLEAN` by the rules above, and a restarted OST holds
nothing (a lease that ran out is the same thing). It is also not the *freeze writes* of F1 and the quorum rule: that one
stops a chunk whose survivors are too few, and fails the writes; the barrier
only delays them.

For the writer a held copy is a slow mirror. A write is acknowledged once every
IN-SYNC copy has completed it, so its latency becomes the length of the hold
(at most the lease, 30 s plus 2 s per chunk of the object, 10 min at the
most), and nothing fails or is excluded: no copy goes `STALE` for being held,
as only an error from the connection layer does (F1). A hold of 7 s with the
default socket timeouts of 5 s is tested; a longer one is not.

Creating a mirrored chunk records the same initial configuration on every
member: epoch 1, a new sync ID, all roles IN_SYNC, and state CLEAN. Members
are recorded in location order, so an optional last witness becomes a voter
only after all data copies have that configuration. Creation rolls back on
failure. A single-member target records epoch 1, its own IN_SYNC role and CLEAN state.

### One copy per server

To its clients a `rawstor-ost` is one copy of the chunk, whatever it
stores it on: the client counts it as one member, with one position in
`roles`, and never sees what is beneath.

A server accepts exactly one backend location and operates on it through
`Slot`. Its location's record is the copy's record: `LEAVE`,
`META` and the register requests act on that member. A list of locations
is rejected at startup with `EINVAL`; the client-side `Chunk` coordinates
mirroring across servers.

At the API level (`include/rawstor/target.h`), `rawstor_target_chunks()` returns
chunk targets, including their explicit hexadecimal offsets.
`rawstor_target_meta()` reads every member's metadata from the addressed chunk
URI; unavailable members are reported as `UNREACHABLE`.
`rawstor_target_sync_prepare()` and `rawstor_target_sync_accept()` send the
register's requests to the selected `member_index` of that same chunk. No
operation takes a separate offset. Enumerate an MDS object's chunks before
operating on individual members; `rawstor_target_slots()` gives the physical
member URIs of a chunk. Deciding a configuration by hand is an
operator recovery tool and can desynchronize copies if used incorrectly.

### Comparison rules (at open)

| Observation | Verdict |
|-------------|---------|
| Matching epoch, sync ID, history and owner; own roles in-sync; all `CLEAN` | Eligible copies are identical |
| Older epoch or mismatching common configuration fields | Copy is stale and requires resync |
| `sync_id` of copy A appears in history of copy B | A is an ancestor → A is stale, resync A ← B |
| Different `sync_id`s, neither is an ancestor of the other, and more than half of all members share one `sync_id` at an epoch strictly above every other copy | The others fell behind further than the history reaches: they are stale, resync from the majority |
| Different `sync_id`s, neither is an ancestor of the other, no such majority | **Split brain** — automatic resync forbidden. Unreachable through automatic paths thanks to quorum rules (below); kept as defense in depth |
| Own role syncing | Copy is untrusted (interrupted resync) — always stale |

How the lineage decides it: copy B's `sync_id` is in copy A's history, so
B is an ancestor (stale, resynced from A); copies A and C forked after
`s2`, so neither is an ancestor of the other — split brain.

```mermaid
flowchart TB
    s1(["sync_id s1"]) --> s2(["sync_id s2"])
    s2 --> s3(["sync_id s3"])
    s2 --> s4(["sync_id s4"])
    A["copy A<br/>sync_id s3, history s2, s1"] -.-> s3
    B["copy B<br/>sync_id s2"] -.-> s2
    C["copy C<br/>sync_id s4, history s2, s1"] -.-> s4

    classDef ok fill:#d4f7d4,stroke:#2e8b57
    classDef stale fill:#fff4cc,stroke:#b8860b
    classDef bad fill:#ffd6d6,stroke:#b22222
    class A ok
    class B stale
    class C bad
```

### STALE copies

A copy is **STALE** when it lacks acknowledged writes the rest of the sync
set has: its content can't be trusted for reads and must be resynced
before it counts as a full copy again. Nothing on the copy says so — its
own record may well read `CLEAN` (a copy can't know locally what it missed
while offline) — so staleness is always a verdict about a copy relative
to the others, reached one of two ways:

- **At open**, by the comparison rules above: an ancestor `sync_id`, a
  syncing role, or a blank `sync_id` 0 next to an established sync set.
- **At runtime**, when a write or the session to a member fails (F1, F6):
  the survivors move to a new `sync_id` behind a barrier, and the failed
  member — still on the old one — is marked STALE in memory.

A STALE copy is excluded from reads and writes. Once it is reachable again
(the reconnect probe, or the next open), an online resync copies the
authoritative data onto it (role syncing), and on completion it joins the
sync set as IN-SYNC, under the new `sync_id` its joining gives the set.

### When `sync_id` changes

A `sync_id` names a membership: the set of IN-SYNC copies holding every
acknowledged write. It is regenerated (with `epoch`+1, the old one pushed
to history) exactly when that membership changes, in either direction:

- **A copy leaves the set at runtime**: a member degraded by a
  write/session/read-repair failure (F1, F2, F6) — behind the degrade
  barrier if the chunk is `DIRTY`, otherwise by the dirty gate before the
  first write.
- **A copy is left out at open without its own record proving it
  stale**: an unreachable one (F4 — its record may well carry the current
  `sync_id`, nothing tells otherwise) or one excluded by size alone with
  the current `sync_id` (F11). The new `sync_id` is recorded by the dirty
  gate, before the first write is acknowledged.
- **A copy rejoins** (F7): once its resync is done, the IN-SYNC copies move
  to a new `sync_id` first, then the rejoining member adopts it. Interrupted
  in between, the member is still syncing on its old record. A record
  naming the old membership must never match the new composition; this
  applies to DATA and WITNESS alike.

Everything else keeps the identity:

- **Reopening with the same membership**, stale copies included: a copy
  on an ancestor `sync_id`, a blank one (`sync_id` 0), or one marked
  syncing is already excluded by its own record, so a session that
  starts and ends without it — e.g. it stays unreachable to the probe, or
  its resync is interrupted again — writes the same `sync_id`/`epoch`.
- **Mark `DIRTY`, clean close**: only `state` changes.

Two more cases write a new `sync_id`: a legacy set (every copy on
`sync_id` 0) gets its first one at the first write, and `rawstor object resolve`
(F9) gives its winners a new dominant one.

The open path cannot tell an unreachable copy excluded in an earlier
session from one that just went down, so every session that starts with a
copy unreachable moves to a new `sync_id` once it writes. This is
conservative: the identity only churns while the copy stays down.

### Durability rule

Metadata transitions (marking `DIRTY`, epoch/`sync_id` bump, resync completion) are performed on the backend **with fsync**, and **before** any dependent operation is acknowledged to the caller. These transitions are rare, so this is cheap. Data writes are *not* fsynced per-request; the resulting exposure is covered by rule F6 below.

---

## Quorum: excluding split brain by construction

The same rules apply to DATA and WITNESS members. N is the total number of members.

Key invariant: **every acknowledged write exists on a set of copies that intersects any future auto-start set.** Therefore the newest `sync_id` is always visible at auto-start, and two disjoint write histories cannot be created through automatic paths.

- **Auto-start (open) requires strictly more than N/2 reachable mirrors** (N=2 → both). Within the reachable majority, the copy with the newest `sync_id` is authoritative (majority intersection guarantees it is present); stale copies get an online resync.
- **Below quorum: manual approval only.** A read-only open needs the same quorum as a writable one; only `RAWSTOR_FORCE | RAWSTOR_READONLY` opens below it, reading from the reachable members as they are (no state recorded, no read-repair or resync). `RAWSTOR_FORCE` alone does not open a writable object without quorum; a force-open for writing is not implemented. There is deliberately no "clean exception": `CLEAN` only means "I was closed correctly" — a copy cannot know locally that it did not miss anything while offline. Alternating offline periods of `CLEAN` copies would produce split brain.
- **Runtime (chunk already open):** continue while more than N/2 members remain IN_SYNC; at or below N/2, writes freeze with EIO. Two data copies without a witness therefore require both copies throughout the writable session. A frozen exclusive writer needs a fresh acquisition and cursor recovery. For ordinary writers, the reconnect probe compares the returned members anew, and writes resume once a write quorum is IN_SYNC again (*Recovery from a lost quorum*).
- **What counts toward a quorum.** Opening counts reachable, existing members, including nonempty stale ones: every acknowledged write set was a majority, so any reachable majority intersects it. The history comparison identifies the newest generation and requires an authoritative data source. Unreachable members and blank records do not count. Runtime writes count only IN_SYNC members with the recorded configuration; stale or syncing members cannot vote until their rejoin completes.
- **Recovery from a lost quorum.** A frozen chunk can record nothing, so what the process holds about the members may match no record of theirs: a decision cut short left a newer epoch on a minority, which then refuses reads with `ESTALE`, or every member was lost at once. The reconnect probe therefore reconnects all members and compares them as at open (*Comparison rules*), with the same quorum requirement. Writes stay frozen while a resync still has to restore the write quorum, and a write in flight across the comparison fails with `EIO`, unless a member refused it for an old epoch: it is then repeated in full on the current set. The comparison does not heal copies while another open of the object holds a writable session: copies may then differ in the regions of writes that failed. A set none of whose answering copies carries a `sync_id` stays frozen until reopened: a copy made anew could not be told from one with data.
- **`sync_id_history` stays as defense in depth**: it catches consequences of a wrong manual force-open, an OST restored from backup, or bugs.
- **Limit of the epoch rule.** When the histories do not join up (a member fell behind more than `RAWSTOR_OBJECT_SYNC_HISTORY - 1` sync sets), the comparison trusts the epoch: a majority sharing one `sync_id` at a strictly higher epoch than every other copy wins. Epochs of one lineage are ordered, but nothing on disk ties two lineages together, so restoring several members from backups can make a majority of an older timeline outrank a newer fork, which is then resynced over. Restoring members from backups is an operator action outside the automatic paths; restore at most a minority of the members, or all of them from the same point.
- **Witness members.** An explicitly declared metadata-only member can
  participate in the same synchronous membership barriers and quorum,
  only for an even number of data copies. With N data copies and one witness,
  both writable open and runtime writes require a majority of N+1 members:
  N/2 matching data copies plus witness, or N/2+1 data copies alone. A failed
  witness update excludes its vote; writes below quorum freeze. See
  [Witness](mds.md#witness). Reads and data writes use only DATA members. All members use the same rejoin transitions; a witness needs no data copy during resync.

The open decision, put together:

```mermaid
flowchart TB
    Open(["open(target)"]) --> Meta["read metadata of every copy"]
    Meta --> Q{"reachable > N/2?"}
    Q -- no --> NoQ["refused, ENOTCONN<br/>(force-open: manual only)"]
    Q -- yes --> Cmp{"compare sync_id<br/>of reachable copies"}
    Cmp -- "all equal" --> Same["identical: open"]
    Cmp -- "one is an ancestor<br/>of another" --> Anc["newest wins,<br/>ancestors are STALE:<br/>open + online resync"]
    Cmp -- "neither in the<br/>other's history" --> SB["split brain,<br/>ENOTRECOVERABLE<br/>(rawstor object resolve)"]
    Same --> Mark["on the first write: mark every<br/>copy DIRTY (fsync) before its ack"]
    Anc --> Mark
```

---

## Write lifecycle (all mirrors healthy)

1. **Open:** read metadata of all copies, verify identity. The copies stay as they are (`CLEAN` after a clean close) -- opening alone, or a read-only session, never marks them.
2. **First write** of the process (or read-repair): each IN-SYNC copy marks itself `DIRTY` (fsync) before the write reaches it. A membership change not yet recorded (a copy unreachable at open, or degraded while still `CLEAN`) gets a new `sync_id` from the client's dirty gate before the write is sent — stale copies already on an ancestor `sync_id` don't (*When `sync_id` changes*). Later writes, through any open of the process, skip the gate.
3. **Write:** fan out to all IN-SYNC mirrors, acknowledge when all complete.
4. **Clean close:** flush data, then `LEAVE` from every open of the process on its own sessions to the IN-SYNC copies; each copy marks itself `CLEAN` (fsync) once no session open for writing is left.

The same with a mirror failing mid-write (F1, N = 2):

```mermaid
sequenceDiagram
    autonumber
    participant App as caller
    participant C as client (chunk)
    participant A as mirror A
    participant B as mirror B
    C->>A: META
    C->>B: META
    Note over C: same sync_id: identical
    App->>C: write
    par fan out
        C->>A: WRITE
        Note over A: first write: DIRTY (fsync)
    and
        C->>B: WRITE
        Note over B: first write: DIRTY (fsync)
    end
    A-->>C: ok
    B--xC: error (F1)
    Note over C: one of two members remains: no majority
    C-->>App: EIO, writes frozen
    Note over B,C: writes resume once quorum is restored
```

---

## Writers

Every writable open of a chunk gets its own `Chunk` -- its own sessions to
the copies, on the caller's own thread and `rawio` queue -- but the opens of
one process are one writer: they share one control state per chunk,
`MirrorControl`, found in a process-wide registry by object id and chunk
offset. It is the only place the chunk's state lives: the sync set
(`epoch`/`sync_id`/history/size), `DIRTY`, the frozen flag, every member's
state and record, the exclusions not yet recorded with a new `sync_id`,
and the running resync. A `Chunk` keeps only its sessions and whether each
one works. READONLY, bound-version and single-member chunks have a control
state of their own. A process opens a chunk on one member list: an open
naming other locations while the chunk is open fails with `-EINVAL`.

- **Transitions happen once, for every open.** Open, the dirty barrier, the
  degrade barrier, the rejoin and the `LEAVE` at close run under the
  chunk's transition lock. The first open reconciles the copies' records
  (*Comparison rules*); a later one takes the state as it is, since the
  records may be mid-transition. Whichever open passes the dirty gate
  first, the others find it passed. A member one open excludes is excluded for
  all of them, and a member the process counts in-sync but a later open
  cannot reach is excluded before that open returns.
- **The transition lock never blocks a thread.** It is held across metadata
  round trips (fsync on the copies), so a waiter only suspends the
  operation that needs it: it parks on a wakeup of its own (a pipe polled
  on its own queue) that the holder signals on release, and its queue
  keeps serving everything else meanwhile.
- **No lock on the hot path.** A read or write learns the member states,
  `DIRTY` and the frozen flag from atomic loads. A mutex is taken only by
  writes while a resync runs (*Online resync algorithm*, step 4).
- **A member being excluded (`LEAVING`)** serves no I/O from the moment it
  fails. A write that skipped it, through any open, is acknowledged only
  once its exclusion is recorded on the survivors (F1).
- **All member counts use the same majority rule**, including two data copies without a witness.

---

## Failure cases

| # | Case | Detection | Reaction | Identity recovery |
|---|------|-----------|----------|-------------------|
| F1 | Write failure on one mirror M (network / EIO / timeout, per-connection retries exhausted) | error from the connection layer | If survivors > N/2: **suspend acks** → on survivors: `epoch`+1, new `sync_id`, old one pushed to history, fsync → mark M STALE in memory, exclude from I/O → resume acks. If survivors ≤ N/2 — **freeze writes** (see quorum). Log + degradation event | Online resync when M returns (F7) |
| F2 | Read failure / transport hash mismatch on a mirror | error / EPROTO in the read path | Retry the read from another IN-SYNC mirror, return the data. **Read-repair**: rewrite the region on the failing mirror; if the repair write fails → degrade as in F1 | Pointwise via read-repair; on degradation — F7 |
| F3 | All mirrors failed | all connections dead | At open: refused with `ENOTCONN` (degenerate case of F4's below-quorum refusal). On an already-open chunk: a write every in-sync member failed (each after its retry budget) returns `EIO`; the members leave the set and the chunk freezes without contacting them again, so later writes and flushes, those of `close()` included, fail with `EIO` at once. `close()` also stops retrying the background work it ends (heal and lease checks, read-repair), except a resync it is committing | — (no copy available) |
| F4 | OST unreachable at open | connect failure | Reachable > N/2 → degraded open on the majority (it is guaranteed to contain the newest `sync_id`); on survivors `epoch`+1 / new `sync_id` **before the first write ack**. Reachable ≤ N/2 (N=2 with one down falls here) → **auto-start refused**, manual force-open only (not yet implemented) | F7 when it returns |
| F5 | Client crash with writes in flight | at next open: all copies `DIRTY` or `LOST` with the same `sync_id` (`LOST` when the client reached them through `rawstor-ost`, which saw its sessions drop without `LEAVE`) | All copies are "valid" (they diverge only in unacknowledged regions) and stay in the set, voting and taking every write: writes go on at once. Reference: the first `CLEAN` copy, else the first copy in the target list (it may be the copy that lost acknowledged writes in the degrade-barrier window, see *Known limitation*); reads are served from it until the heal is done | Heal: a background sweep overwrites every other not-`CLEAN` data copy with the reference's content, one copy at a time, region by region, mutually exclusive with client writes (a full copy -- the main argument for a persistent bitmap in v2). Each repaired copy clears its own `LOST` after flush and a `HEALING` → `IN_SYNC` decision at a higher epoch; the reference is repaired last if it remains `LOST`. An interrupted heal retains its role until recovery restarts it. Not run while another session is open for writing on any copy |
| F6 | OST crash/restart → acknowledged writes lost from page cache (data is not fsynced) | **not detectable from metadata** (the copy looks up to date) | **A failure of a mirror while the chunk is open `DIRTY` is retried like any other: the session is replaced and the request repeated, for the whole retry budget (`io_attempts`, with backoff, which ends as soon as a mirror that could not be reconnected to is back); only when that is exhausted is the mirror STALE (run the F1 procedure).** A write waits for every in-sync mirror, so a dead one holds writes up for that long (about 38 s by default) before it leaves the set; a live one that merely dropped a connection (a short send, a reset) stays. A copy a restarted OST left `DIRTY` is marked `LOST` by the first writer to open it afterwards, which the replacement session does, and the writers' [heal of a `LOST` copy](#runtime-heal-of-a-lost-copy) repairs it under `HEALING` while retaining its vote; until then reads avoid it unless it is all there is: a member whose session was replaced while the chunk is `DIRTY` has its copy's state read again before it is read from, and is not read while another member can be | Full resync (F7) overwrites whatever was lost |
| F7 | A stale mirror returns (rejoin) | reconnect probe + `sync_id`/`epoch` comparison: ancestor → stale | Record the copy's role as syncing (fsync), start an **online resync** (algorithm below) without stopping client I/O | On completion: the IN-SYNC copies move to a new `sync_id`/`epoch` (fsync), then the copy adopts it, state `DIRTY` if the chunk is (fsync) → mirror is IN-SYNC, reads allowed |
| F8 | Client/OST crash during resync | the copy is left with role syncing / an old `sync_id` | Copy is untrusted | Resync from scratch (v1; resumable with the persistent bitmap in v2) |
| F9 | Split brain (disjoint write histories) | different `sync_id`s, neither in the other's history, and no majority at a strictly higher epoch | **Excluded in automatic paths by the quorum rules.** Can only arise from a wrong manual force-open, an OST restored from backup, or a bug → then: open refused with a clear error, no automatic winner | Operator: `rawstor object resolve TARGET --winner=N` (`rawstor object slots`' own `slot` index) → winner gets a new `sync_id`, the loser gets a full resync |
| F10 | Chunk copy missing on one OST (disk lost, OST reprovisioned) | ENOENT when opening the copy (a `file://` location whose directory is gone altogether is unreachable instead, ENOTCONN -- e.g. an unmounted disk) | At open, recreate that copy blank (ALLOCATE, sized off a surviving copy's own META) and treat it as stale. Only when the surviving copies alone are a majority (> N/2): a blank copy never counts toward the quorum, or a survivor that fell behind could be opened as authoritative. So N=2 with one copy missing is not healed automatically: the open fails the quorum check, and the operator recreates it (`rawstor object create` on its location) and records the chosen winner with `rawstor object resolve` before reopening. Every copy missing is never recreated (nothing vouches the chunk held no data) and the open fails ENOENT. Not on a read-only open or a version | Full online resync for DATA; metadata rejoin with no data copy for WITNESS (F7) |
| F11 | Copy size mismatch (mixed file/blkdev backends round up to extent/volblocksize — see `src/blk_backend.hpp`) | logical spec comparison at open | If reachable metadata disagrees on logical size, width or chunk size, the same strict majority must agree on both spec and configuration. Other shapes are stale and cannot vote, serve I/O or rejoin until their spec matches. Without an agreeing majority, open fails before any replacement is allocated. Physical allocation does not determine the logical size and is not checked at open; short DATA reads fail with EIO | — |
| F12 | Silent on-disk corruption (bit rot) | the transport hash does **not** catch it (the server hashes already-rotten data). `zfs://` catches it by itself; `file://` has nothing | v1: documented limitation; a scrub tool (chunk-wise comparison of copies) detects divergence under `CLEAN` metadata but cannot tell which copy is right | v1: operator decision. Long term (v3): stored per-chunk checksums |

---

## Online resync algorithm (client-driven, in-memory bitmap)

Requirements: no downtime, and regions already rewritten by the client onto all mirrors must not be copied again.

1. A bitmap lives in client memory; resync granularity ~1 MiB (a 1 TiB chunk → 128 KiB of bitmap) -- an unrelated, smaller-grained meaning of "chunk" than the mirrored entity this whole document is about (`RESYNC_CHUNK` in code). Initially all bits are set = "needs copy" (v1 is always a full resync).
2. Client I/O continues throughout: reads are served **only from IN-SYNC mirrors**; **writes go both to IN-SYNC mirrors and to the SYNCING copy**. A write that fully covers a chunk clears its bit (that region is already identical). A partially covered chunk keeps its bit.
3. A sweeper walks the bitmap: for each set bit it reads the chunk from a source mirror, writes it to the SYNCING copy, clears the bit. A chunk that reads back all zeros (typically never written) goes out as `write_zeroes` with unmap instead -- no payload on the wire, and the SYNCING copy stays sparse. [A rate](#copy-rate) (option) protects foreground I/O.
4. **Ordering hazard, sweeper × client write to the same chunk:** a per-chunk lock in the writer process's memory, shared by all its opens — a client write to a chunk currently being copied waits for the chunk copy to finish (or vice versa). Otherwise the sweeper could overwrite a fresh client write with stale source data.
5. Bitmap empty → under the transition lock, the IN-SYNC copies move to a new `sync_id`/`epoch` (fsync), and the SYNCING copy's metadata is set to it (fsync) → the mirror is IN-SYNC (*When `sync_id` changes*). Client writes go on meanwhile, duplicated onto the copy; one that fails on it after its metadata is set excludes it again (F1) before that write is acknowledged.

One resync runs per chunk at a time, for every open of the process at once.
The open that starts it owns the sweep and the commit; every other one
duplicates its writes onto the SYNCING copy too, opening a session to it if
it has none (an open that cannot reach the copy aborts the resync). Writes
an open started before it joined the resync were not duplicated: the sweep
starts only once every open joined and those writes settled.

```mermaid
sequenceDiagram
    autonumber
    participant App as caller
    participant C as client (bitmap, region locks)
    participant Src as IN-SYNC mirror
    participant Dst as SYNCING copy
    Note over C: every bit set: whole chunk to copy
    loop sweeper, for each set bit
        C->>C: lock region
        C->>Src: READ region
        C->>Dst: WRITE region
        C->>C: clear bit, unlock
    end
    App->>C: write covering a whole region
    C->>C: wait for that region's lock
    par
        C->>Src: WRITE
    and
        C->>Dst: WRITE
    end
    C->>C: clear its bit (already identical)
    Note over C: bitmap empty
    C->>Src: epoch+1, new sync_id, old one to history (fsync)
    C->>Dst: metadata = that new sync_id / epoch (fsync)
    Note over Dst: IN-SYNC, serves reads
```

If the client or the target OST crashes mid-resync, the copy's role remains syncing and the resync restarts from scratch (F8). Closing the open that owns the resync aborts it the same way once it has waited for it in vain ([below](#closing-while-a-copy-runs)), unless the copy's metadata is already being set: `close()` then waits for the rejoin to finish. A persistent write-intent bitmap (v2) makes it resumable and shrinks the F5 full resync to recently-touched regions.

### Closing while a copy runs

Nothing of an interrupted resync or heal is carried over, so a writer whose
sessions are shorter than the copy would never bring the member back. A clean
`close()` of the open that owns the copy therefore waits for it, at most
`RAWSTOR_OPTS_MIRROR_RESYNC_CLOSE_WAIT` (`mirror_resync_close_wait` in
`RawstorOpts`, 10 s; `0` in the environment does not wait). It ends the copy at
once when the rest of it does not fit that time. The chunks of an object close
together, so the limit is not paid once for each.

- **Under a resync rate** the copies of a process share it. Each closing one
  takes the bytes it has left out of what the rate sends before its deadline,
  and gives them back as it copies them;
  one that finds no room is ended at once, and the rate goes to those that
  fit. So a close brings back as many members as the limit allows, not none of
  them for copying all at once.
- **Without a rate** the time the rest takes is told from the speed seen since
  the wait began, once that is 200 ms old. A copy that makes no progress at all
  is waited for the whole time.

A single copy that takes longer than the limit still starts anew at every open.

### Copy rate

The sweeper (`_resync_run()`) copies as fast as the source and the member
allow, unless `RAWSTOR_OPTS_COPY_RATE` (`copy_rate` in
`RawstorOpts`) is set: the most bytes per second the copy sends, as a size
(`K`, `M`, `G` suffixes, up to 4G-1); `0`, the default, is no limit. The same
loop runs the resync of a returning member and the heal of F5, so one rate
covers both, and the fill of a member a migration adds. The versions copied to
it are paced by the same pacer ([Rate of a copy](#rate-of-a-copy)).

- **Pacing by deadline, not a bucket.** A region is at most `RESYNC_CHUNK`,
  so the limiter (`RatePacer`, shared with the other copies the process
  paces: [Rate of a copy](#rate-of-a-copy)) keeps one deadline, when the
  regions asked for so far are paid for, and the turns still waited for. The
  sweeper asks for a region with `acquire()` before it copies it: the call
  takes the stretch `len / rate` from the later of the deadline and now, and
  waits on the sweeper's own queue (`queue.timeout()`, as the retry backoff
  does) until the stretch begins. A region that fits the rate goes at once,
  so the first one never waits; a wait cancelled before its turn gives the
  turn back, so a resync that ends does not slow the others; the time a copy
  takes counts, and an idle time is not saved up, so there is no burst after
  it. A mutex covers the deadline and the turns; no thread waits on it.
- **One limiter for the process.** Several chunks resync at once (a vhost with
  many objects, a drain); a limit per sweeper would send as many times the
  rate as there are sweepers. The sweepers that run together share one
  pacer, made with the rate the option has when the first of them starts and
  gone with the last.
- **The pause comes with no region claimed**, before the claim: a region
  claimed is a region client writes park on (step 4). It is raced against the
  resync ending (`rawstd::any()`, the pause on one side and a wait on the
  resync's condition on the other), and the loser is cancelled with
  `Task::cancel()`, so close and the abort of the resync, which come from
  other threads, end it at once however long it is. A cancellation that
  arrives after its target has already woken is dropped, so the side that
  waits on the condition also ends by itself: the pause sets a flag under the
  control's mutex and wakes the condition when it is over. Without a rate
  there is no pause and no race.
- **A zero region counts** by its length, like any other: it costs the source
  a read.
- **A slow copy runs into the record of a syncing member**: it keeps the
  ranges client writes covered, at most 65,536 disjoint ones
  ([Executor](migration.md#executor)), and a write that needs another is
  refused and the member excluded. With a low rate and random writes that
  happens sooner, and the resync starts over.

### Rate of a copy

`RatePacer` (`src/rate_pacer.hpp`) is not specific to a resync: it paces any
copy that moves data in blocks to a byte rate, given to its constructor. Each
kind of copy has a rate of its own, so a slow export does not slow a resync:

| Copy | Option | Pacer |
|---|---|---|
| Between the members of a chunk: resync, heal, fill, versions | `RAWSTOR_OPTS_COPY_RATE` | one for all of them running in the process, `shared_copy_pacer()` |
| `rawstor_target_export()` | `RAWSTOR_OPTS_EXPORT_RATE` | one for each export, `src/image.cpp` |

A copier calls `acquire(queue, bytes)` before it moves a block and moves it
when the call returns; the call is a task that can be cancelled.

### Planned: a resync rate that follows the foreground I/O

The sweeper's rate is fixed: too low while the writers are idle, too high
while they are busy. It would move between a floor and the rate above.

The floor is `copy_rate_min`, the ceiling is `copy_rate`:

- **The floor is what makes the resync end.** Under a constant load a controller
  with no floor would never finish, and the copy stays without a redundant
  member for as long as it runs.
- **AIMD**: the rate grows by a fixed step while the foreground latency stays
  at or under `mirror_resync_latency_target`, and halves once it is over.
- **The signals**: an exponentially weighted latency of the writes of a
  `Slot` (measured in the slot, which has nothing of the kind today), and how
  long writes park on the region the sweeper holds (`_resync_enter()`), which
  is the harm the sweeper does itself. An idle client (no request for about
  100 ms) takes the ceiling at once.
- **What it does not see**: other writers of the same object and other clients
  of the same OST show up only as latency, so the target is on the latency
  the writer observes, not on its own request count.

### Known limitation: the degrade-barrier window

Without per-write fsync there is an irreducible window between an
acknowledged write and the durable exclusion of a failed member (one metadata
round trip): if an OST crash (losing acknowledged writes from page cache)
is followed by a client crash *before* the F1/F6 barrier lands, the next
open sees all copies `DIRTY` in the same sync set (F5) and the
reference may be the member that lost data. Closing this window
requires synchronous durable data writes; it is accepted for now and
bounded by the barrier latency.

The F5 heal turns that window from an ambiguity into a loss. When no copy
is `CLEAN` -- which is every restart after a crash -- the first copy is the
reference and the heal overwrites the others with it. If the reference is
the one that lost acknowledged writes, the heal destroys the only copy that
still held them. Metadata cannot tell this case from an ordinary client
crash: both leave the copies `DIRTY` or `LOST` in one sync set. Refusing
to heal when no copy is `CLEAN` would stop the heal in the one case it
exists for, so it runs, and this stays an accepted risk until the
following is done. An OST restart does leave the copies it held `LOST`
(*DIRTY, CLEAN and LOST*), but a client crash does as well, so the reference
cannot tell them apart.

Planned (stage 4, *OST start identity*): every OST reports a start
identity in `META`, a value fixed for one run of the server, and a copy
records the identity of the run that marked it `DIRTY`. At open, a copy
whose OST has been restarted since that mark is the suspect: it may have
lost acknowledged writes from the page cache, so it is never the heal's
reference, and when every copy is suspect the heal does not run and the
operator resolves the chunk (`rawstor object resolve`). A backend that reports
no identity is never suspect. This needs a new `META` field and a field in the copy's
record, so it is a wire and format change.

### Two data copies and a witness

Two data copies without a witness freeze writes when either member fails.
Adding a witness provides three votes, so a data copy and the witness can
continue together. The witness records membership and generation but holds
no data: acknowledged degraded writes still have only one data copy until
the failed DATA member returns and resyncs. A third DATA copy provides both
a vote and another copy of the contents.

---

## Runtime heal of a LOST copy

A vanished writer leaves the copies it wrote `LOST`. Their unacknowledged
writes may differ. The reconnect probe checks the copies every
`mirror_probe_interval` and repairs them one at a time. The reference is
the first copy that is not `LOST`; when all are, the first is used and is
healed last from a repaired copy.

### The `HEALING` role

Both the heal at open (F5) and the runtime heal use `HEALING`. Before the
sweep, a register decision changes the selected copy's own role from
`IN_SYNC` to `HEALING`, raises the epoch and names the owner and run in
`resync_owner`. Membership and `sync_id` stay unchanged.

A `HEALING` copy stays in the write quorum. Every writer sends its ordinary
writes to it and waits for them before acknowledging. Reads and resync
source selection avoid it. The member records client-written ranges,
including writes from other processes, exactly as for `SYNCING`. The sweep
uses `RESYNC` writes that leave those ranges untouched.

After the sweep the owner flushes the data and decides `HEALING` →
`IN_SYNC` at a higher epoch, releasing ownership. Only that copy clears
`LOST`; another copy's recovery never clears its mark. Healing does not
cost a vote, so two data copies can heal while writes continue.

Writers adopt the role and owner at their next `-ESTALE`. The owner renews
the register during the copy. If its ballot stops moving for a whole
`mirror_resync_lease`, another writer restarts the heal with a new owner
and epoch. The new run resets the target's record of client writes and
copies from the beginning. An owner that closes before its heal is over, having
[waited for it](#closing-while-a-copy-runs), gives
it up: the copy stays `HEALING` with no owner, and the next open, or a writer
that goes on, restarts the heal without waiting out the lease. An interrupted
`HEALING` copy remains in the quorum but cannot serve reads or act as a
source. If prepare cannot
reconstruct a complete configuration from matching local records, recovery
excludes both `SYNCING` and `HEALING` copies at a higher epoch and starts a
fresh resync.

## Protocol and code changes

- **`include/rawstor/protocol.h`** — new opcodes:
  - `META` — read full per-copy metadata (size + width/chunk_size/member_role + state/epoch/sync_id/history); the one metadata round trip every backend answers, `rawstor_target_spec()` included (replaces the separate, cheaper `SPEC` opcode -- size only, no mirror-consistency-state lookup -- added in 0.2.3 and retired here: no backend ever answered it with more than a partial `RawstorObjectSpec` anyway);
  - `SYNC_PREPARE` / `SYNC_ACCEPT` — the requests of the chunk's configuration register ([multi-attach](multiattach.md#the-register-caspaxos)), fsynced on the server;
  - `LEAVE` — a session's clean departure; the copy marks itself `CLEAN` once no session open for writing is left;
  - `FLUSH` — fdatasync of object data; needed for clean close and so that `rawstor-vhost`/QEMU can forward guest flushes.
  - An old server receiving an unknown opcode must answer `-ENOSYS`. There is no wire version field — acceptable before 1.0.
- **`src/file_backend.cpp`** — versioned `.spec` format; fsync of metadata.
- **`src/lvm_backend.cpp`/`src/zfs_backend.cpp`** — a raw block device has no `.spec` file and a reserved header/footer region is incompatible with objects already created (data occupies the device from byte 0). Logical size and copy metadata use each backend's own native, transactional storage: a ZFS user property (`rawstor:meta`, set/read via `zfs set`/`zfs get`) or an LVM tag (`rawstor.meta=...`, via `lvchange --addtag`/`--deltag` and `lvs -o lv_tags`), encoded as a compact colon-separated hex string (`meta_encode()`/`meta_decode()` in `src/blk_backend.{hpp,cpp}`). The logical size is persisted at creation and is independent of physical allocation; witnesses retain it too. Both mechanisms share the device/dataset's own failure domain and are set in the same command as creation, so there is never a window where the volume exists without one. A volume with no recorded value (created before this existed, or by something else) is **not** trusted as legacy-CLEAN the way an old `.spec` record is — it fails `meta()`, which the caller already treats as case F10 (untrusted member, needs a resync).
- **`ost/session.cpp`** — handlers for the new opcodes.
- **`src/chunk.cpp`** — per-mirror state machine (IN-SYNC/LEAVING/STALE/SYNCING per member, represented by a client-side role vector, in the chunk's `MirrorControl` shared by the opens of one process, *Writers*), quorum checks at open, degraded open, the degradation procedure (F1: suspend acks → bump survivors' metadata → resume), read failover + read-repair, the resync engine (bitmap + sweeper + per-chunk locks), reconnect probes for STALE mirrors. Cross-mirror coordination lives in `Chunk`. `Slot` serializes each copy's register and state transitions, fences reads and writes by epoch, tracks resync writes, and handles retry/reopen.
- **`cli/`** — `rawstor object chunks` prints one row per chunk and `rawstor object slots` one row per chunk member (`offset`, `slot`).
  `rawstor object resolve TARGET --winner=N[,N...]` declares the selected members
  authoritative: a whole-object target resolves every chunk; a physical chunk
  URI resolves only that chunk. The winners receive the same new dominant
  `sync_id` through `rawstor_target_sync_accept()` under a ballot above every
  one the members hold (a winner that was `LOST` is cleared the way the end of
  a heal clears it); other members are excluded until the next open
  resynchronizes them.

### Implementation stages

1. Metadata + new opcodes + the fsync protocol for metadata.
2. Quorum rules at open + degrade & continue / write freeze + read failover and read-repair.
3. Online resync.
4. Witness members are implemented; v2+ work includes persistent write-intent bitmap, OST start identity, stored checksums / scrub, fastest-mirror read selection.
5. The member role `HEALING` ([Implemented](#the-healing-role)).
6. A byte rate for the copy of resync and heal ([Resync rate](#copy-rate)).
7. A copy rate that follows the foreground I/O, between a floor and the rate of stage 6 ([Planned](#planned-a-resync-rate-that-follows-the-foreground-io)).

### Local membership records

Each member persists its own `role` with the configuration epoch and
register ballots. A role change requires a higher epoch. After prepare,
the client reconstructs the role vector from local records matching the
selected accepted ballot and configuration. The ballot is selected among the
voters: a value only other members took was never decided. Missing or older records become excluded in a higher epoch,
except one case: when the members that recorded the selected configuration,
together with every member not heard from, are no quorum, it was never decided
(a writer died after its first accept). A member in-sync under an earlier configuration of the same sync set
then keeps its role: exclusion moves the set to a new `sync_id` before a write
is acknowledged without the member, so it holds every acknowledged write. The
open applies the same rule. Where the members out of reach would make a quorum
with those that recorded it, the configuration may have been decided, and the
open waits for them. An incomplete
configuration releases the resync owner and excludes syncing and healing copies, so
recovery starts a new resync. Where that would leave no quorum, which nothing
could accept, the copies of the same sync set that took the configuration or the
one before it stay instead, in-sync or `HEALING` with no owner: a member is
excluded with a new `sync_id`, so they hold every acknowledged write. This is
what a writer meets in the middle of
another writer's round. A configuration that excludes a copy whose own record
still names its sync set starts a new `sync_id`, as any other exclusion does,
and a client that has the chunk open writes on under that one. Full role vectors are internal client-side values. Each SYNC_ACCEPT
contains the receiving member's role.

A quorum is a majority of the voters of the membership the members record
([Migration](migration.md#membership-and-local-slot-records)): a plain target
has no membership and every member votes. A member the record does not name as
a voter, such as one being added, is served and resynced like any other and is
never counted; while a change is joint a decision needs a majority of the old
voters and of the new ones. Each member keeps its own `member` bits when it
accepts a decision, so the voters are read from the members' own records.

The local `HEALING` role distinguishes a repair within the set from a
`SYNCING` copy rejoining it. Either completion clears LOST only on the repaired copy.
