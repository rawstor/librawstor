# Multi-attach: several writers of one mirrored object

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is this
document's own numbering (see *Implementation stages*);
[Mirroring](mirroring.md) and [MDS design](mds.md) number their stages
separately.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Writable opens of one process share the chunk's state; transitions once per process | 1 | ✅ | [Mirroring](mirroring.md#writers), `src/chunk.cpp` (`MirrorControl`) |
| Acceptor rules (`rawstd::caspaxos::Acceptor<V>::prepare()` / `accept()`) | 1 | ✅ | `librawstd/include/rawstd/caspaxos.hpp`, [CASPaxos](caspaxos.md) |
| A copy's record carries the register: `promised`, `accepted`, and `resync_owner` in the configuration | 1 | ✅ | `src/blk_backend.cpp` (`meta_encode()`) |
| `SYNC_PREPARE` / `SYNC_ACCEPT` on every member, reply carries the actual record | 1 | ✅ | `src/slot.cpp`, `ost/src/client.cpp` (`_sync`), `rawstor_target_sync_prepare()` / `_accept()` |
| Each member persists only its own role; prepare reconstructs the role vector | 2 | ✅ | `role`, `Chunk::RegisterTransport::recover()` |
| Role and user data changes require a higher epoch | 2 | ✅ | `Slot::_sync_accept()`, `ObjectStore::sync_accept()`, `Chunk::_decide()` |
| Local `HEALING` role preserves the quorum during repair and clears only its own `LOST` on completion | 2 | ✅ | `RawstorObjectConfig.role`, `src/slot.cpp` (`clears_lost()`) |
| One record lock and one writer count per copy in a process (`Slot::CopyState`) | 1 | ✅ | `src/slot.cpp` |
| Copies keep their own `DIRTY` / `CLEAN`; `LOST`; `LEAVE`; `rawstor_object_abandon()` | 1 | ✅ | [Mirroring](mirroring.md#dirty-clean-and-lost) |
| Live writer count in `META` | 1 | ✅ | `RawstorObjectMeta.writers` |
| A `rawstor-ost` data session opens one copy through a Slot | 1 | ✅ | [Mirroring](mirroring.md#one-copy-per-server) |
| The request carries the receiver's own role | 1 | ✅ | [Mirroring](mirroring.md#states-and-roles), `config.role` in `SYNC_ACCEPT` |
| `epoch` on I/O frames, `-ESTALE` below the copy's epoch, drain writes on raise | 1 | ✅ | `src/slot.cpp` (`Admission`) |
| `RESYNC` flag on writes; client-write record of a syncing or healing copy | 1 | ✅ | `src/slot.cpp` (`Resync`) |
| `Proposer<V>`: a change as a coroutine over a pluggable transport | 2 | ✅ | `librawstd/include/rawstd/caspaxos.hpp`, [CASPaxos](caspaxos.md#api) |
| Every transition of the client through the register: dirty gate, exclusion, resync start and rejoin, end of a heal | 2 | ✅ | `src/chunk.cpp` (`Chunk::_decide()`, `_record()`) |
| The client stamps reads and writes with its chunk configuration epoch | 1 | ✅ | ordinary Chunk operations supply the current epoch |
| Adoption of the register value on `-ESTALE` from another writer process | 2 | ✅ | `src/chunk.cpp` (`Chunk::_adopt()`, `_adopt_locked()`, `_fan_out_write()`) |
| `LOST` at open and at runtime: repair within the set | 2 | ✅ | `HEALING` retains the vote and receives every write; protected copy and completion clear only the repaired copy's `LOST` (`src/chunk.cpp`, `_lost_watch()`, `_heal_finish()`) |
| Resync across processes (`resync_owner`, sweep with `RESYNC`, lease of a silent owner) | 2 | ✅ | `src/chunk.cpp` (`_resync_run()`, `_resync_renew()`, `_lease_watch()`, `_resync_release()`) |
| `LOST` cleared by a rule on the accepted value | 2 | ✅ | [Clearing `LOST`](#clearing-lost), `src/slot.cpp` (`clears_lost()`) |
| `SET_CONFIG` and `rawstor_target_set_member_config()` removed; `rawstor object resolve` decides through the register | 2 | ✅ | `cli/resolve.c` |
| Application user data in the register's value: `rawstor_object_user_data()` / `_cas()` | 2 | ✅ | [User data](#user-data), `src/chunk.cpp` (`Chunk::_user_data_change()`) |
| The client keeps the register value once per chunk, not per member | 2 | ✅ | `MirrorControl` (the decided configuration and the `Proposer`), [The register](#the-register-caspaxos) |
| OST serves one backend Slot; mirroring is coordinated by the client | 1 | ✅ | [Mirroring](mirroring.md#one-copy-per-server) |
| Witness participation in the configuration register for N = 2 | Before 2 | ✅ | `SYNC_PREPARE` / `SYNC_ACCEPT` on OST, file, LVM, ZFS and MDS (SQLite) witnesses; [MDS design](mds.md#witness) |

Stage 1 introduced the public ABI, wire layouts and data-member behavior
needed by multi-attach while the client still operates as one writer
process. Witness support, a prerequisite, is implemented. Stage 2 integrates
clients on different processes and machines with the configuration register,
including the witness vote for two data copies: every transition goes
through it, another writer's decision is adopted, and a resync runs across
processes. There is no single-acceptor exception to the register quorum.

## Overview

A **writer** is a process with the object open for writing: one VM's
`rawstor-vhost`/`rawstor-vduse`, both ends of a live migration for a
moment, every node of a cluster filesystem on a shared disk.

**Stage 1** makes the threads of one process one writer: every virtqueue
of a multiqueue device opens the object on its own thread, and those opens
share one control state per chunk, so they never race each other's
metadata updates on the members ([Mirroring](mirroring.md#writers)). It
also makes every change to the wire protocol, the stored record and the
member's behavior that several writer processes need, so that stage 2 is a
client-side change only: servers are upgraded first. With stage 1 the
client still runs as the one writer process of a chunk: it makes its
transitions through the register, never meeting another proposer, and
stamps its reads and writes with the current chunk configuration epoch.

**Stage 2** lets several processes write. There is no primary: no member,
server or client is the place every write goes through (unlike Ceph's
primary OSD). Data fans out from each writer straight to the members, as
with one writer. Only the rare **control transitions** -- membership
changes, resync -- are agreed on, through a register the members
themselves hold. `DIRTY` and `CLEAN` are no transition at all: each copy
keeps them by itself, from the sessions it serves.

```mermaid
flowchart LR
    subgraph W ["writers"]
        direction TB
        X["writer X<br/>(VM on host 1)"]
        Y["writer Y<br/>(VM on host 2)"]
    end
    subgraph M ["members of one chunk"]
        direction TB
        A[("A<br/>data · record")]
        B[("B<br/>data · record")]
        C[("C<br/>data · record")]
    end
    X -- "WRITE (epoch)" --> A & B & C
    Y -- "WRITE (epoch)" --> A & B & C
    X -. "SYNC_PREPARE / SYNC_ACCEPT<br/>(rare)" .-> M
    Y -. "SYNC_PREPARE / SYNC_ACCEPT<br/>(rare)" .-> M
```

---

## Requirements

| # | Requirement | What breaks without it | Mechanism | Stage |
|---|---|---|---|---|
| A1 | One sync set at a time: a transition is decided once, and every writer builds on the decided configuration | Two writers each write their own new `sync_id`; the copies end up on sibling sync sets, and the next open refuses with `ENOTRECOVERABLE` (split brain) | The register | members 1, writers 2 |
| A2 | `CLEAN` only once every writer left cleanly; a writer that vanished while writing is never hidden | A writer that crashed while others went on left copies that differ in its unacknowledged regions; a `CLEAN` mark hides that from the next open (no F5 resync) | Copies' own `DIRTY`/`CLEAN`, the writer count, `LEAVE`, `LOST` | 1 |
| A3 | No write is acknowledged against a configuration that misses a member it should reach | A writer that did not see a resync start never duplicates onto the syncing member, which then rejoins without that write | `epoch` on write frames, `-ESTALE` | members 1, writers 2 |
| A4 | A rejoining member gets every writer's writes, and the sweep never overwrites one of them | Silent corruption on the rejoined copy | A3, plus the `RESYNC` flag and the copy's record of client writes | members 1, writers 2 |

A copy checks the epoch when it admits a read. On `-ESTALE` the client
stops the read instead of trying another replica under the same configuration.
An isolated copy that has yet to learn of its exclusion can still serve stale
data to a reader that also missed the change.

Overlapping writes in flight at once (two writes to the same blocks, the
second issued before the first completed, from one writer or several)
leave those blocks unspecified, as in
[Mirroring](mirroring.md#model-and-assumptions). So does a write that
failed: its blocks may hold the new data on some copies and the old on
others until they are written again or resynced.

---

## The member

Each copy of a chunk is a **member**: a `file://`, `lvm://` or `zfs://`
location holding the data and, next to it, the record
([Mirroring](mirroring.md#per-copy-metadata)). Writers reach it directly
(a local location) or through the `rawstor-ost` serving it, which is one
copy to its clients whatever it stores the chunk on
([Mirroring](mirroring.md#one-copy-per-server)).

Every `Slot` serving the same location, object id and chunk offset in one
process shares one `Slot::CopyState`, including metadata-only Slots and
Slots using remote backends. The same coordination runs in the client and
in the `rawstor-ost` serving the copy. It holds what the member knows in
memory:

| Field | Meaning |
|---|---|
| record lock | Serializes every change of the record (`SYNC_PREPARE`, `SYNC_ACCEPT`, the copy's own `DIRTY`/`CLEAN`/`LOST`): read, decide, write back with fsync as one step |
| `writers` | Sessions open for writing on the copy right now; reported in `META` |
| `epoch`, admitted writes | Fencing, *Epoch on I/O* |
| written ranges | While the copy's role is syncing or healing, *Resync across processes* |

All of it is lost with the process. That is deliberate: what a crashed
`rawstor-ost` leaves behind is the record alone, and the record is enough
(*Failure scenarios*). The record itself cannot live in memory: an
acceptor must not forget its promises, `sync_history` is how
a copy is told stale across restarts, and `DIRTY`/`LOST` exist to outlive
a crash.

The client keeps a `RawstorObjectConfig` and a
`std::vector<RawstorObjectMemberRole>` together in its internal
`MirrorConfig`, defined in `src/chunk.cpp`.
For each SYNC_ACCEPT, it sets `RawstorObjectConfig.role` to the
receiver's role. `Target` uses `member_index` only to select the destination.
The wire request carries that copy's role and the common fields. An OST
applies the request to its sole local copy.

## The register (CASPaxos)

The chunk's configuration is a single-value register replicated over its
members with CASPaxos ([CASPaxos](caspaxos.md)). A plain compare-and-swap
on each member is not enough: two writers can each win on a different
minority with the same new version and different content, and no later
reader could tell which one a majority holds.

Every copy's record keeps, next to its own `state`:

| Field | Meaning |
|---|---|
| `promised` | Highest ballot this member promised |
| `accepted` | Ballot under which the value below was accepted |
| value: `epoch` | Configuration epoch; a role or user data change requires a higher epoch |
| value: `sync_history[5]` | Sync-set identity and lineage; membership changes advance both the sync ID and epoch |
| `role` | This member's role at its recorded epoch, persisted independently of other members' roles |
| value: `resync_owner` | The resync or heal owner, 0 when none: the proposer running it (high 48 bits) and the number of the run (low 16 bits), which is new with every recovery run |

`RawstorObjectConfig` carries common fields and the receiver's role.
The complete role vector is internal to the client. Metadata replies
report the common fields and `config.role`. The ballots are
`RawstorObjectMeta.promised` and `accepted`.

A **ballot** is `(counter, proposer)`, compared lexicographically, so two
attempts never share one. The proposer is a random nonzero 64-bit value a
writer draws once per process; nothing else identifies a writer. A member
refuses a request (`-EINVAL`) whose counter, or whose `next`, is more than
2^28 above the highest counter it holds: a proposer raises its counter by
one per attempt from the counters the members report, so a legitimate ballot
is only as far ahead as a member is behind its peers, while a larger step
could only exhaust the counter space and leave every proposer without a
ballot above the member's promise.

Two requests, each persisted with fsync before the reply:

- **`SYNC_PREPARE(ballot)`**: the member promises if `ballot` is above both
  `promised` and `accepted`.
- **`SYNC_ACCEPT(ballot, value, next)`**: the member accepts if `ballot` is
  not below `promised` and above `accepted`, setting
  `promised = max(ballot, next)`, `accepted = ballot`. The proposed epoch
  must be at least the recorded epoch, and a change of the receiver's role
  or of the user data requires a strictly higher epoch.

**Every reply carries the member's actual record** -- `promised`,
`accepted`, the value, the live writer count -- whether the request
succeeded or not. A writer changing the configuration:

1. Sends `SYNC_PREPARE` with a ballot above any it has seen, to every
   reachable member, and waits for promises from a majority.
2. Selects the common fields with the highest `accepted` ballot and
   reconstructs roles from matching local records. A member that answered
   and records itself in-sync on the same sync set, at an epoch no older
   than that value's, stays in the set: an exclusion always starts a new
   one. So does one that records itself in-sync on the set following that
   one, if this process holds it for a member of the value's set: the new
   set was not decided. The same holds, while the value read is undecided,
   for one on a set another writer started from the same one: neither
   was decided. Any other missing or older accepted record becomes
   excluded. An
   incomplete reconstruction advances the epoch above every member it
   keeps, releases the recovery owner and excludes syncing and healing copies, so
   their resync restarts. The writer applies its change to this configuration. The change
   is a function of that value: "exclude member 2", "member 1 → syncing,
   owner w". **If the actual value already has the change -- another
   writer made it -- there is nothing to do**, and the writer adopts that
   value instead.
3. Sends `SYNC_ACCEPT` with the new value; decided once a majority accepted.

A rejection carries the higher `promised` it saw: the writer retries from
step 1 with a higher counter, after a random wait under a ceiling that
doubles with each rejection (4 ms up to 256 ms), so competing proposers stop
meeting. The writer that decided a chunk's last
transition passes its next ballot as `next` and sends its next
`SYNC_ACCEPT` without `SYNC_PREPARE`: the common case is one record write
per member ([CASPaxos](caspaxos.md#one-round-changes)).

```mermaid
sequenceDiagram
    autonumber
    participant X as writer X
    participant A as member A
    participant B as member B
    participant C as member C
    Note over X: B failed a write: exclude B
    X->>A: SYNC_PREPARE (4, X)
    X->>C: SYNC_PREPARE (4, X)
    A-->>X: promised · record (epoch 7)
    C-->>X: promised · record (epoch 7)
    Note over X: value = exclude B from epoch 7's value → epoch 8
    X->>A: SYNC_ACCEPT (4, X) · epoch 8 · next (5, X)
    X->>C: SYNC_ACCEPT (4, X) · epoch 8 · next (5, X)
    A-->>X: accepted
    C-->>X: accepted
    Note over X: decided: B excluded, acks resume
```

Every member that takes part persists the common configuration fields,
its ballots and its own `role`. The client keeps the reconstructed
role vector in `MirrorControl` and the proposer's cached value. The generic
proposer invokes `RegisterTransport::recover()` after prepare. A one-round
change uses the full value already cached by that proposer.

A decision needs a majority of all the members, but only the members that
take part in the new configuration are asked: the in-sync members, and a
member whose role the decision changes to or from syncing. An excluded
member is not asked and keeps the record it has, so its older `sync_id` and
ballots are how a later open knows it for stale. A member that fails the
request is excluded by the next decision. The writers of one process make
their decisions one at a time under the chunk's transition lock.

A resync is a sequence of decisions: its start names the member syncing
and the writer its owner and moves the epoch; the rejoin names it in-sync
again with a new `sync_id`. The member takes the rejoin decision after the
in-sync members and the writer have moved to its epoch (the writer teaches
it the decided value under the decision's own ballot), so the writes the
writer duplicates onto the member are never stamped below it. A chunk
without a majority among its in-sync members lets the member take part in
the decision itself; no write goes on then.

`rawstor-ost` applies both requests to the copy it is, on its one
location; multiple locations are rejected at startup
([Mirroring](mirroring.md#one-copy-per-server)).

### Clearing `LOST`

A copy goes `LOST` when a session that wrote it vanished
([Mirroring](mirroring.md#dirty-clean-and-lost)). Accepting a value ends
that state, after the copy is made durable, when the copies are equal again:

- its own role turns from `SYNCING` to `IN_SYNC`: a resync finished;
- its own role turns from `HEALING` to `IN_SYNC`: a repair within the set
  finished. The role was recorded before copying began, and completion
  raises the epoch. Other members keep their own LOST marks.

The copy is then `CLEAN` when no session writes it and `DIRTY` otherwise.
Nothing else clears it: a value that changes only the set, an exclusion
included, leaves `LOST` where it is.

A witness holds no copy and no writer session: its state stays as it was
created.

### `rawstor object resolve`

`rawstor object resolve` decides a configuration by hand: it chooses a ballot above
every one the chunk's members report and has every reachable member promise
it with `SYNC_PREPARE`, so that no writer can decide under a lower ballot
while the members are changed one at a time. A member that refuses has a
writer running: nothing has been changed, and the resolve is to be repeated.
It then sends `SYNC_ACCEPT` of the resolved configuration to every reachable
member -- the winners in-sync, everyone else excluded -- and, for a winner
that was `LOST`, the two decisions that end a heal (*Clearing `LOST`*). The
resolve replaces whatever was decided before it: it does not adopt the value
the members hold.

The value carries no `state` of the copy itself: `DIRTY`, `CLEAN` and
`LOST` stay the copy's own ([Mirroring](mirroring.md#states-and-roles)).

### User data

The value also carries `user_data`: `RAWSTOR_OBJECT_USER_DATA_SIZE` (256) opaque
bytes of the application, zero until first set. They are part of the decided
value, so they are replicated on every member of the chunk with the roles and
the sync set, and are read and changed under the register's rules. An object
has one set of them: the object-level calls take no offset, and the first
chunk's register decides them, as `rawstor_target_meta()` and the register's
requests of a whole-object target address the first chunk too. The other
chunks carry a copy (see *Holding the value*).

- `rawstor_object_user_data()` reads them through the register, so the
  answer is what a majority of the members decided, not what this process saw
  last. It answers with the `epoch` the value was decided at.
- `rawstor_object_user_data_cas()` sets `desired` if the register holds
  `expected`, as one change of the register (`Chunk::_user_data_change()`): the
  change is a function of the value the register has decided, so a value
  another writer decided is answered, not overwritten, and the answer is the
  value held after the call. A register that holds `desired` already counts
  as set, so the call can be repeated. Both need a writable open.
- A change moves the `epoch`; the sync set and the roles stay. Setting the
  value held moves nothing, but still goes through the register.
- The other transitions keep the bytes: they are copied from the decided value
  into every configuration a transition builds, and `rawstor object resolve` keeps
  those of the first winner.
- A member that does not take the decision is excluded like one that fails a
  write.

#### Holding the value

A write refused for another writer's `epoch` does not stop a writer by itself:
the Chunk takes that writer's decision over and repeats the write
([Epoch on writes](#epoch-on-writes)). What stops a writer is the value it
holds. A process that set the user data -- a `cas` that left the register
holding `desired` -- holds `desired`. When it takes a decision over and finds
the register holding another value, it has lost what it set: every write of
the process (`WRITE`, `WRITE_ZEROES`, `DISCARD` and `FLUSH`) fails with
`-ESTALE`, and goes on failing until the process holds a value again, by a
`cas` expecting the one it found. A process that never set the user data is
not held to any and takes every decision over as before.

What a process holds is the object's, shared by all of its chunks and writable
handles: once a chunk it set the value on shows another one -- a read of the
value through the first chunk, say -- the writes to every chunk are refused. A
chunk it has not set it on, one a resize added say, has no epoch of its to
compare with, but a value another writer has set there is one it lost: the
writes are refused then too. Until one is set there, the chunk takes nothing
from it.

While a swap of the process is under way, a chunk it holds may already show the
value the swap is setting: put there by the swap itself, or by another writer
that set the same value first. Writes wait until the swap ends, which tells the
two apart.

The epoch is a chunk's own, so a writer learns of a new value from a chunk once
that chunk's register has moved to it, and not before. For an object of several
chunks, `rawstor_object_user_data_cas()` therefore decides the value on the
register of every chunk, and returns when they all have. The writer that
decided the value starts writing after that, so a writer that held the
previous value is refused on every chunk from then on; a write of it that
reached a chunk before, preceded the new holder's.

It is one decision over all the registers, not one chunk after another: a
swap that set chunk after chunk would let two proposers racing each other
leave each chunk with whichever wrote last, and a writer that stalled between
two chunks would overwrite the new holder's value on the rest when it woke up.
The swap (`MultiChunkObject::_user_data_swap()`) takes the transition lock of
every chunk, in ascending order so that two swaps never wait for each other,
and goes in two phases:

1. *Prepare* on every register (`Proposer::prepare()`): each member promises a
   ballot, and the replies hold the value each register has decided. The first
   chunk's value decides: the swap goes on if it is `expected`, or `desired`
   already (the swap is being repeated); otherwise it ends there, answering
   with that value, and nothing is set.
2. *Accept* `desired` under the ballots it prepared (`Proposer::accept()`),
   without preparing again: on the first chunk, and once that one has taken it,
   on the others. A swap another one has overtaken is refused by the first
   chunk before it sets anything elsewhere. A register that refuses has
   promised a higher ballot meanwhile: another proposer is at work, nothing
   is decided on it, and the swap starts over from the values that proposer
   left.

A proposer that stalls between the phases cannot overwrite anything when it
wakes up. Every ballot it holds was prepared before its accept on the first
chunk, so a swap decided after that accept has promised higher ballots on the
others, or is refused there and prepares again. A proposer that stops in the
middle of the second phase leaves the first chunk, and maybe others, with the
value; whoever swaps next sees it in the replies of the first phase and
finishes the job, and the call can be repeated with the same arguments. A
holder of the previous value whose swap ends like that no longer holds it.

Confirming a value (`expected` equal to `desired`) is a swap like another unless
this process holds the value on every chunk already -- it set it there, and
has not found it replaced since. Then nothing is to be decided on the other
chunks, and only the first chunk's register is asked, which is what keeps a
renewal cheap; and if it holds another value by now, the answer says so and
the process is refused from there on. A process that confirms a value it never
set, a holder of an earlier incarnation's say, is made the holder on every
chunk by that swap: held on the first chunk alone, it would not be stopped on
the others when the value is replaced. A value names its holder: two processes
that set the same value are not told apart by the register, and neither
fences the other.

The swap costs two phases of the register on every chunk when the value changes
or this process does not hold it yet, the chunks going in parallel in each
phase but for the first chunk's accept, and one decision on the first chunk
when a holder confirms it. An object of a single chunk has one register to
decide on.

There are two ways to read the bytes, with different guarantees. The call
above is the register's own read, made through an object opened for writing.
`rawstor_target_meta()` returns each member's own record -- its replica, with
the ballots, per member and without opening the object -- which can lag
behind the decided value on a member that missed a decision. It is how a
reader that cannot open the object for writing sees the bytes.

## Epoch on I/O

`READ`, `WRITE`, `WRITE_ZEROES`, `DISCARD` and `FLUSH` carry the `epoch` of the
configuration the client uses (`FLUSH` in Basic's `val`). A copy whose
accepted `epoch` is higher refuses the request with `-ESTALE`. A copy that
has a record (every copy of a target created through `Target::create`, one
member included) refuses a request stamped `0` as well, a `FLUSH` included; `0`
is admitted only by a copy with no record. Ordinary Chunk operations supply
their current configuration epoch, and so does a flush a process makes on a
copy for itself (it stamps the epoch the record holds); OST passes the remote
client's epoch directly to its Slot, including zero.

Scalar, vectored and resync reads use the same check. Read-only sessions
share the live copy's epoch. A frozen version uses its own recorded epoch.
Reads do not join the write barrier, so raising the epoch does not wait for
reads already in flight.

`rawstor-ost` admits every request of a session on the `Slot::CopyState` of
the copy it is. The member learns its epoch from the record when a
session opens the copy, and raises it whenever a record with
a higher epoch is about to be persisted (an accepted `SYNC_ACCEPT`). Raising refuses the older epoch at once and **waits for
every write admitted under it to complete** before the record is
written, so nothing stamped with the old configuration lands once the
new one is recorded. The writes to a copy that has no record yet, which
carry epoch 0, count the same way. While it waits it lets go of the record lock -- an
admitted write may need it for the copy's `DIRTY` mark -- and decides on
the record as it finds it once it has the lock back. A server with its copy reached through another
server has no local copy to fence on, and refuses a stamped write with
`-EOPNOTSUPP` rather than let it through.

```mermaid
sequenceDiagram
    autonumber
    participant Y as writer Y (epoch 7)
    participant A as member A
    participant X as writer X
    Y->>A: WRITE epoch 7
    Note over A: admitted under 7
    X->>A: SYNC_ACCEPT epoch 8
    Note over A: refuses 7 from now,<br/>waits for the write in flight
    A-->>Y: write done
    Note over A: record epoch 8 (fsync)
    A-->>X: accepted
    Y->>A: WRITE epoch 7
    A-->>Y: -ESTALE
    Note over Y: META, adopt epoch 8, retry
```

A writer that gets `-ESTALE` and has no transition of its own in flight
reads the register from a majority (an unchanged value decided anew, so
that what it reads is decided), adopts the configuration -- the members it
excludes turn stale here too, a syncing member is duplicated onto, a
rejoined member is in-sync -- and writes again from the start, on the
members the configuration names. What the first attempt wrote is written
again to the same place. A read refused the same way adopts the
configuration and is repeated; a read-only session takes part in no
decision and returns the error. A transition of this writer that finds a
configuration newer than its own takes it over the same way and makes its
change on top of it. A decided
transition is accepted by a majority, and every write needs every member
its writer believes in-sync; both sets are majorities and therefore intersect, so a writer
can never acknowledge a write against an outdated configuration (A3).
For two data copies, see below.

## Resync across processes

The same protected sweep and owner lease apply to a [HEALING
copy](mirroring.md#the-healing-role). It stays in the write quorum and
receives ordinary writes, while reads avoid it. A vanished heal owner is
replaced by a new heal at a higher epoch without excluding the copy.


- **Start** is a transition "member m → syncing, `resync_owner` = w". It
  moves the epoch, so every writer learns of it through `-ESTALE` at its
  next write and duplicates its writes onto m from then on.
- **The sweep** copies regions from an in-sync source with writes flagged
  **`RESYNC`**. From the moment m records a configuration naming it
  syncing or healing, its `Slot::CopyState` records the exact byte ranges client
  writes covered, and a `RESYNC` write is applied only to the gaps
  between them; a client write overlapping a `RESYNC` write in
  flight waits for it. The sweep therefore never overwrites a fresher
  client write of any writer, with no lock between writers (A4). A
  `RESYNC` write still answers with its full length. A configuration that
  keeps m syncing or healing under the same `resync_owner` keeps the record;
  leaving both recovery roles, or another owner, drops it. The owner differs
  with every run,
  so a resync that starts after one that was aborted, or whose writer is
  gone, begins from an empty record: the writes since then missed m, and
  ranges the earlier run recorded must be copied like any other.
- **Rejoin** is a transition "m → in-sync, `resync_owner` = 0". Stage 1
  flushes the restored copy before clearing `LOST` in this transition.
- The owner renews the register on a timer of its own while the resync
  runs, three times within the lease (`mirror_resync_lease`, 30 s): a
  decision that changes nothing but the ballot, whatever the sweep is
  waiting for. A renewal that fails is tried again at the next step; if none
  succeeds for a whole lease, the other writers have excluded the member by
  then, and the owner ends the resync. A writer that duplicates onto m for a resync it does not run
  watches the ballot the register was last accepted under; if it has not
  moved for a whole lease, the owner is gone, and the writer decides "m →
  excluded, `resync_owner` = 0". The next reconnect probe of any writer may
  start the resync anew.
- An owner that closes before the rejoin, or whose resync ends for any other
  reason without one, takes the same decision when it closes, so that no
  writer goes on duplicating for a resync nobody runs. The decision is made only if the register still names the
  member syncing: a rejoin decided meanwhile, even as the owner closes, is
  not undone.

The record of client writes lives in memory only. A copy that keeps none
-- neither syncing nor healing, or tracking since before its `rawstor-ost` started --
refuses a `RESYNC` write with `-ESTALE`: it cannot tell which bytes a
client wrote, and copying over all of them could overwrite one. The owner
takes over what the register holds, in case another writer decided, and
repeats the write; if the member still refuses, the owner ends the resync,
and the next reconnect probe starts it anew with the syncing role recorded
again, which starts an empty record. A server with no copy of its own
refuses `RESYNC` with `-EOPNOTSUPP`.

Partial-sector writes are preserved byte for byte; the sweep restores the
remaining bytes of the sector. Overlapping and adjacent written ranges
are merged. A copy tracks at most 65,536 disjoint ranges while syncing or healing;
a write requiring another range is rejected with `-ENOBUFS` before any
of its data is written. Updating or merging existing ranges remains
possible. Leaving both recovery roles releases the range record.

```mermaid
sequenceDiagram
    autonumber
    participant W as owner (sweep)
    participant Y as writer Y
    participant S as source A
    participant M as syncing member B
    Note over M: role syncing: record empty
    Y->>M: WRITE 4 KiB at 8 KiB (epoch e)
    Note over M: sectors 16..23 written
    W->>S: READ 64 KiB at 0
    W->>M: WRITE RESYNC 64 KiB at 0
    Note over M: applied to 0..8 KiB and 12..64 KiB only
    Y->>M: WRITE at 20 KiB
    Note over M: overlaps the RESYNC write in flight: waits
```

## N = 2

Here N counts data copies. Stage 2 uses two data acceptors A and B plus
one witness W: three configuration-register votes, with a majority of two.
The witness stores the register's ballots and configuration, not object
data. It participates in `prepare` and `accept` with the same CASPaxos
rules as data acceptors; a cached or asynchronously updated witness record
alone is not a configuration-register vote.

If B is unavailable, A and W can decide a configuration excluding B. The
client then writes data to A under the decided epoch. If W is unavailable,
A and B can still decide together. If only A is reachable, no configuration
transition has a quorum; the client must freeze writes when proceeding
requires such a transition. A witness alone cannot serve object data.

In a partition where one writer reaches A and another reaches B, neither
may decide alone. Competing proposals must obey the same witness
promises and accepted configuration; a retry adopts the highest accepted
value before applying its change. Data-copy epoch fencing prevents writes
under an older configuration after a newer one is adopted. Writer counts
and `LOST` remain useful for copy lifecycle and recovery; they never replace
a register quorum. No `ALONE` flag or session allowance is needed in the
public ABI or wire request.

The witness is a durable CASPaxos acceptor on every member type
([MDS](mds.md#witness)), and the client's transitions take its vote. The
strict majority rule described in
[Mirroring](mirroring.md#two-data-copies-and-a-witness) applies to the
writes. Without a majority among the members already in the set, a member
a resync is bringing back takes part in the decision that brings it back;
no write goes on then.

---

## Failure scenarios

How each failure is covered. *Stage 1* is what the code does now, with one
writer process per chunk; *Stage 2* is the design with several. F-numbers
refer to [Mirroring](mirroring.md#failure-cases).

### Writers

| Scenario | What the members see | Stage 1 | Stage 2 |
|---|---|---|---|
| The only writer crashes (VM, `rawstor-vhost` killed) | Through `rawstor-ost`: its sessions drop without `LEAVE`, every copy it wrote goes `LOST`. Direct local open: nobody marks, the copies stay `DIRTY` until the next open for writing marks them `LOST` | ✅ Next open: same `sync_id`, not `CLEAN` → F5, served from the first in-sync member | Same, and `LOST` makes the losers' resync mandatory |
| One of several writers crashes | Its sessions drop: the copies it wrote go `LOST`, `writers` drops; the other writers' writes go on | — (one writer) | The copies may differ only in its unacknowledged regions; the next writer to see `LOST` (any `META`, transition or reply) resyncs the losers from the selected reference under `HEALING` while writes continue. The chunk is never marked `CLEAN` over it |
| A writer closes cleanly while others go on | `LEAVE` on each session, `writers` drops, the copy stays `DIRTY` | ✅ (member side, tested with several sessions) | The last `LEAVE` marks it `CLEAN` |
| A writer hangs (alive, not writing, sessions open) | Nothing: its sessions count | — | Does not prevent a quorum-backed transition; stale writes are fenced by epoch |
| A writer's close fails to flush, a write failed outright, or an exclusion is unrecorded | The chunk closes without `LEAVE`: the copies it wrote go `LOST` | ✅ | Same |
| A writer reconnects after a dropped session (F6) | The dropped session left the copy `LOST`; the new one counts in `writers` again | ✅ The writer excludes that member anyway (F6) and resyncs it on rejoin | Same; `LOST` stays until the resync |

### Servers

| Scenario | What happens | Stage 1 | Stage 2 |
|---|---|---|---|
| A `rawstor-ost` crashes or restarts | Its in-memory state is gone (`writers`, epoch admissions, a record of client writes); the record stays as last persisted (`DIRTY`, or `LOST`). Every writer loses its session to it | ✅ F6: the writer excludes it (new `sync_id` on the survivors), rejoins it with a full resync (F7) | Each writer sees the session loss on its own; the first to propose decides the exclusion, the others find it decided in step 2 and adopt it. A writer that reconnected to the restarted member before learning of the exclusion writes at the old epoch: the restarted member accepts it (it knows only its record's epoch), but the survivors refuse it `-ESTALE`, so it is never acknowledged; the member is excluded and resynced anyway |
| A `rawstor-ost` restarts during a resync onto its copy | The copy's role in its record is syncing; its record of client writes is gone | ✅ Stale (F8), resync from scratch | Its `RESYNC` writes are refused `-ESTALE`; its sessions dropped, so the writers exclude it, and the resync starts over with the syncing role recorded anew and an empty record |
| The source of a resync fails | Writes to it fail | ✅ F1 on the source; the resync stops | Exclusion through the register; the owner aborts the resync (m → excluded) |
| Silent page-cache loss on a restart (F6) | Not visible in the record | ✅ Conservative F6 rule | Same, per writer |

### Network

| Scenario | What happens | Stage 1 | Stage 2 |
|---|---|---|---|
| A writer loses one member (N ≥ 3) | Its writes to it fail | ✅ F1: exclude, continue on the majority | The exclusion is a transition: one writer decides, the others get `-ESTALE` at their next write to the survivors and adopt it |
| Partition {X, A} \| {Y, B, C} (N = 3) | X reaches a minority, Y a majority | — | Y excludes A (majority B, C → epoch e+1) and goes on. X cannot reach a majority to exclude B and C: its writes freeze (`EIO`), unacknowledged. Its writes may still land on A at epoch e -- A is excluded, they are resynced away. X's reads from A are stale until it learns of the exclusion (allowed, *Requirements*). After the heal X gets `-ESTALE` from B and C and adopts |
| Partition {X, A} \| {Y, B} (N = 2) | Neither side has a majority | ✅ Writes freeze below a member majority; A and W can continue together | Only a side with a data acceptor and W can decide exclusion; without a register quorum, transitions freeze |
| Asymmetric: X reaches A, B, C; Y only C (N = 3) | Y's writes to A and B fail | — | Y cannot exclude A and B (no majority): it freezes. Its failed writes may have landed on C only: those regions differ on C until written again -- when Y gives up, its sessions drop and C goes `LOST`, so the divergence is resynced away. X goes on |
| Only the server side of a session hangs (no FIN) | The member keeps counting the session | — | The writer count may stay high; it does not gate register votes. TCP keepalive / reconnect bound how long |
| A reply is lost | The proposer cannot tell whether its request took effect | ✅ (acceptor side: every reply is the record, repeated requests are refused or idempotent) | The proposer retries with a higher ballot; step 2 finds its own change already in the value and adopts it |

### Transitions

| Scenario | What happens | Stage 1 | Stage 2 |
|---|---|---|---|
| Two writers transition at once | Both prepare; ballots are ordered | ✅ acceptor rules | At most one value is decided; the loser's retry finds the change made (or builds on it) |
| A proposer crashes between prepare and accept | Promises left, nothing accepted | ✅ | The next proposer uses a higher ballot; nothing is lost |
| A proposer crashes after accepting on a minority | That value may or may not be decided | ✅ | The next proposer's prepare majority intersects the minority that accepted it and picks it up if it was decided -- CASPaxos's own guarantee |
| The resync owner disappears | The member stays syncing, `resync_owner` set | ✅ (one writer: the resync restarts with it) | The owner's renewals stop; after the lease any writer that duplicates onto the member decides "m → excluded, owner 0" and may start a new resync |
| A write races a transition on one member | Admitted under epoch e, record of e+1 about to be written | ✅ The raise waits for the write, letting go of the record lock meanwhile; later e-writes get `-ESTALE` | Same |

---

## Protocol and ABI changes

All in stage 1. There is no wire version field; an older peer answers
`-ENOSYS` to the new commands. Nothing has been released with the current
record or frames, so both change in place. Details in
[OST protocol](protocol.md).

- `include/rawstor/protocol.h`:
  - `SYNC_PREPARE` (`0x10`) and `SYNC_ACCEPT` (`0x11`):
    `{object_id, chunk_offset, ballot, next, config}`; both
    reply with the member's record
    (`RawstorFrameSyncReplyPayload`).
  - `META` reply carries the copy's ballots next to its configuration.
  - `RawstorFrameIOPayload` carries `epoch`, `FLUSH` carries it in `val`;
    `-ESTALE` from a copy past it; flag `RESYNC` on
    `WRITE`/`WRITE_ZEROES`.
- `include/rawstor/target.h`: `RawstorObjectConfig` carries
  `resync_owner`, the local `role` and `user_data`. `RawstorObjectMeta` carries
  the configuration and the ballots (`RawstorObjectBallot`).
  `rawstor_target_sync_prepare()` and `rawstor_target_sync_accept()` apply
  the requests to one member of a target, with `member_index` as its
  position.
- `include/rawstor/object.h`: `rawstor_object_user_data()` and
  `rawstor_object_user_data_cas()` ([User data](#user-data)).
- The epoch and the `RESYNC` flag need no C API: `rawstor-ost` checks them
  in the server's `Slot`.
- `src/blk_backend.cpp`: the record's encoding carries the ballots and
  `resync_owner` and `role` as colon-separated fields, valid in an LVM tag
  and a ZFS property, and, only when it is not all zero, the user data as a
  trailing `user_data` field in base64. `META_MAX_SIZE` is 1024, the most an
  LVM tag holds: a width-255 record with every field at its largest, the user
  data included, fits (`tests/test_blk_backend.cpp`).

## Implementation stages

1. **One process, and the protocol.** ✅ The threads of a process share the
   chunk's state ([Mirroring](mirroring.md#writers)); every protocol, record
   and ABI change above, with the member-side behavior: acceptor rules,
   copies' own `DIRTY`/`CLEAN`/`LOST`, each copy's local role, `LEAVE`, the
   writer count, `-ESTALE`, and the record of client writes for `RESYNC`.
   The client keeps working as one writer process:
   the current chunk epoch on its reads and writes.

   **Prerequisite for Stage 2: witness support.** ✅ The witness planned in
   [MDS](mds.md#witness) is a durable CASPaxos acceptor of the chunk
   configuration register on every member type, the SQLite witness of
   `rawstor-mds` included. Two data copies plus the witness form three
   acceptors; there is no single-copy override.
2. **Several processes and machines.** ✅ The
   `rawstd::caspaxos::Proposer` integrated; every transition of the client
   through the register; a rule for clearing `LOST`; `SET_CONFIG` and
   `rawstor_target_set_member_config()` removed; the register value kept
   once per chunk in the client; adoption of another writer's decision on
   `-ESTALE`, in a write and in a transition; resync across processes (the
   sweep as `RESYNC` writes, a lease for the owner); the resync of a `LOST`
   copy while the writers go on, one copy at a time ([Runtime heal of a LOST
   copy](mirroring.md#runtime-heal-of-a-lost-copy)). The [HEALING role](mirroring.md#the-healing-role)
   keeps the repaired copy in the write quorum throughout the copy.
