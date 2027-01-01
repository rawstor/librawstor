# Changing a chunk's members: mirror count, migration, drain

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is this
document's own numbering (see [Implementation stages](#implementation-stages));
[MDS design](mds.md) and [Mirroring](mirroring.md) number theirs separately.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Weight 0 keeps a location out of every new placement (data and witness) | 0 | ✅ | `mds/src/placement.cpp`; `ZeroWeightTest`; [OST: weight 0](ost.md#weight-0-no-new-chunks) |
| Topology refuses to drop a location that still holds chunks or version members | — | ✅ | `mds/src/store.cpp` |
| List the locations of an MDS topology | 0 | ✅ | `LIST_LOCATIONS`, `rawstor location list`, `rawstor_location_topology()`, pyrawstor `Location.locations()` |
| List the objects with a slot or a version member on one location | 0 | ✅ | `LIST` of an MDS limited by a location URI: `mds/src/store.cpp`, `rawstor object list --held-by`, `rawstor_location_list_held()`, pyrawstor `Location.objects(ost_id=)`; [MDS side](#mds-side) |
| `plan_id`/`plan_gen` in the value; `RELEASE` bounded by the plan; a leftover never adopted | 1 | 🟡 | in the value, and the bounded `RELEASE` ([protocol](protocol.md#bounded-release)); an `ALLOCATE` that meets the copy of a plan the MDS has finished or aborted releases it under that plan's id and allocates again (`ChunkMove::_release_leftover()`, `src/chunk_move.cpp`); the copy of a plan the MDS does not know (bound back, kept and reported, by the digest) is not: [Idempotency](#idempotency) |
| A one-member chunk keeps a register; epoch 0 refused once recorded | 1 | ✅ | [One copy](#a-one-copy-chunk); `src/target.cpp` (`initialize_members()`), `src/slot.cpp` (`Admission::admit()`) |
| On slots a revision reference, plan guards, a quorum summary and the local role; a new membership needs a higher epoch | 1 | ✅ | `RawstorFrameConfig`, `meta_encode()`, `Slot::_sync_accept()`; [Membership and local slot records](#membership-and-local-slot-records) |
| MDS-owned immutable membership records; `RESOLVE_OBJECT` returns the published one, `RESOLVE_MEMBERSHIP` an exact one | 1 | ✅ | `mds/src/store.cpp` (`chunks`, `ObjectStore::membership()`), `mds/src/client.cpp`, `Backend::resolve_membership()` (`src/mds_backend.cpp`); create and grow publish settled records, reconstruct preserves the observed phase; [Immutable membership records in MDS](#immutable-membership-records-in-mds) |
| A chunk's register starts at its membership record | 1 | ✅ | `Target::create(memberships)`, `Target::initialize()`, `initialize_members()` (`src/target.cpp`); `Backend::create()` and `Backend::resize()` (`src/mds_backend.cpp`): epoch 1, the record's revision, the voter set and each slot's own `member` bit; a replacement for a missing copy is no voter until the membership says so |
| Reconstruct rebuilds the observed membership without changing the register | 1 | ✅ | `ObjectStore::reconstruct()`, `MoveTest`, `ObjectStoreTest`; [Recovery](#reconstructing-after-loss-of-the-mds-database) |
| Quorum over voters; joint decision for a change of voters | 1 | ✅ | A `Chunk` counts the write quorum, the open, the register's prepare and accept over the voters its members' records name: a majority of `source`, and of `target` as well in a joint change; a non-voter never counts (`Voters`, `src/chunk.cpp`, `Proposer::set_quorum()`, `librawstd/include/rawstd/caspaxos.hpp`; `MirrorQuorumTest`). A leaving member takes no data, accepts the joint value and counts for the previous voters, so the next decision completes a commit that reached only part of them (`MoveTest`); [Completing a commit](#completing-a-commit) |
| An open follows the registers: a chunk whose members name another membership than the published one is opened on the members of that one | 1 | ✅ | `Chunk::create()`, `RESOLVE_MEMBERSHIP`; `MoveTest`, `MirrorsTest`; [Following a change](#how-a-writer-follows-a-change). A process that holds the chunk open on other members gets `-EINVAL` |
| A running writer that finds a new membership revision in the register opens the chunk anew, on the members of that one, and repeats what was refused | 1 | ✅ | `Chunk::_expect_membership()`, `Object::_reopen()` (`src/object.cpp`); `MoveTest`, `MirrorsTest`; [Following a change](#how-a-writer-follows-a-change) |
| A running writer reaches the MDS after the MDS moved | 1 | ❌ | [Following a change](#how-a-writer-follows-a-change): a writer keeps the address it was opened with and has no other |
| Placement of added slots in failure domains the kept members are not in | 2 | ✅ | `place_chunk()` with the members it keeps (`mds/src/placement.cpp`); `PlacementTest`; [MDS side](#mds-side) |
| MDS operation and plan records, ownership leases | 2 | ✅ | `ObjectStore::operation_*`, `plan_*` (`mds/src/store.cpp`); `PlanTest`; [MDS side](#mds-side) |
| `OBJ_OPERATION_*`, `OBJ_PLAN_*` on the wire | 2 | ✅ | `mds/src/client.cpp`; `PlanWireTest`; [protocol](protocol.md#operations-and-plans). Called through `Backend::operation_start()`, `plan_create()` and the others (`src/mds_backend.cpp`, `Slot`) |
| Executor of one chunk: allocate, add, fill, joint commit, publish, settle, close, release; every step reads the register first, so a killed run is finished by the next | 3 | ✅ | `ChunkMove` (`src/chunk_move.cpp`); `ExecutorTest`. The fill is an ordinary `Chunk` opened on the members the registers name, `Chunk::member_in_sync()`. The lease is renewed while the fill waits and before the commit |
| `rawstor object migrate TARGET --from LOCATION [--to LOCATION]`, `rawstor_target_migrate()` | 3 | ✅ | `Target::migrate()` (`src/target.cpp`), `cli/migrate.c`; `ExecutorTest`, `MirrorMoveTest` (a copy of a mirror, the witness of an even width). A `LOCATION` is the URI of a topology entry, which the MDS finds (`ObjectStore::entry_at()`); a run resumes the operation of an earlier one and takes over its plans once their leases lapsed |
| `rawstor object mirrors TARGET WIDTH`, `rawstor_target_mirrors()` | 3 | ✅ | `Target::mirrors()`; `MirrorMoveTest` (2 → 3 and 3 → 2: the witness follows the parity). A run that leaves chunks unchanged gives the operation up |
| Stopping a run: Ctrl-C (`SIGINT`/`SIGTERM`) gives up the plans that have not reached their commit and finishes the ones that have | 3 | ✅ | `ChunkMove::abort()`, the `cancel` flag of `rawstor_target_migrate()`/`rawstor_target_mirrors()`; `AbortTest`, `MirrorMoveTest` (a run cancelled before its first step, then run again) ([Stopping a run](#stopping-a-run)) |
| One run per operation and one owner per chunk plan: a lease that holds keeps another run of the same command waiting, and a plan whose lease holds is `-EBUSY` to another run, one whose lease lapsed passes to the run that asks, under the next generation | 3 | ✅ | `ObjectStore::plan_create`; the executor waits on `-EBUSY` up to two minutes ([Running a command again](#running-a-command-again)) |
| Operations of dead executors with no plan in flight finished by the MDS | 3 | ✅ | `ObjectStore::clean_up()`, run by the `Reconciler`'s thread; [What the MDS cleans up](#what-the-mds-cleans-up) |
| Copies ended plans left behind released by their OST, and by the MDS on its own witness | 3 | ✅ | `OST_RELEASES`, `OST_RELEASED`; `Registrar` (`ost/src/registrar.cpp`), `Slot::remove_owed()`; [Releases an OST collects](#releases-an-ost-collects) |
| Plans in flight of dead executors ended by the MDS and the OSTs | 3 | ✅ | `PlanChange` (`src/plan_change.cpp`), `PlanEnder` (`mds/src/plan_ender.cpp`), `OST_BALLOTS`, `OST_VOTE`; `PlanEnderTest`; [Plans the MDS ends](#plans-the-mds-ends) |
| Progress of the command: the chunks dealt with, out of the object's, after each batch | 3 | ✅ | `Target::migrate()` and `Target::mirrors()`, the `progress` argument of `rawstor_target_migrate()`; `cli/migrate.c` |
| `rawstor location drain MDS LOCATION`, `rawstor_location_drain()`, pyrawstor `Location.drain()` | 4 | ✅ | `Location::drain()` (`src/location.cpp`): the entry by its URI, every object it holds migrated off it one after another with the MDS placing the new members; progress per object, Ctrl-C and `cancel` as for `object migrate`, a repeated call takes up what is left; `DrainTest`. Weight 0 first: [Draining a location](#draining-a-location) |
| `rawstor location drain MDS LOCATION --dead` and `rawstor object migrate TARGET --from LOCATION --dead`, the `dead` argument of `rawstor_location_drain()`, `rawstor_target_migrate()`, `Location.drain()` and `Target.migrate()` | 4 | ✅ | `ChunkMove` (`src/chunk_move.cpp`) never connects to the member on that location, and tells the MDS its release is done instead of sending it; `move_chunk()` (`src/target.cpp`) leaves a chunk whose voters that stay are not a majority as it is, before a plan is made; `MirrorMoveTest` (a location that is declared dead, one that is really gone, a one-copy chunk) |
| Slots and version members left on a location, in `rawstor location info MDS LOCATION` | 4 | ❌ | `rawstor object list --held-by` shows the objects meanwhile |
| Progress of a chunk's fill, and the plans in `rawstor object chunks` | 3 | ❌ | The MDS does not see a fill's position, and the reply of `object chunks` carries no plan; [Executor](#executor) |
| Versions copied to a new member | 5 | ✅ | `ChunkMove::_copy_versions()` (`src/chunk_move.cpp`), `OBJ_PLAN_PUBLISH` records the new members in the version layouts (`ObjectStore::plan_publish()`, `mds/src/store.cpp`); `PlanTest`, `DrainTest`; [Versions](#versions) |
| Backend / `chunk_meta` format change by migration | 6 | ❌ | [Changing backend or format](#changing-backend-or-metadata-format) |

Four operations are wanted, and they are one mechanism:

| Operation | In terms of the mechanism |
|---|---|
| Change the number of mirrors of an object | per chunk: add and/or remove members |
| Migrate one disk (object) off a location, to a chosen or a placed one | per chunk: replace the member on that location |
| Drain a location | migrate every slot on it, with the location closed to new placement |
| Change the backend of a disk (`zfs://` → `lvm://`), or its metadata format | migrate to a location that has the other backend or the newer software |

All four are one primitive, `reconfigure(chunk, voters)`, and the orchestration
around it.

A **location** here is one entry of the MDS topology (`<uuid> <location>
<weight> <role> <path>`): the place a member lives, named by its location URI
or by its topology id (`ost_id` on the wire and in the code). Nothing below
depends on its scheme: an entry is normally an `ost://` server, may be
`file://` on a single host, and a witness may live on the MDS's own `ost://`
endpoint. The operations are therefore `rawstor location` and `rawstor object`
subcommands, and they act on the topology of the MDS they are given.

See also: [MDS design](mds.md), [Mirroring](mirroring.md),
[Multi-attach](multiattach.md), [CASPaxos](caspaxos.md).

## What the design builds on

- **A chunk is the unit.** Each chunk has its own members and its own
  configuration register; chunks of one object may have different widths
  ([Mirroring](mirroring.md#overview)). An object-level operation runs per
  chunk, and an object with some chunks changed is a valid state.
- **The register decides.** Every transition of a chunk's configuration is a
  CASPaxos decision; any writer process may propose, the others adopt the
  decided value when a member answers `-ESTALE`
  ([Multi-attach](multiattach.md)). Epoch fencing guarantees that no write is
  acknowledged against an outdated configuration (A3).
- **Resync moves the data.** A *syncing* member receives an online full copy
  from an in-sync member together with the duplicated writes of every writer
  ([Resync across processes](multiattach.md#resync-across-processes)).
- **MDS owns the layout; the slots keep enough to decide without it.** A slot
  stores a reference to the MDS membership record and a fixed-size summary of
  that record's voter sets: their sizes and whether the slot belongs to them,
  never its peers. That is enough to count a quorum after the MDS database is
  lost, so the MDS stays [recoverable by a scan](mds.md#reconstruct--dr):
  the scan restores the observed layout. The initiator of an interrupted
  change is responsible for resolving it.

What the present model fixes, and this design has to make changeable:

| Fixed today | Where |
|---|---|
| The client keeps a positional role vector, while member configurations carry one `role` | `src/chunk.cpp` (`_reconcile_sync_set()`, `_adopt_locked()`) |
| `N`, the quorum denominator, is the member count, excluded and syncing members included | `Chunk::_below_write_quorum()` |
| `width` is the copy's persisted spec, compared at open (F11), not part of the register | `RawstorObjectConfig`, `meta_encode()` |
| The witness is the last location beyond `width` | `src/chunk.cpp` |

## Weight 0 and draining

An OST registered with `--weight 0` keeps its location out of **every new
placement**:
`place()` skips zero-weight entries before building failure domains, and the
witness candidate filter and the domain-count checks skip them too
(`mds/src/placement.cpp`; unit test
`PlacementTest.zero_weight_ost_never_populates_a_domain`). Existing slots are
untouched: reads and writes go on, the MDS takes the new weight with the OST's
next registration, and the entry of a location stays as long as it holds chunks
or version members.

- Create and grow fail with the usual hard error when the weighted locations
  left cannot satisfy `width` and `failure_domain`; nothing falls back onto the
  drained one.
- With `stripe_width` K=1 the chunks a resize adds land on whichever locations the
  pinned pool now picks, so they may lose locality with the earlier chunks.
- Weight 0 moves nothing: that is [Draining a location](#draining-a-location).

`ZeroWeightTest` (`tests/test_object.cpp`) covers the whole path, create and
resize against a topology with a zero-weight location; the operator's side is
[Weight 0](ost.md#weight-0-no-new-chunks).

No separate *decommissioned* mark is needed. A location that is dead is drained
like a live one, except that it is not asked and not released
([Dead location](#dead-location)); weight 0 already keeps placement away from it, and
once no chunk refers to it, removing it from the topology is accepted. The
migration sequence with a `fence` watermark and a *decommissioned* mark is not
used: a member change is fenced by the register epoch of the chunk, and
`revision` is not a fence ([MDS design](mds.md#revision)).

## Membership and local slot records

### Ownership and the record on a slot

The OST stores slots and answers requests about the addressed slot. It does
not resolve membership, choose a quorum, contact another OST, or store another
OST's identity. This applies equally to file, LVM, ZFS and SQLite witness
backends. Peer IDs and addresses, member vectors and voter masks belong to MDS
and clients, not slot records.

Each slot's `META` contains its account, spec, allocation kind (DATA or
WITNESS), state, writer count and register record: `promised`, `accepted`,
`epoch`, `sync_id`, its history, `resync_owner` and its own synchronization
`role`. Reconfiguration adds these fields, each of a fixed size:

| Field | Meaning |
|---|---|
| `revision` | The UUID of the immutable MDS membership record this value refers to |
| `phase` | `settled`, `add` or `joint`: how the record's voter sets count |
| `plan_id`, `plan_gen` | The UUID of the plan that last changed the members, nil for none, and its owner's generation ([Idempotency](#idempotency)); a chunk a resize added names the resize operation |
| `source`, `target` | A summary of the record's voter sets, below |

A revision and a plan id are UUIDs the MDS draws. They are unique without
knowing which database drew them, and they are only ever compared for equality:
a value naming a revision the MDS has no record of, from before a
[reconstruct](#reconstructing-after-loss-of-the-mds-database) or a restore of
its database, is simply stale. Which of two values is newer is told by the
epoch and the ballot, never by a revision.

Each of `source` and `target` is `{set, data, witnesses, member}`:

- `set` names the voter set: the revision that first made it count. The
  record a managed chunk is created with names its own revision; a target set
  is named by the joint revision the MDS draws for it when it creates the plan. A set keeps its
  name in every later value that carries it, so slots
  that last accepted values from before a reconstruct still count towards one
  set.
- `data`, `witnesses` are the set's size by allocation kind: the quorum
  denominator, unreachable members included.
- `member` says whether this slot belongs to the set.

| `phase` | `source` | `target` |
|---|---|---|
| `settled` (created, settled, aborted) | the voters | empty |
| `add` | the voters, still the quorum | the planned voters, not counted yet |
| `joint` | the previous voters | the new voters; both are counted |

The phase is what tells an add value from a joint one: both carry the same two
sets, and only the phase says whether the target counts. The phase and the
summary are a function of the MDS record and of the slot they are sent to, so
every holder of one revision reports the same phase, sets and sizes and only
`member` differs. It is written by the same accept as the revision. A slot's fate in a
change follows from it: a member of both sets stays, of `source` only leaves,
of `target` only was added.

The revision selects the MDS record for this object and chunk; the backend
stores and returns the reference and the summary without interpreting them.
The epoch remains the write fence; a revision is not a fence or a certificate
that a membership decision reached quorum. Health changes preserve the
revision and may advance epoch. Changing revision or local role requires a
strictly higher epoch. Common-field matching for role reconstruction includes
revision, phase, plan guards and the summary.

MDS draws each revision as a fresh UUID and persists the record before it can
be proposed. Different voter sets or joint phases get different revisions even
if the addresses are identical. A takeover of a plan changes `plan_gen`, not the
meaning of an existing revision. Plain targets keep a nil revision and an
empty summary, and use their explicit URI list. Managed create records a
non-nil source revision before writes; enabling migration on an
existing fixed-layout object requires installing its MDS binding through the
existing register quorum.

### Immutable membership records in MDS

| Field | Meaning |
|---|---|
| `revision` | Immutable membership revision for this chunk, a UUID the MDS draws. Includes voting semantics as well as ordered addresses. |
| `members[i].target` | Slot target; topology identities, addresses and peer verification information are supplied by MDS to the client. |
| `members[i].member_role` | DATA or WITNESS, including unreachable members. |
| `members[i].voter` | Whether the member belongs to the current voter set. |
| `prev_voters` | Previous voters during joint commit, expressed in this record's layout. Empty after settle. |
| `phase`, `plan_id` | Source, add, joint, settled or aborted membership and the plan that introduced it. Slots keep the voting phase (`settled`, `add` or `joint`) with the revision. |

Source, add, joint, settled and aborted memberships have distinct revisions;
abort uses a fresh revision over the source addresses and voters. MDS must
never change what an accepted revision means. Publishing a layout or updating
plan progress does not establish that a register decision was accepted.
The client combines the MDS record with local consistency fields and its
internal role vector; each slot receives only its own role.

Data slots precede witnesses, preserving retained members' relative order.
Replacing a witness may temporarily put two witnesses last. Indices belong
to the resolved client layout; no global member index is required on a slot.

- **Quorums count voters in the referenced record.** A non-voter can receive
  writes and resync but never counts. Excluding a voter affects availability,
  not the denominator. Only reconfiguration changes voting eligibility.
- **Roles are IN_SYNC, SYNCING, EXCLUDED and HEALING.** HEALING receives client
  writes and protected RESYNC writes but serves no reads. It retains its
  voting eligibility; healing or rejoining a non-voter cannot grant a vote.
- **Current width comes from DATA voters in MDS.** The copy's persisted width
  is allocation metadata and need not match current redundancy. Managed opens
  still compare logical size and chunk size, but do not require equal copy
  widths. Reconstruct takes width from the summary, not from persisted width.
- **Plain targets** retain URI order and their optional trailing witness rule.
  Online reconfiguration requires MDS-managed membership.

Local record size is independent of member count: the summary holds two set
names, each a revision, four sizes and two bits. Validate the new fields against
`META_MAX_SIZE` on every backend. There is no persistent 16-slot voter mask and
no resulting 15-member at-rest limit; transition sizes must respect client/MDS
protocol limits.

### A one-copy chunk

The commonest migration is a one-copy disk (`zfs://` → `lvm://`). A running
writer of it has to be fenced and has to learn of a new member, so the width of
a chunk makes no difference to its register:

- a one-member chunk keeps a register like any other: creating it records epoch
  1, the member's role and a `sync_id` (`initialize_members()`), and the client
  stamps reads and writes with the epoch;
- a member whose record has an epoch refuses a request that carries epoch 0
  with `-ESTALE`; epoch 0 is legal only for a copy with no record;
- when a write returns `-ESTALE`, a one-member writer reads the value from
  its one voter (a majority of one) and adopts it through the same path as a
  mirrored writer.

Cost: none on the data path (the epoch is already stamped and checked); one
record per decision, of which a one-copy chunk has none until it is reconfigured.

Every target created through `Target::create`, plain targets included, records
its register. A copy has none if it was created before the register existed
(a one-member chunk) or by an `ALLOCATE` outside `Target::create`: its writes
carry epoch 0 and no member refuses them, so it cannot be fenced.
`reconfigure` refuses such a chunk (`-EOPNOTSUPP`); it is created again. There
are no live installations ([Compatibility stance](mds.md#compatibility-stance));
this concerns test stands only.

## The change as register decisions

Below, “members”, “voters” and `prev_voters` refer to the immutable MDS record
selected by the accepted `revision`, not arrays sent to OSTs. A register
decision changes that revision, the summary and each addressed slot's local
fields. Clients compute quorums and orchestrate requests; the backend only
accepts and fences its local record.

`reconfigure(chunk, S')`, with `S` the current voters and `S'` the wanted ones:

| Operation | `S` → `S'` |
|---|---|
| replace A by B | `{A, …}` → `{B, …}` |
| one copy, A → B | `{A}` → `{B}` |
| 2 → 3 mirrors (an odd width has no witness) | `{A, B, W}` → `{A, B, C}` |
| 3 → 2 mirrors | `{A, B, C}` → `{A, B, W}` |
| 1 → 2 mirrors | `{A}` → `{A, B, W}` |

```mermaid
sequenceDiagram
    autonumber
    participant X as executor (a writer process)
    participant M as rawstor-mds
    participant S as chunk voters
    participant L as added members
    X->>M: OBJ_PLAN_CREATE: persist layouts and immutable memberships
    X->>L: ALLOCATE (blank)
    opt the chunk has versions
        X->>L: copy versions, oldest first, each snapshotted
    end
    X->>S: decide: members += L (non-voters, syncing)   [majority of S]
    Note over S,L: writers learn L on -ESTALE, duplicate their writes onto it
    X->>L: resync from an in-sync member (RESYNC writes)
    X->>L: accept commit on every added member first
    X->>S: accept same commit on S, require majorities of S and S'
    Note over S: members of S \ S' that accept it are fenced
    X->>M: OBJ_PLAN_PUBLISH: layout = S', version records follow the members
    X->>S: decide settled membership on S'   [majority of S']
    X->>M: close the plan, retire this chunk's old and transition layouts
    X->>S: RELEASE the members that left
```

1. **Create.** The MDS places the added slots and persists the plan with the
   new layouts and all membership records needed by add, joint commit, settle
   and abort before replying. Ordinary opens still get the published
   layout (see [Resolving slots](#resolving-slots-during-a-change)).
2. **Allocate** blank copies on the added locations (a witness is a minimum-size
   volume, as today), each record naming the plan's `plan_id`; a copy left
   there by another plan is released first ([Idempotency](#idempotency)).
   Versions, if any, are copied now, before the copy takes live writes
   ([Versions](#versions)).
3. **Add.** A decision of the voters `S` selects the add membership revision. The
   MDS record includes the new non-voters; their local role is syncing, with
   the executor as `resync_owner`. The quorum is unchanged: `N` is `|S|`.
   The summary names `S'` as the planned target, so every slot that accepts
   the add value records whether it stays, leaves or was added.
4. **Fill.** The existing resync copies the data, the writers duplicate their
   writes; a witness has nothing to copy. An added copy is ready only when it
   is reachable, in sync and has no pending or active heal. A healing copy can
   retain its quorum vote without being ready to finish the fill.
5. **Commit.** One decision selects the joint membership revision, whose MDS record
   sets `voter` to `S'` and `prev_voters = S`, retaining the leaving members
   as non-voters. The decision gives those slots local role EXCLUDED,
   raises the epoch and moves the `sync_id` on. It is decided only once accepted
   by **a majority of `S` and a majority of `S'`**, and it is sent to every member
   of `S ∪ S'`, the leaving ones included. A leaving member that accepts it
   refuses every write below the new epoch and serves no I/O, but still answers
   the register: it is part of the majority of `S` that completing the commit
   needs.
   It is sent only once every added member and every member of `S ∩ S'` holds
   the add value or a later one of this plan; a member of `S` with an older
   record is then known to be leaving, which is what
   [reconstruct](#reconstructing-after-loss-of-the-mds-database) relies on. A
   member meant to stay that cannot be reached holds the commit up; to go on
   without it, the plan is changed to replace it.
   It goes to the added members first and to `S` only after all of them
   accepted it. Until it is decided the plan can still be aborted, by a
   conditional decision of `S` that drops the added members or, if the commit is
   found in its majority, completes it instead
   ([Completing a commit](#completing-a-commit)).
6. **Publish.** In one MDS transaction the chunk's layout becomes `S'`, and in
   the records of the chunk's versions the added data members take the place of
   the leaving ones ([Versions](#versions)).
7. **Close.** A decision of `S'` alone selects the settled membership revision,
   whose record has no `prev_voters` or leaving members. Once the executor
   reports that decision, the MDS closes the plan and retires the chunk's old
   and transition layouts in one transaction. If the executor dies before
   reporting it, its successor can read the settled value and repeat the
   report. The plan keeps
   the information needed to release the leaving volumes.
8. **Release.** The volumes of the members that left, versions included, are
   destroyed, later and without hurry.

The published layout switches once, at publish. Until then it lists `S`, afterwards
`S'`; since the commit was accepted by majorities of both, an open that reads
the members the layout lists reaches a member holding the newest value either way.
`RESOLVE_MEMBERSHIP` returns [one list of slot addresses](#resolving-slots-during-a-change)
for the requested membership revision, including its voter sets and transition
layout when needed.

### Why the joint commit is safe

Two participants can act on an outdated view: a writer acknowledging a
write, and a proposer making a decision.

- **A writer that missed the commit** still believes `S` (or a subset) in sync
  and needs every one of them for an acknowledgement. The commit was accepted
  by a majority of `S`, so at least one of them refuses the write with
  `-ESTALE`. With `S = {A}` that member is `A` itself, which is why the commit
  must reach `A` and why a one-copy chunk needs a register.
- **A proposer that missed the commit** prepares a majority of the voters it
  knows, `S`. That majority intersects the majority of `S` that accepted the
  commit, so its prepare returns the commit (or a later value). It does not
  take that value as decided: it completes it as below, and learns `S'` before
  it changes anything.
- **A decision of `S` racing the commit** (an exclusion by another writer) holds
  a higher ballot on some member of every majority of `S`, so the commit fails
  to reach a majority of `S`, is not decided, and is retried on top of that
  decision.
- Decisions before the commit (step 3, exclusions while filling) are ordinary
  decisions of `S`; decisions after the settle are ordinary decisions of `S'`.
  Every decision in between needs both.

### Completing a commit

A commit may be accepted by some members only: the executor dies between its
`SYNC_ACCEPT`s. With `{A, P, Q}` → `{B, P, Q}`, `B` and `P` may hold the commit
while `Q` and `A` still hold the value that added `B`. Whoever then reads the
register (a fresh open, a writer on `-ESTALE`, a proposer) and meets `P` finds
the commit as the highest accepted value. Taking it as decided would let the
writers drop `A` although a majority of `S` never accepted that.

The rule: **a value with `prev_voters` set is decided only by a majority of
`prev_voters` and a majority of `voters`, and every decision built on it needs
both**, until the settle clears it. So whoever finds such a value:

1. prepares a majority of both sets (locating the members it does not know,
   [How a writer follows](#how-a-writer-follows-a-change));
2. takes the highest accepted value among all replies, as CASPaxos does;
3. accepts it again under its own ballot on a majority of both sets, and only
   then uses it (and may settle it, if the MDS layout already lists `S'`).

**Online local-role recovery must preserve membership.** The current
`RegisterTransport::recover()` reconstructs matching local roles and excludes
unconfirmed members at a higher epoch, except that a member in-sync under an
earlier value of the same sync set keeps its role while the selected value is
undecided ([Local membership records](mirroring.md#local-membership-records)).
A member behind an add value of its sync set is kept by that rule; a joint
value moves the `sync_id` on, so the rule never keeps a member across a
commit. Stage 1 must resolve the selected revision before applying either rule. A missing local role cannot remove a voter from
MDS membership, clear `prev_voters`, substitute an older revision, or turn a joint
commit into an ordinary decision. Missing or older local records make roles
unconfirmed; they do not prove that the referenced membership was decided.
Every proposal carrying a joint revision still needs both quorums. Recovery may
restart an incomplete sweep under the same membership; a non-voter remains
a non-voter.

The current transport skips `EXCLUDED` members. Migration must explicitly
send the commit to leaving slots even though their proposed local role is
EXCLUDED, and allow their register replies to count in the old quorum.
Ordinary data I/O remains disabled there. This is a required stage-1 change,
not behavior supplied by the existing local-role implementation.

**The order of the commit's accepts.** The executor sends the commit to the
added members (`S' \ S`) first, and to the members of `S` only once every added
member has accepted it; if one of them does not, it stops and sends nothing
to `S`. So a member of `S` holding the commit means every added member holds it
too, and a half-sent commit is of one of two shapes:

- **only added members hold it.** A proposer of `S` prepares a majority of `S`,
  finds no commit and goes on under `S`; its higher ballot overwrites the
  commit on the added members when it next reaches them. The attempt is void,
  and the plan may be aborted or the commit retried.
- **some member of `S` holds it.** A proposer whose prepare majority of `S`
  includes such a member must carry the commit (CASPaxos: the highest accepted
  value in a prepare majority is never dropped), and completes it as above; the
  added members it needs all hold it already. A proposer whose majority does not
  include one goes on under `S`, and its decision overwrites the commit where it
  meets it: the commit was not decided.

A commit is never rolled back by rule, then: it is either carried by the next
proposer that sees it in its majority of `S`, or superseded by one that does not.
**Abort is a conditional decision**: "drop the added members, if the value still
has them as non-voters and no `prev_voters`"; built on a value that turns out to
hold the commit, it completes the commit instead. Once the commit is decided, a
chunk whose `S'` loses its majority is unavailable for writes, as after any lost
majority; an open does not fall back to `S`.


This is the joint-consensus rule (Raft) applied to the one decision that changes
the voters, with the added members first made acceptors that do not count,
which is the order the CASPaxos paper uses for growing its acceptor set (extend
the accept set, make an identity transition so that the new acceptors hold the
value, then extend the prepare quorum). [CASPaxos](caspaxos.md) does not
describe a change of acceptors yet; it should, with this argument, when
stage 1 lands.

### How a writer follows a change

A writer such as `rawstor-vhost` learns of a change from the register: a
member refuses its write with `-ESTALE`, or a decision of its own finds
another value. A health-only epoch change preserves the revision, and the
writer takes it over on the members it has.

A new revision is not taken over, even if the addresses are the same: the
chunk it has open is superseded and takes no more writes. The object opens
the chunk anew, starting from the members it already has. It resolves the
revision in their registers with `RESOLVE_MEMBERSHIP`. If the MDS has retired
that revision or none of the old copies can supply one, the writer obtains
the published members with `RESOLVE_OBJECT` and checks their registers.
A partially accepted joint commit follows the
[completion rules](#completing-a-commit) before it serves writes. The
operations the superseded chunk refused are repeated on the new one, and it
is closed once nothing runs on it. New syncing members receive duplicated
writes.

The mark is shared by every queue of the process that holds the chunk, one
copy or several. Once one queue detects the change, each queue attempts
to reopen before its next read or write. A read can therefore wait for
the MDS even when the old copy is still readable.

A writer asks the MDS at the address its target was opened with: it keeps
that address and no other. If the MDS has moved (a new address, or another
server in its place), the question gets no answer and the writer is paused
until it is reopened; finding the MDS again is a separate item of the plan.

A chunk that cannot be opened anew, as in the middle of the change, is tried
again for a few seconds by the writes that wait for it. After that they fail
with `-EIO`, as a flush does at once, and the next one tries again. Reads can
still use members that accept the old epoch. A writer opened without an MDS has no way to open the chunk anew.
It must not infer the new layout from local roles, `sync_id`, epoch or a
plan's reported phase.

A copy that has learned the new epoch refuses an old reader with `-ESTALE`.
The reader can reopen the object to resolve the current membership.

### Failure cases

| Failure | Result |
|---|---|
| Executor dies before the commit | Its resync lease runs out; another writer excludes the added members, which stay non-voters. Its plan lease runs out; the same command resumes the plan (the resync starts over, F8); Ctrl-C of that run drops it once the run has taken the plan over, and leaves it pending while the run still waits for the lease ([Stopping a run](#stopping-a-run)) |
| Executor dies while sending the commit | Only added members hold it: void, `S` goes on. A member of `S` holds it: every added member does too, and the next reader that meets it completes it ([Completing a commit](#completing-a-commit)) |
| Executor dies after the commit, before publish or close | The register has `S'`; writers already run on it. Resuming finds the commit in the value, publishes and closes the plan |
| MDS unreachable | Plan creation and publish wait. Writers are affected only if they need to resolve an unknown membership revision |
| An added member fails while filling | Excluded like any member, still a non-voter: `S` keeps serving. The resync restarts when it returns, or the plan is aborted |
| A member of `S` fails | Ordinary decisions of `S`. The commit needs a majority of `S` without it; with `S = {A}`, losing `A` loses the data, a change or not |
| The resync source fails | The owner aborts; another in-sync member is the source, or the plan waits |
| Two runs on one chunk | One owns the chunk's plan at a time ([Stuck and repeated runs](#stuck-and-repeated-runs)) |
| A leaving member that missed the commit comes back | Before the settle it is still named by the value (a non-voter of `prev_voters`) and answers the register, which completing the commit may need. After the settle it names itself in an older value: a stale copy by `sync_id` ancestry, in no layout, its volume garbage to release |

## Operations

### Changing the number of mirrors

`rawstor object mirrors TARGET N`:

1. The object takes no resize while the operation runs, so no chunk appears
   with another width.
2. Every existing chunk is reconfigured, a bounded number at a time:
   - **grow**: the added slots (and a witness, when the new width is even) are
     placed on locations of weight > 0 in failure domains different from every kept
     member; impossible means that chunk fails and is reported, never placed
     under the policy ([MDS placement](mds.md#placement-function));
   - **shrink**: the executor chooses who leaves: members on weight-0
     locations first, then the fullest; never the only in-sync data copy. The
     operator may name the locations.

3. Once every chunk has `N` copies, finishing the operation sets the
   descriptor's policy `width` to `N`, so that a resize places its new chunks
   with it. An aborted operation leaves `width` as it was.

A member without an address, which [`--reconstruct`](mds.md#reconstruct--dr)
leaves for one it could not find, is replaced by any change of a chunk's
members. `N` equal to the width the object has does only that, and gives a
chunk of an even width the witness it lacks: a chunk that misses nothing is
skipped.

The witness follows the parity of the width: 2 → 3 replaces the witness by a
data copy in one change, 3 → 2 does the reverse, 1 → 2 adds a copy and a witness,
2 → 1 removes both.

### Healing by the client

An object opened for writing with no flags that meets a chunk with a member
without an address starts the change to its own width itself, once for the
open, beside its I/O. It leaves the width to the MDS (`width` 0), which takes
the one the object has as it starts the operation, so that the run does not
undo a change of the width that ended meanwhile. It needs `manage` on the object; a `close` cancels the
run ([Stopping a run](#stopping-a-run)). What cannot be replaced, and a
refusal, are logged and left for the next open. A member whose location is
known is not replaced this way, whether it answers or not.

The copy is made by the client, at `RAWSTOR_OPTS_COPY_RATE`, which by default
does not limit it.

### Resize

`rawstor object resize` is an operation too: the MDS places the new chunks at
its start and publishes the new size at its finish, so every chunk inside the
size has its copies, and a plan never meets one without them. It changes no
member, so it has no plans; the client that asks for it carries it out
([MDS design](mds.md#resize)). Both the owner of the object and an
administrator may start it.

### Migrating a disk

`rawstor object migrate TARGET --from LOCATION [--to LOCATION] [--chunk OFFSET]`
replaces, in every chunk of the object with a slot on the `--from` location,
that slot by one on another location (`S' = S − {A} + {B}`). A `LOCATION` is a
topology entry of the object's MDS, named by its URI; a URI that several
entries are at is refused:

- with `--to`, there; an explicit target that would put two members of a chunk
  into one failure domain is refused unless the operator says so;
- otherwise placed. With `stripe_width` K < all the destination is chosen
  **once for the object** (HRW keyed by the object id, as the pool itself is),
  so a K=1 disk moves as a whole to one location instead of being scattered chunk by
  chunk; with K = all it is placed per chunk.

The object stays open and writable; the VM is not stopped.

### Draining a location

```
1. WEIGHT=0 for the OST, restart it                 no new placement
2. rawstor location drain MDS LOCATION               every slot on it migrated,
                                                       one plan per chunk, bounded parallelism
3. rawstor location info MDS LOCATION                slots and version members left: done at 0 and 0
4. stop the OST                                     its entry goes: nothing refers to it,
                                                       an unfinished operation included
```

`MDS` is the `mds://` location whose topology has the entry; `LOCATION` names
the entry by its URI, as `rawstor location list MDS` prints it. A URI that
several entries are at does not say which one to empty, and is refused.
`rawstor location info mds://…` without
an entry keeps reporting the aggregate it reports now. Step 2 walks the objects
that `LIST` of the MDS reports for the entry ([MDS side](#mds-side)). It is resumable, and runs while the VMs run.
Versions on the location move with their chunks ([Versions](#versions)).

An `MDS` location that names an account ([accounts](accounts.md)) drains that
account's objects only, so that accounts can be moved one at a time; the entry
holds nothing only once a drain without an account has run. A run succeeds only
if the listing is empty when it ends: an object another operation holds is
skipped and reported, and so is one that only has versions there.

### Dead location

A chunk tells its members apart by their location, so no entry at the location
of a member is a destination: a server that replaces a dead one needs an
address of its own to take over the chunks of the dead one.

`--dead`, of `rawstor location drain` and of `rawstor object migrate`, is for a
location that will not come back: its members are left out of `S'` without
being asked, are never a resync source, and are not released. The commit still needs a majority of `S`, which the
survivors provide when the chunk had more than one voter; that majority also
fences any writer still reaching the dead location. A chunk whose survivors are not a
majority of `S` stays as it is and is reported. A one-copy chunk on a dead location
has no source: that is a data loss no mechanism repairs.

The check of the majority is made before a plan exists: with one voter, or two
without a witness, losing one leaves no majority, and a plan could not be given
up either, since its abort is a decision of the same voters. Such a chunk is
logged and counted as failed, and the command ends with `-ECANCELED`. The copy
on a dead location is not removed, and the MDS is told it is released: if the
location returns, the copy is one of a plan that is over
([a copy of an unknown plan](#idempotency)).

This is the `updatePlacement` of [the MDS API](mds.md#mds-api), for recovery
and rebalancing alike.

### Changing backend or metadata format

The backend of a copy is a property of its location: what a `file://`,
`lvm://` or `zfs://` location stores on directly, or what the `rawstor-ost`
behind an `ost://` location is backed by (*one copy per server*,
[Mirroring](mirroring.md#one-copy-per-server)). A move from a location backed by
`zfs://` to one backed by `lvm://` is an ordinary migration. Members compare the logical
size from `META`, not the physical allocation, so extent and volblocksize
rounding do not matter (F11).

The same holds for the `chunk_meta` format: the added member is `ALLOCATE`d on
a location served by newer software and writes its record in the newer format; the
register value is carried over by the decisions. There is no in-place
conversion tool. It needs from elsewhere:

- servers (`rawstor-ost`, `rawstor-mds`) upgraded before clients, and members
  at different format versions in one chunk while a change runs;
- after the first live installation, a capability bit of `HANDSHAKE` for each
  wire change, so that a server and a client that do not share it refuse each
  other instead of misreading a frame; until then a wire change is made in
  place ([Breaking changes](#breaking-changes)).

## Versions

A chunk's versions are native snapshots on the members that held it
([Versions](mds.md#versions-stage-2)); `versions[version_id].members` names
those locations.

- **Copy, before the member takes live writes** (step 2 above). Every added
  data member gets every version of the chunk, a witness none. The allocated
  blank volume is written with the oldest version's content (read through
  `SET_OBJECT(id, version_id)` from any member holding it), snapshotted
  natively as `s<version_id>`, then written with the next version, and so on.
  Versions are immutable, so no barrier is needed. The executor learns the
  versions by `LIST_VERSIONS` and their holders by `RESOLVE_OBJECT` of each. A
  resumed run copies again only to a member with no record of the register: one
  with a record was added after the copies were made, and takes live writes.
- **Each copy is compared with its source** once it is taken. A snapshot never
  changes, so this settles what it holds even if an earlier owner of the plan
  woke up and wrote the volume meanwhile. One that differs fails the attempt,
  so the member is not added; it is not removed by itself, since a late removal
  could take a later copy with it, but goes with the added member when the run
  gives the plan up after its attempts.
- **Publishing moves those records** in the same transaction that moves the
  layout: every added data member enters them, the leaving members go, so no
  record names a member that is about to be released; the release comes after
  it and destroys the volume with its versions. No version is created or
  removed while the plan is in flight, so these are all the versions the
  executor copied. Until then the records name no added member. Drain status
  counts version records, so it reaches 0 only after the publish.
- **The last copy of a version does not leave.** A change that adds no data
  member is refused (`-ETXTBSY`) if some version of the chunk is held only by
  members that leave. A version whose only holder is on a dead location cannot
  be copied: the chunk stays as it is until the version is removed.

The copy writes whole versions, not differences, and the live resync after it
rewrites every block again. On `zfs://` that breaks block sharing between the
snapshots and the live volume: every version costs its full size on the new
member. On `lvm://` (classic snapshots, each `-l 100%ORIGIN`) the cost is the
same as for any version. A native transfer for a move between two locations of the
same backend (`zfs send -i` between snapshots) avoids it and is an optimization
for later; it is the one place where a backend-specific mover pays off.

## MDS side

Stage 1 supplies durable membership storage, lookup and a minimal creation
path for testing register transitions with fixed targets. Stage 2 integrates
these primitives into the following operation protocol and production plans:

- an `operations` table, at most one row per object: the operation id
  (client-generated), what it asks for (`migrate --from L [--to D]`,
  `mirrors N`, or the drain of `L`), its state (`running`, `aborting`, `done`)
  and the chunks it failed on with their last error;
- a `plans` table, one row per chunk in flight: the operation, the
  chunk index, source, transition and final layout revisions, the phase, and its
  ownership: `owner` (a random id an executor draws once per run), `lease_until`
  and `generation`; written in the same transaction as the mutation, like
  `applied_mutations`;
- `OBJ_OPERATION_START` (creates the object's operation, or returns the one
  that asks for the same, `-EAGAIN` while another run holds it; another one is
  `-EBUSY`), `OBJ_OPERATION_ABORT`
  (state `aborting`), `OBJ_OPERATION_FINISH` (state `done`: with no plan
  in flight). A request about an operation names its id and is refused `-ESTALE` once
  the object has another one;
- `OBJ_PLAN_CREATE` (names the operation; places, records, and gives the
  plan to the caller, or answers with the one the chunk has, in an `aborting`
  operation too, so that whoever takes over can abort it: `-EBUSY` while
  another owner's lease holds, taken over with `generation++` once it lapsed),
  `OBJ_PLAN_RENEW` (extends the lease; answers the operation's state, so
  an executor learns of an abort), `OBJ_PLAN_PUBLISH` (publish the
  recorded final layout, update the chunk's snapshot member records and advance
  the object descriptor version),
  `OBJ_PLAN_CLOSE` (the members of the change are the chunk's only
  ones), `OBJ_PLAN_ABORT` (drops a plan whose abort was decided in the
  register), `OBJ_PLAN_RELEASES` (the copies the object's ended
  plans leave to be released) and `OBJ_PLAN_RELEASED` (one of them is gone). Every request that moves a plan on
  carries its `generation`; an older one
  is refused `-ESTALE`. All are idempotent
  ([Idempotent mutations](mds.md#idempotent-mutations)). A chunk plan in flight
  refuses a version and a removal of its object with `-EBUSY`, so these never
  meet a half-changed chunk on the MDS side. A resize is refused for as long as
  the object has an operation that is not `done`;
- immutable membership records keyed by object, chunk and revision,
  containing ordered layouts and voter sets. Plan creation persists source,
  add, joint, settled and abort bindings before any corresponding register
  accept. These records and the membership-aware `RESOLVE_OBJECT` are stage-1
  prerequisites; stage 2 adds production placement and operation ownership;
- placement of the slots a change adds is `place_chunk()` given the members the
  chunk keeps, by the slot each fills: the same hierarchical HRW over the
  backends in failure domains none of them is in, with the same key shapes (so
  a K = 1 disk is placed once for the object, not chunk by chunk). Placing a
  new object is the case with none kept; the witness follows the parity of the
  width the chunk ends up with. A missing member of a reconstructed
  chunk counts in the source quorum and occupies no target domain. When
  changing width or moving a member, keep the physical members that stay,
  reserve any explicit destination, then place replacements for unfilled
  target slots. Placement fails if there are too few eligible domains;
- `LIST` limited to one location: the objects that have a slot or a version
  member on a location of the topology, one row per object, paged by id (the location
  URI in the body of the request, `-ENOENT` for a location the topology does not have). It is what a drain
  walks; the slots of an object on the entry are then read from its layout
  (`RESOLVE_OBJECT`). The counts of slots and version members `rawstor location info`
  reports are a query of their own, with the drain status.

### Resolving slots during a change

Ordinary `RESOLVE_OBJECT` returns the published membership revision and its record
for bootstrap. Exact lookup uses object, chunk and revision
(a revision the chunk does not have returns `-ESTALE`) and returns
ordered targets, allocation kinds, current/previous voters and phase, with
TLS peer information. The slot carries the reference, not those contents.

For 2 → 3 mirrors, an example is:

| After | Ordinary open | Accepted revision | Ordered targets | Current / previous voters |
|---|---|---|---|---|
| Create and allocation | 40 | 40 | A, B, W | A, B, W / none |
| Add and fill | 40 | 41 | A, B, C, W | A, B, W / none; C is syncing |
| Commit | 40 | 42 | A, B, C, W | A, B, C / A, B, W |
| Publish | 43 | 42 | A, B, C, W | A, B, C / A, B, W |
| Close | 43 | 43 | A, B, C | A, B, C / none |

Add and joint revisions differ although their targets are identical. Epoch
advances independently. Publish makes the settled record the one of bootstrap,
but clients still read the register and complete any joint value encountered.
Publication alone never permits skipping a register round.

Close/abort reporting retires unused records atomically with plan progress.
Requests for a retired revision return `-ESTALE`; clients bootstrap from the
published record and reread the register. Cleanup is per chunk; plans retain
release targets and snapshots retain their own slots. After reconstruction, only the
observed revision published for each managed chunk is available.

### Reconstructing after loss of the MDS database

[`--reconstruct`](mds.md#reconstruct--dr) rebuilds the MDS database from
`LIST`, `META` and what is left of the database. Quiesce writers and migration executors before scanning.
The scan does not fence them, change promises, advance epochs, allocate
copies or schedule releases.

For each managed chunk, use the highest accepted ballot observed in the
scan. Preserve its revision, plan ID and phase. A single acceptance does
not prove a quorum decision. The published layout gives clients the
locations from which to read the register.

| Observed phase | Published slots | Voters | Previous voters |
|---|---|---|---|
| `settled` | source | source | none |
| `add` | source and target | source | none |
| `joint` | source and target | target | source |

Match each copy's local member bits by voter set UUID across phases.
Data slots precede witnesses, in scan order within each kind. An absent
member has a placeholder with no address. Missing votes in different sets
get separate placeholders because the scan cannot infer their overlap.
If the resulting list exceeds 255 slots, leave the chunk unpublished
even when both sets have a majority. For example, two sets of 171 voters
with 86 common responders need up to 256 slots (86 shared plus 85 missing
from each set). A scan with more responders may establish enough overlap to fit.
Placeholders count towards quorum but never enter the physical release
queue or the list of copies to delete. Upgrade clients before scanning
with missing members ([compatibility](mds.md#reconstruct--dr)).

The scan needs no majority. Clients still need the register quorums for
I/O. Rerun the scan with returning OSTs present to recover their addresses.

The operation, owner, lease and complete plan are only in the database,
and a reconstruct does not restore them. The MDS neither recreates them nor chooses an outcome. Renewal
of a lost plan fails with `-ENOENT`. The migration initiator must handle
the interruption, including cancellation where the register permits it.
While an observed `add` or `joint` remains published, the MDS rejects
new operations with `-EBUSY` before reserving any chunks. An unchanged
resize remains a no-op. The executor path for recovery remains to be
implemented. With a surviving database, lease expiry permits another
executor to take the plan over. Expiry alone cannot undo a decided commit.

## Executor

The mover is a client process that opens the chunk as one more writer: it needs
the proposer, the resync engine and the MDS access every writer has, and
multi-attach lets it run beside the VM's own process. It is a set of
`rawstor` subcommands (`object migrate`, `object mirrors`, `location drain`); a
balancer daemon over the same code would be a later consumer, not another
mechanism.

With mTLS the executor needs the data access of a writer (`SET_OBJECT`,
`READ`, `WRITE`), since it fills a new copy itself. A migration or a change of
mirrors takes a `manager` certificate of the account, or an `admin` one, which
has it for the objects of every account
([Security](security.md#roles-and-permissions-per-command)). An added copy
belongs to the account of the object, whoever runs the command.

- A bounded number of chunks in flight (`RAWSTOR_OPTS_RECONFIGURE_PARALLEL`); every step idempotent,
  so a killed executor is resumed by the same command from the plan in the MDS
  and the value in the register.
- Progress per chunk in `rawstor object chunks` (`adding`, `filling`,
  `committed`, `releasing`, `done`), with the plan's owner and the age of its
  lease, so that a stuck run is visible
  ([Stuck and repeated runs](#stuck-and-repeated-runs)).
- **Fill rate.** A syncing member records the ranges client writes covered, at
  most 65,536 disjoint ones; a write needing another is refused `-ENOBUFS` and
  the member is excluded ([Resync across processes](multiattach.md#resync-across-processes)).
  A slow sweep under random writes reaches that limit sooner, so throttling the
  fill too much makes it fail and start over. The fill is a resync, so
  `RAWSTOR_OPTS_COPY_RATE` bounds it, and the versions copied to the member
  with it ([Rate of a copy](mirroring.md#rate-of-a-copy)). The default is no
  limit, and a rate low enough to reach the limit above is the operator's to
  avoid until the record is coarser (ranges merged into fixed blocks once the
  limit nears), which is not part of this design.

## Idempotency

Two different things repeat, and each has its own guard:

- **A request whose reply was lost** is sent again by the same call: an MDS
  mutation keeps its `idempotency_key` across the retries of one call and the
  MDS replays the recorded result ([Idempotent mutations](mds.md#idempotent-mutations));
  a register request is answered with the member's record either way
  ([The register](multiattach.md#the-register-caspaxos)).
- **A step repeated by a later run**, or by an old owner that wakes up after its
  plan was taken over or finished, carries a new key or none. It is guarded by
  the state: the plan's phase in the MDS, and `plan_id`/`plan_gen`
  in the register value and the members' records. An idempotency key expires after a
  day; a drain may last longer, and its steps never rely on one across runs.

`plan_id` is a UUID the MDS draws at `OBJ_PLAN_CREATE`; `plan_gen` is the
plan's `generation`, raised by every takeover. A plan is identified by its
`plan_id`, and begins from the settled voter set `S` the chunk has. Plans are
told apart by equality, never by order: a decision carries its `plan_id`,
`plan_gen` and the name of `S` as its `source`, and is a function of the value
it finds:

| The value has | A decision of plan `q`, generation `g`, from the set `S` |
|---|---|
| its change already | nothing to do: the retry has succeeded |
| `plan_id = q`, `plan_gen ≤ g` | applies, and records `plan_gen = g` (a takeover is written into the register by its first decision) |
| `plan_id = q`, `plan_gen > g` | refused: the plan has another owner |
| another `plan_id`, settled, its `source` named `S` | applies (the first decision of a new plan) |
| another `plan_id`, anything else | refused: another plan has changed the members, or one is in flight; this one is over |

Every decision of a plan moves the set it started from, so a plan that is over
never finds `S` settled again: an abort writes a fresh revision over the old
voters, and a later plan starts from that. A surviving database and a
reconstructed one are the same to this rule
([Reconstructing](#reconstructing-after-loss-of-the-mds-database)).

| Step | Lost reply, same call | Repeated by a later run or an old owner |
|---|---|---|
| `OBJ_OPERATION_START` | replay | The operation id is generated once per command; a later run with a new id takes the running operation over if it asks for the same and the lease of the earlier one lapsed, `-EAGAIN` while it holds; `-EBUSY` for another ask |
| `OBJ_PLAN_CREATE` | replay; the reply carries the plan, its placement, `plan_id` and generation, which the caller needs to go on. `-ESTALE` once the plan has another generation | The chunk has a plan: its owner gets it again, another caller `-EBUSY` or, the lease lapsed, the plan under the next generation; never a second placement |
| `OBJ_PLAN_RENEW` | sets the lease again | `-ESTALE` for an older generation |
| `ALLOCATE` of an added member | `EEXIST`, and the new record names this plan: done (as for *resize*) | `EEXIST` with a record of **another plan** (the physical name `<id>/<offset>` is the same on a location a plan used before): the caller stops on that chunk without touching the copy, and the MDS decides what it is. A plan it finished or aborted left it: it is released with that plan's id (below) and allocated again, so a leftover is never adopted as a blank copy. A plan it is running, or one it does not know, is not released by this one: this plan is over, or the copy is kept and reported as described below under *A copy of an unknown plan* (`file://`: by the operator) |
| Version copy | a member with a record of the register is done; otherwise written again, an existing snapshot `s<version_id>` kept and compared | same: a snapshot that differs from its source fails the plan, and the next one starts from a new volume |
| Add, commit, settle, abort decisions | the register request is idempotent | the table above |
| Fill | restarts from scratch (F8) | same, under the new resync owner |
| `OBJ_PLAN_PUBLISH` | replay | A published plan answers success; an aborted one `-EINVAL` |
| `OBJ_PLAN_ABORT` | replay | A published plan answers `-EINVAL`: the register decided the commit, and the caller has missed it |
| Version records (publish) | in the publish's transaction | a published plan changes no record again |
| `RELEASE` of a leaving member or a leftover | `ENOENT`: done | see below |

**A release must not destroy a copy of a newer plan.** Two cases lead there. A
plan moves a chunk from `B` to `C`, `B` waits in `releasing`, and a later plan
places the chunk on `B` again: a late release from the first plan, by its
`releasing` retry or by an old owner, would destroy the new member. Or an old
owner of a plan wakes up, retries its `ALLOCATE` on a location where a newer
plan has just allocated a blank copy, and takes that copy for a leftover. An
epoch does not separate these, since a blank copy has not yet taken part in any
decision; the plan does.

So `RELEASE` carries a bound: a `plan_id`, nil meaning no bound (as every
`RELEASE` outside a reconfiguration sends: object removal, version removal).
The location removes the copy only if its record names that plan, or has no
decision yet (a copy no layout has published), under the record lock, and
answers `-ESTALE` otherwise. Every copy's record names a
plan: the one that allocated it (`ALLOCATE` writes it), or a later one whose
decision it accepted. A plan releases its leaving members with its own id, and
a leftover with the id of the finished or aborted plan the MDS says left it. A
copy allocated or named by any other plan does not match either. The MDS also
does not place a chunk on a location where a release of it is pending, so these
cases are rare, but the bound is what makes them safe.

**A copy of an unknown plan** is never removed by a bounded release.
After reconstruction, an unplaced copy can belong to a plan whose records
were lost. A missed slot may be the only copy of the data behind
a placeholder, so being placed by no layout is never a reason to release it.

On an OST, the [member digest](mds.md#space-and-the-member-digest) of its next
registration reports the copy, and the MDS reads its `META`. The copy's
summary decides:

| The copy's record | The MDS |
|---|---|
| Names the published voter set, by its set name in `source` or `target`, with `member` set, and the published record has a free placeholder of the copy's allocation kind | **Binds it back** under a new revision, below |
| Names the published voter set with `member` clear | Releases it: it is not a voter of that set |
| Belongs only to the `source` of a change whose `target` is the published set | Releases it: it was leaving, since every member that stays held the add value before the commit ([Commit](#the-change-as-register-decisions)) |
| Anything else: no summary, a set the published record does not carry, no free placeholder | Keeps it and reports it; the operator decides |

**Binding back is a new revision.** A published record is immutable like any
other, and clients cache it by revision, so the address is
never written into it. The MDS records a new revision with the same voter
sets, keeping their names and sizes, in which the copy's address fills one
placeholder; placeholders of one kind are interchangeable. A register decision
of that set's majority then installs it, as a health change does: it raises
the epoch, and the returning copy enters the value as a voter with the role
the [open's reconciliation](mirroring.md#local-membership-records) gives it:
in-sync if its `sync_id` and history are current, so that a copy that is the
only one left can serve, otherwise excluded until a resync from a current
member. A client holding the placeholder's record meets the new revision on
its next `-ESTALE`, resolves it and reaches the copy. The executor proposes
the decision and the MDS publishes the revision once it is decided; a decision that fails leaves the placeholder in place and is
retried.

On a `file://` location there is no registration and no digest. A plan that
meets the copy stops ([When a run gets stuck](#when-a-run-gets-stuck)), and
the operator checks the copy and removes it with an unbounded `RELEASE`, or
binds it back the same way. This is a known limitation, not a hazard: the copy
costs a stopped plan and an operator's action, never data. `file://` in an MDS
topology is a single-host configuration, and an old executor that outlives a
reconstruct there is the operator's own process on that host; fencing it like
an OST would need a registration that `file://` does not have.

## Stuck and repeated runs

An operation is the object-level request (`migrate`, `mirrors`, a drain reaching
the object), recorded in the MDS; its chunks are changed by per-chunk plans.
The register keeps the change safe whoever runs it; the MDS records keep it
orderly: one operation per object, carried out by one run at a time, and one
owner per chunk plan.

A run names the operation by the `operation_id` it draws, and holds it for a
lease of the plan's length, which every call about a plan of the operation
extends. The same request of another run is `-EAGAIN` while the lease holds;
once it lapsed, the operation passes to that run, under its `operation_id`, and
whatever the earlier one asks about it is `-ESTALE`. Its plans in flight pass
along under the next `generation`, with no lease, so that the earlier run can
neither renew nor move them.

**Ownership.** An executor draws a random id per run. It takes a chunk's plan by
`OBJ_PLAN_CREATE`. A plan that another run owns, whose lease holds, is
`-EBUSY`; one whose lease ran out passes to the caller, which raises the plan's
`generation`. The lease (60 s) is renewed while the executor waits for the fill,
which is the one long step, and before the commit. It marks a plan as having a
live owner, so that no other run does the same work; the register is what keeps
the data safe, a lapsed lease only lets a second run in, which repeats steps
that are idempotent and which the first, if it wakes up, finds out by
`-ESTALE`. The plan's owner is
also the resync owner in the register; a new owner takes the resync over only
after the register's own lease of the previous one ran out
([Resync across processes](multiattach.md#resync-across-processes)), so two
executors never sweep one member at once. An executor that wakes up after losing
a plan gets `-ESTALE` from the MDS on its next request about it, its register
proposals lose to higher ballots or find their change already made, and it
drops the chunk. A lapsed lease permits takeover. With the MDS database
intact, an unattended plan stays pending until an executor resumes or aborts it,
or [the MDS ends it](#plans-the-mds-ends).

### Running a command again

| Second run | Result |
|---|---|
| The same command while the first runs | Waits for the operation, up to two minutes, then fails with `-EBUSY`, leaving it to the first. The work is not shared on purpose: `RAWSTOR_OPTS_RECONFIGURE_PARALLEL` is the way to go faster |
| The same command after the first died | Resumes: waits for the lease of the operation to lapse (60 s at most), takes it over, then its plans and the chunks not started. Once [the MDS has ended](#plans-the-mds-ends) the plans, about two minutes after the death, it is a new operation |
| The same command after the first finished | Nothing to do: no chunk has a slot on `--from`, or every chunk has width `N`. Exit 0 |
| Another operation on the object (`--to C` while `--to B` runs, `mirrors 3` while `mirrors 2` runs) | `-EBUSY`, naming the running operation. It is aborted first, or waited for |
| A run that ends with chunks it could not change | A `mirrors` operation is aborted and finished, leaving `width` as it was; `migrate` and `drain` are finished. Either way the object takes a resize again |
| Ctrl-C | See [Stopping a run](#stopping-a-run) |
| A drain of `L` reaching an object whose operation removes `L` (`migrate --from L`) | Counts it as covered and goes on: the operation empties `L` |
| A drain of `L` reaching an object with another operation | Skips it, reports it, and comes back to it on its next pass |
| Two drains of one location | The same command twice: the second waits, as above |
| Version, removal of the object | `-EBUSY` while one of its chunk plans is in flight (created, not closed); allowed between chunks. A scheduled snapshot retries |
| Resize of the object | `-EBUSY` until the operation is `done` |

### Stopping a run

The command runs in the foreground, and the first `SIGINT` (Ctrl-C) or `SIGTERM`
stops it cleanly; a second one leaves at once.

- No chunk is started after the signal.
- A chunk that has not reached its commit is given up: the conditional abort
  decision, `OBJ_PLAN_ABORT`, then the added members' volumes are released.
  The chunk is as it was. A current, readable source data copy must accept
  the abort before the other voters; a recovering or LOST copy cannot satisfy
  this check. If no such copy is available, or the abort does not reach a
  majority of the old voters, it fails: it is logged, and the plan and added
  copies stay for recovery and another run.
- A chunk whose commit was decided is finished (publish, settle, close,
  release), as a decided commit cannot be undone. The command may take a few
  seconds after the signal for that.
- A run that leaves chunks unchanged ends its operation: a `mirrors` operation
  is aborted and finished, so that `width` stays what it was; a `migrate` is
  finished, with the chunks moved so far left moved. The exit status is
  nonzero and the chunks left as they were are counted. Moving back is another
  `migrate`. A signal that comes too late to leave any chunk unchanged lets
  the run succeed.

A run that cannot be stopped this way (`SIGKILL`, a lost host) leaves its plans
until their leases lapse. Running the command again resumes them; the plan of
a chunk is not held against the operator longer than that.

### What the MDS cleans up

A run that dies leaves its operation, and the object refuses another one and a
resize until it is finished. The MDS finishes it by itself once no plan of it
is in flight and its lease lapsed a whole lease ago, counted from its own
start at the earliest: a `migrate` with the chunks moved so far left moved, a
`mirrors` with the new `width` if every chunk has it and as an aborted one
otherwise. A `resize` has no lease and stays until it is run again.

A plan in flight takes a register decision to end: the same command run again
resumes it, and a lease later [the MDS ends it](#plans-the-mds-ends).

### Plans the MDS ends

A plan of a dead run is ended by the MDS and the OSTs together, so that it
waits for no command. Neither can do it alone: a run may have died after a
majority accepted the commit and before it published, which the MDS database
does not show, and one OST cannot tell from its own record whether a majority
holds the commit. So the MDS proposes and the members accept, each in its own
copy. The MDS connects to no OST, and no OST connects to another.

**When.** A plan in flight of an operation whose lease lapsed a whole lease ago,
counted from the start of the MDS at the earliest, as for
[an abandoned operation](#what-the-mds-cleans-up). Until then the same command
resumes it. The MDS takes the operation over as a later run does
(`generation++` of its plans, under an id of its own) and renews the lease of a
plan while it works on it, so an executor that wakes up is `-ESTALE` and a later
run waits for the operation, as for any other. A plan the MDS cannot end is let
go of: a run takes it over at once, and the MDS tries it again a lease later.

**What is decided** is what an executor that gives the plan up decides
([Completing a commit](#completing-a-commit)): the abort revision over the
voters `S`; or, when the joint value of this plan is found, the commit again on
the added members and then on `S`, the publish, and the settle on `S'`. Nothing
is copied: a commit is proposed only once the added members are filled. Then
the plan is closed or aborted as by an executor, the copies it leaves are
release debts ([Releases an OST collects](#releases-an-ost-collects)), and the
operation is finished as an abandoned one. The decisions and the recovery of
local roles are the code the executor runs, with another transport, not a
second implementation of them.

**Transport.** The MDS runs the proposer (`rawstd::caspaxos::Proposer`) with a
random proposer id. A request to a member is held in memory until its OST asks
for it:

| Command | Direction | Carries |
|---|---|---|
| `OST_BALLOTS` | OST asks, every heartbeat interval | the OST's id and a cursor; answered with a page of requests: plan, object, chunk, and a `SYNC_PREPARE` or `SYNC_ACCEPT` body |
| `OST_VOTE` | OST answers | the plan, the ballot, and the `SYNC_*` reply: whether it was taken and the copy's record |

A request is handed out once. The OST applies it to its own copy exactly as one of a writer
(`Slot::sync_prepare()`, `Slot::sync_accept()`: the record's lock, the epoch
raised under the writes in flight, the record persisted before the answer). A
copy it does not have answers `-ENOENT`. An OST asks about its own id only. The
witness the MDS hosts is asked directly.

A request unanswered for three heartbeat intervals counts as an unreachable
member. With the default interval of 10 s an abort takes tens of seconds, and
completing a commit about a minute.

**Safety.** The MDS is one more proposer of the register: it races writers and a
woken executor by ballots, as they race each other. It persists nothing of a
round: after a restart it starts again with a ballot above what the members
report. It publishes the abort or the settled layout only after the register
decided it.

**What it changes in trust.** An OST writes its copy's record as the MDS asks,
not only removes the copies the MDS names. It accepts only a value that names
the plan of the request.

**What it does not end.** A chunk whose majority is not on registered OSTs
waits: for the members to come back, or for a run. So does a commit that was
found and cannot be completed, an added member being away. That includes members at
`file://` locations, which have no server to ask. A database restored by
[reconstruct](#reconstructing-after-loss-of-the-mds-database) has no plan
records and ends nothing.

### Releases an OST collects

A copy that a closed plan's leaving member or an aborted plan's added member
left is normally released by the executor. What it could not release, the OST
releases itself: while registered it asks the MDS every heartbeat interval
(`OST_RELEASES`), removes each copy and reports it (`OST_RELEASED`). The MDS
does the same for the witness it hosts.

The record of the copy does not tell whether it is the one that is owed: a
member that missed the commit names an earlier plan, and a bounded `RELEASE`
answers it `-ESTALE`; a blank copy a newer plan has just allocated names none.
So the OST takes the lock of the copy's record and only then asks the MDS
again about that one plan. While the MDS lists the release, it places no copy
of the chunk on that OST, so the copy under the name is the one left behind.
`ALLOCATE` takes the same lock: a release reported while the OST is removing
the copy lets a new plan place one there, which is created after the removal.
A `file://` location has nobody to do this: its copies wait for a later run.

A copy of a plan the MDS does not know is in no list and is never removed this
way ([A copy of an unknown plan](#idempotency)).

### When a run gets stuck

| Situation | What happens | What the operator sees and does |
|---|---|---|
| Executor killed, host lost | Writers go on (the added members stay non-voters, excluded once the resync lease runs out). The object refuses version and removal while its plan is in flight, and resize until the operation is done, which the MDS does by itself [once no plan is in flight](#what-the-mds-cleans-up) | Run the command again: it resumes the plans once their leases lapsed. Left alone, [the MDS ends them](#plans-the-mds-ends) and finishes the operation: chunks not committed are as they were |
| Executor hung (stopped process, blocked I/O) | Its renewals stop: the same as killed for everyone else. When it wakes up it is refused (`-ESTALE`) and exits | As above |
| The fill never completes (the added member keeps failing; `-ENOBUFS` under random writes, [Executor](#executor)) | An attempt ends after three resyncs given up, or a minute with the added member out of reach; after `RAWSTOR_OPTS_RECONFIGURE_ATTEMPTS` (3 by default) the executor aborts that chunk's plan and goes on with the next chunk | The command ends with the failed chunks listed and a nonzero exit; the object is not blocked by them |
| No location satisfies the placement | `OBJ_PLAN_CREATE` fails for that chunk; recorded the same way | Add capacity or relax the operation (`--to`, the failure domain), run again |
| An added member does not accept the commit, or a writer left it out after its fill | The executor sends nothing to `S`, the commit is void; it retries, then counts it as a failed attempt | As for a failing fill |
| `S'` loses its majority after the commit | The chunk is not writable, as after any lost majority; the plan stays committed and cannot be aborted | Bring the members back; the run resumes and publishes |
| The MDS is unreachable | Plan creation, renewal and publish wait with backoff. A lease is counted by the MDS and survives its restart, so an executor that could not renew during an outage may find its plans taken over when the MDS is back | Nothing; the run goes on, or another one has taken over |
| A leaving location cannot be released (dead, unreachable) | The plan stays in `releasing`; the layout and the version records no longer name it, so drain status is 0. Its OST releases the copy [once it is back](#releases-an-ost-collects), a later run of an operation on the object may too. The pending release keeps the location's entry in the topology until it is done | Bring the location back. There is no command that drops the release of a location that is gone |
| An `ALLOCATE` meets a copy of another plan | The executor stops on that chunk without touching the copy and records the error in the operation. On an OST the MDS binds the copy back or releases it after its member digest reports it ([A copy of an unknown plan](#idempotency)), and a later run goes on | On a `file://` location, or a copy the MDS keeps and reports: check the copy, bind it back or remove it with an unbounded `RELEASE`, run again |
| Settle fails (`S'` briefly short of a majority) | Retried. Until it succeeds every decision needs both majorities ([Completing a commit](#completing-a-commit)); a published plan is finished with a majority of `S'`, the rest of it out of reach | Nothing |

## Breaking changes

There are no live installations ([Compatibility stance](mds.md#compatibility-stance)),
so none of these needs a compatibility layer; each is listed so that the stages
know what they break, and test stands know what to rebuild.

| Area | Change | Who breaks | How it is handled |
|---|---|---|---|
| Wire: `RawstorFrameConfig` | Adds `revision`, `phase`, `plan_id`, `plan_gen` and the `source`/`target` summary; keeps one local synchronization role. No roster or voter masks | Old and new clients/servers, plain targets included | Changed in place, no capability bit; update `META` and `SYNC_*` sizes together |
| Wire: `ALLOCATE` | Carries the `plan_id` for the local allocation | Old clients creating copies on new servers | Changed in place |
| Wire: `RELEASE` | Carries a `plan_id` bound, nil meaning none | Existing callers send nil | Existing behavior for unbounded removal |
| Wire: epoch 0 | Already refused by a member with a recorded epoch | Clients omitting epoch | Reconfiguration refuses slots without a register |
| Wire: `RESOLVE_OBJECT`, `RESOLVE_MEMBERSHIP` | The published membership for bootstrap, and an exact lookup by object, chunk and revision; each returns targets, voter sets and phase | Clients/MDS using different reply layouts | Land with durable membership records in stage 1 |
| Wire: new opcodes | `OBJ_OPERATION_*`, `OBJ_PLAN_*` | Old servers answer `-ENOSYS` | Stage 2 orchestration |
| Record on members | Revision reference, plan guards and the summary; retain local role, allocation kind, common register fields and ballots. The same `META_FORMAT_VERSION` 1 in the `file://` meta file, the LVM tag and the ZFS property alike, with the fields added | A record written before the change is unreadable, and an old binary cannot read a new one | None: there are no live installations, and test stands recreate their objects |
| Record size | Fixed: a revision, a phase, a plan id, two set names of a revision each, four sizes and two bits; validate `META_MAX_SIZE` on every backend | No 16-slot mask or 15-member at-rest limit | Check transition sizes against client/MDS protocol limits |
| MDS database | Immutable membership bindings, retained layouts, publication and retirement state in stage 1; ownership and operation tables in stage 2 | Requires a new schema version | Reconstruct rebuilds the published membership from the slots |
| C API and ABI (`<rawstor/target.h>`) | Local config gains revision and plan guards, not a peer vector; MDS APIs expose membership records | Consumers and Python bindings need corresponding updates | ABI/soname handling and bindings updated with the final encoding |
| API semantics: member order | Indices address the resolved MDS layout or plain URI list; no extra persistent membership positions | Register API and CLI consumers using indices | CLI assembles configuration from local records and MDS membership; backend acceptance is local |
| API semantics: `width` | Current redundancy comes from MDS membership; copy metadata width is not compared for managed opens | Callers treating local width as current redundancy | Document distinction; size and chunk size remain validated |
| API semantics: `-EBUSY` | Version and removal refused while a chunk plan is in flight, resize while the object has an operation | Scripts and scheduled snapshots | Document retry behavior |
| Contract: MDS after open | Resolve an unknown membership revision before using it, including a voter-only change with unchanged addresses | Deployments assuming MDS is needed only at open | Pause acknowledgements until resolved; cached membership supports ordinary I/O |
| Documentation | MDS owns membership; slots keep a revision reference and a quorum summary; reconstruct preserves the observed membership and phase | Planned migration and recovery sections in `mds.md` | Keep both documents aligned in this change |

Stage 1 delivers the slot reference and summary, durable MDS bindings,
resolution protocol and client quorum changes together. Servers are upgraded
together with clients: the wire changes in place, without a capability bit,
and a member record written before the change is not read, so the binaries
and the objects of a test stand are replaced together.

## Permissions and capacity

- **Who may do what** ([Accounts](accounts.md)): changing the number of mirrors
  of an object and migrating it are operations on the object, allowed to its
  owner like resize; a migration may name the location it leaves and the one it
  goes to. The `DRAIN` operation is allowed to the provider administrator only.
  Each versioned
  `RESOLVE_OBJECT` uses the ordinary object authorization and returns slots only
  for the requested chunk of that object.
- **Capacity.** Adding mirrors multiplies the space an object takes; copied
  versions take their full size on the new member ([Versions](#versions)), and
  a migration holds the space of the added members until the release frees the
  old ones. Account quotas are separate, not yet designed work
  ([Security](security.md)); when they exist, the added members count against
  the owner and a change that would exceed the quota is refused before
  `OBJ_PLAN_CREATE`.

## Tests

Each stage is tested at the layer it adds, through existing interfaces:

- stage 1: a one-member chunk refuses epoch 0 once recorded and a running writer
  adopts a new member; replacement of a copy, `{A}` → `{B}`, 2 → 3 with the
  witness swap, 3 → 2, all under a writer process; an added member excluded and
  rejoined stays a non-voter; executor killed at every step; a commit sent to
  the added members only (void) and to a minority of `S` (carried or
  superseded); an abort that meets the commit completes it; a writer and a
  proposer that missed the commit; the ASAN stress shape used for resync.
  Verify local records contain no peer identities, member vectors or voter
  masks. Health changes preserve revision and work with cached membership
  during MDS outages; an unknown revision pauses I/O. A voter-only change
  with unchanged addresses still selects a distinct revision. Local-role
  recovery cannot drop joint quorums or promote non-voters.
  Every holder of a revision reports the same summary. Lose the database
  during add, joint and settlement. Check that reconstruction preserves
  the observed revision and phase, changes no register and schedules no
  releases. Missing voters keep their place in each quorum.
  Reconstruct with A and a witness while data voter B is away, then lose A:
  when B's OST registers, B is bound back to its placeholder under a new
  revision, never released, and a client holding the placeholder's record
  gets `-ESTALE` and resolves the new revision; B is in-sync if no write
  reached A after reconstruct, otherwise excluded and the chunk waits for a
  current data copy.
  A returning leaving member is released, a returning copy with no summary
  is kept and reported;
- stage 2: added-slot placement respects kept failure domains and K=1 locality;
  plan rows, ownership generations, idempotency, one operation per object,
  `-EBUSY` rules, publication and close/abort retirement. Test online open
  between create/add and publish/close, old revisions after another chunk
  advances the counter, and a repeated close report. With the database
  intact, exercise both-quorum completion. With it lost, check that the initiator
  observes the lost lease and handles the interrupted change;
- stage 3 also: every step repeated after a lost reply and by a second run; a
  decision of an old owner and of a finished plan refused by the register; a
  release from an old plan of a member placed there again by a newer one
  (`-ESTALE`, the copy kept); an allocation that meets a leftover, and an old
  owner's allocation that meets a newer plan's blank copy (left alone);
  two runs of one command sharing an object, a run stopped
  (`SIGSTOP`) and continued after another took over, Ctrl-C with chunks on
  both sides of the commit, the attempt limit on a fill that keeps failing;
- stage 3: end to end, `migrate` and `mirrors` under vhost-like writes;
- stage 4: drain of a live and of a dead location in a multi-location topology,
  `ost://` and `file://` entries alike.

## Implementation stages

0. **Preparation.** Test and document `weight 0`; the MDS query of slots and
   version members by location.
1. **MDS membership and the slot summary.** Implement immutable MDS
   membership records and exact `RESOLVE_MEMBERSHIP` by revision. Add the revision, plan
   guards, the phase and the `source`/`target` summary to
   local slot records, without
   peer rosters. Update client configuration, voter-based and joint quorums,
   width handling, local-role recovery, fencing of leaving slots and bounded
   release. Rebuild membership from a read-only scan of the slots.
   Test live changes against durable MDS records and against a lost
   database. Upgrade servers before clients.
2. **MDS plans.** Add ownership leases, generations, placement and operation
   commands around stage-1 membership records. Include atomic publication,
   close/abort retirement and `-EBUSY` rules.
3. **Executor and CLI.** `rawstor object migrate`, `rawstor object mirrors`,
   join and resume, cancellation, the attempt limit, per-chunk progress.
4. **Drain.** `rawstor location drain` (with `--dead`) and its status in
   `rawstor location info`; removal from the topology.
5. **Versions.** Copy before the commit; drain no longer blocks on them.
6. **Backend and format.** Verification of migration across zfs, lvm and file;
   mixed format versions in one chunk; the protocol version handshake.

Stage 1 is the substance; the rest is policy, bookkeeping and tools.

## Open questions

- **Many chunks, one plan.** A plan per chunk is simple and resumable; an object
  of thousands of chunks may want a coalesced record.
- **Coarser resync record** for a fill paced to a low rate (see *Executor*).
- **Automatic rebalancing** by weight is a consumer of `migrate`, not part of
  this design.
