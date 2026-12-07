# Changing a chunk's members: mirror count, migration, drain

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is this
document's own numbering (see [Implementation stages](#implementation-stages));
[MDS design](mds.md) and [Mirroring](mirroring.md) number theirs separately.

| Feature | Stage | Status | Where |
|---|---|---|---|
| Weight 0 keeps a location out of every new placement (data and witness) | 0 | ✅ | `mds/src/placement.cpp`; no end-to-end test, not documented for operators |
| Topology refuses to drop a location that still holds chunks or version members | — | ✅ | `mds/src/store.cpp` |
| List the locations of an MDS topology | 0 | ✅ | `LIST_LOCATIONS`, `rawstor location list`, `rawstor_location_topology()`, pyrawstor `Location.locations()` |
| List the objects with a slot or a version member on one location | 0 | ✅ | `LIST` of an MDS limited by a location URI: `mds/src/store.cpp`, `rawstor object list --held-by`, `rawstor_location_list_held()`, pyrawstor `Location.objects(ost_id=)`; [MDS side](#mds-side) |
| `plan_seq`/`plan_gen` in the value; `RELEASE` bounded by `plan_seq`; a leftover never adopted | 1 | ❌ | [Idempotency](#idempotency) |
| A one-member chunk keeps a register; epoch 0 refused once recorded | 1 | ✅ | [One copy](#a-one-copy-chunk); `src/target.cpp` (`initialize_members()`), `src/slot.cpp` (`Admission::admit()`) |
| MDS-owned immutable membership records; plan sequence, membership phase and local roles on slots | 1 | ❌ | [Membership and local slot records](#membership-and-local-slot-records) |
| Empty-database reconstruct from local slot evidence, including unfinished migration | 1 | ❌ | [Recovery](#reconstructing-after-loss-of-the-mds-database) |
| Quorum over voters; joint decision for a change of voters | 1 | ❌ | [The change](#the-change-as-register-decisions) |
| A running writer follows a member change (`-ESTALE`, refresh `RESOLVE`) | 1 | ❌ | [Following a change](#how-a-writer-follows-a-change) |
| Placement of added slots next to kept ones | 2 | ❌ | [MDS side](#mds-side) |
| MDS operation and plan records, ownership leases, `OBJ_OPERATION_*`, `OBJ_RECONFIGURE_*` | 2 | ❌ | [MDS side](#mds-side) |
| Executor and CLI: `rawstor object migrate`, `rawstor object mirrors` | 3 | ❌ | [Executor](#executor) |
| `rawstor location drain`, drain status in `rawstor location info`; replacing a dead location's slots | 4 | ❌ | [Draining a location](#draining-a-location) |
| Versions copied to a new member | 5 | ❌ | [Versions](#versions) |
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
- **Slots describe themselves; MDS assembles membership.** An OST stores
  local data, roles, register ballots and recovery evidence for its own slot.
  It neither stores peer identities nor contacts other OSTs. MDS owns the
  assembled layouts and membership records, which `reconstruct` must be able
  to rebuild from surviving slot records. A backup of the old MDS database
  is not a prerequisite. Ordinary cached I/O stays independent of MDS.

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

Missing, and stage 0: a test of the whole path (create and resize against a
topology with a zero-weight location) and the operator documentation of `0`.

No separate *decommissioned* mark is needed. A location that is dead is drained
like a live one, except that it is not asked and not released
([Dead location](#dead-location)); weight 0 already keeps placement away from it, and
once no chunk refers to it, removing it from the topology is accepted. The
migration sequence with a `fence` watermark and a *decommissioned* mark is not
used: a member change is fenced by the register epoch of the chunk, and
`revision` is not a fence ([MDS design](mds.md#revision)).

## Membership and local slot records

### Ownership and the reference stored on a slot

The OST stores slots and answers requests about the addressed slot. It does
not resolve membership, choose a quorum, contact another OST, or store another
OST's identity. This applies equally to file, LVM, ZFS and SQLite witness
backends. Peer `ost_id` values, peer addresses, layout revisions, member
vectors, voter bitmasks and `prev_voters` belong to MDS and clients.
An OST's own registration identity is separate from slot metadata.

Each slot's `META` contains its account, spec, local allocation kind
(`member_role`: DATA or WITNESS), state, writer count, and register record:
`promised`, `accepted`, `epoch`, `sync_id`, its history, `resync_owner`, and
its own synchronization `role`. Reconfiguration adds the local guards
`plan_seq`/`plan_gen`, a small `membership_phase` enum and the local recovery
fragments described below. There is no separate membership identifier.

**A layout `revision` is not needed on an OST.** It orders MDS layout and
object changes; the epoch fences writes. To find the membership associated
with an accepted value, the client uses `(plan_seq, membership_phase)` within
that object and chunk. The sequence already guards the plan's operations;
the phase distinguishes ADD, JOINT, SETTLED and ABORTED. The initial fixed
membership is `(0, INITIAL)`. Plain targets also use zero plan fields and
INITIAL, but use their explicit URI list rather than MDS resolution.

`membership_phase` has fixed values: INITIAL = 0, ADD = 1, JOINT = 2,
SETTLED = 3 and ABORTED = 4. A nonzero plan sequence cannot use INITIAL.
A blank allocation may already carry its allocation plan guard, but has no
accepted membership until its first register accept; it is not a voter merely
because `ALLOCATE` succeeded.

MDS persists the immutable binding for every pair before it can be proposed.
The slot stores and returns the sequence and phase without resolving them or
knowing any peers. `membership_phase` describes the accepted register value,
not the executor's progress: finalizing a plan in MDS does not change it on a
slot. `plan_gen` fences an old owner; it is not part of the membership key,
so takeover preserves the meaning of the accepted pair. Health-only changes
preserve both sequence and phase while advancing epoch as needed.

### Immutable membership records in MDS

For each object and chunk, MDS retains the following immutable record under
`(plan_seq, membership_phase)`:

| Field | Meaning |
|---|---|
| `revision` | Revision of the ordered slot layout, allocated from the object's existing counter. Several membership records may use the same layout. |
| `members[i].target` | The slot target at index `i`; topology identities and peer verification information are resolved by MDS for the client. |
| `members[i].member_role` | DATA or WITNESS, including unreachable members. |
| `members[i].voter` | Whether the member belongs to the current voter set. |
| `prev_voters` | The previous voter set during a joint commit, expressed in this record's layout. Empty after settle. |
| `plan_seq`, `membership_phase` | The per-chunk plan sequence and INITIAL, ADD, JOINT, SETTLED or ABORTED phase selecting this immutable record. |

The source membership retains its original pair, possibly from an earlier
plan. Plan `q` introduces `(q, ADD)`, `(q, JOINT)`, `(q, SETTLED)` and
`(q, ABORTED)`; the aborted record uses the source layout and voter set.
Add and joint may share a layout while having different voters. A plan claim
changes generation, not these bindings. MDS must never mutate a record to
make an accepted pair mean something else. Publishing a layout or updating a
plan's progress is not evidence that a register decision was accepted.

The full client configuration combines this membership record with the common
register fields and a vector of local synchronization roles. Only that vector
lives in `MirrorConfig`; each slot receives its own `role`. An unavailable
slot's allocation kind and voting eligibility come from MDS, not from guessing
its role from another slot's `META`.

The ordered layout keeps data slots first and witnesses last, preserving the
relative order of retained members within each group. Replacing a witness can
put two witnesses at the end temporarily. Indices are client/MDS addressing
conventions. A slot may persist its own position for reconstruct; backend
acceptance never uses it to find, validate or contact another slot.

A managed create persists the `(0, INITIAL)` binding before allowing writes.
Existing fixed-membership managed slots require that binding to be recorded
from their published MDS layout before migration is enabled. A slot refuses
a change of accepted membership pair without a strictly higher epoch, just
as it refuses a local role change at the same epoch. The common-field match
used to reconstruct local roles includes `plan_seq`, `membership_phase` and
`plan_gen`; equal ballots or epochs cannot merge different configurations.

- **`N` is the number of voters in the referenced MDS record.** A non-voter
  receives writes and resync according to its local synchronization role but
  never counts in a quorum. Excluding a voter affects availability, not `N`.
- **Only reconfiguration changes `(plan_seq, membership_phase)` and voting eligibility.**
  Degrade, reconnect, rejoin and recovery-owner changes preserve them. An
  added member excluded and rejoined remains a non-voter.
- **Roles are IN_SYNC, SYNCING, EXCLUDED and HEALING.** HEALING receives client
  writes and a protected RESYNC sweep but serves no reads. It retains voting
  eligibility from MDS; healing a non-voter cannot grant it a vote. Every local
  role change and every membership-pair change requires a higher epoch.
- **`width` is derived by the client** from DATA voters in the membership
  record. MDS-managed opens do not compare persisted copy widths (F11), and
  OSTs do not derive or rewrite width from a member list. Size and chunk size
  are compared as before. The persisted width remains allocation metadata,
  not authority for current redundancy.
- **Plain targets** retain URI order and the optional trailing witness rule.
  They use `(0, INITIAL)` and the existing local-role protocol. Online
  reconfiguration requires MDS-managed membership.

**Size.** Local records stay fixed-size with respect to the number of members;
`META_MAX_SIZE` (1024 bytes) must cover membership phase, plan guards and
bounded local recovery fragments on all backends. There is no 16-slot persistent bitmask and no resulting 15-member
at-rest limit. MDS/client encodings must respect the protocol's existing index
and width limits; validate transition size before starting a plan.

### Local evidence required by reconstruct

MDS is the normal lookup service, not the only copy of information needed to
recover a membership. Before enabling reconfiguration, stage 1 must add
bounded per-slot recovery fragments for the current stable membership and
any one unfinished transition. They describe only the addressed slot:

- object/chunk identity, allocation kind and its own position in each layout
  it participates in; the scan endpoint supplies its location and the OST's
  own registration ID, so no peer ID or address is stored in the slot;
- source membership pair, transition `plan_seq`, and its own membership and
  voter eligibility in source, add, joint, settled and aborted configurations;
- common cardinalities sufficient to reconstruct quorum denominators and
  data/witness widths, including old/new voter intersection sizes. Counts
  must preserve missing votes; a scan must never shrink `N` to responders;
- local allocation/plan high-water marks and retirement evidence sufficient
  to reject delayed owners, allocations and releases after database loss.

These are local descriptions plus quorum sizes, not a peer roster. MDS/client
code interprets them; the backend persists and returns the addressed slot's
fragment. All copies of common facts must agree. Conflicting or incomplete
facts keep the affected chunk unavailable; guesses are not recovery.

Persist fragments on every slot participating in the next membership accept
before sending that accept, including leaving slots and witnesses. Every
quorum that could decide a transition must retain enough common recovery
facts to interpret that decision after MDS loss. A prepared fragment is not
an accepted register value: allocation, prepared metadata and plan progress
never prove that add or commit was decided. Acceptance must require the
matching local fragment to be durable. Initial create has the same obligation.

Keep source and transition fragments until a stable settle or abort is
confirmed. Garbage collection must preserve enough stable evidence on the
surviving quorum before releasing old slots, and sufficient high-water marks
before forgetting an abandoned allocation. Local register updates and recovery
fragment persistence must be crash-consistent on every backend.

The assembled record includes unavailable positions with unknown addresses
where their records cannot be scanned; quorum counts remain those recorded
before failure. A returning slot supplies its own identity and position and
is checked against the recovered configuration before rejoining. Recovery
must be able to resolve all responsive members needed for the old and new
quorums; otherwise that chunk waits for the missing evidence or members.
Missing peers do not become implicit votes or a newly invented smaller set.

The exact bounded encoding and durable update/retirement protocol are
stage-1 work, to be verified against `META_MAX_SIZE` and backend atomicity.
They must support the recovery cases below before migration is enabled;
storing only a plan sequence and phase does not satisfy this contract.

### A one-copy chunk

The commonest migration is a one-copy disk (`zfs://` → `lvm://`). A running
writer of it has to be fenced and has to learn of a new member, so the width of
a chunk makes no difference to its register:

- a one-member chunk keeps a register like any other: creating it records epoch
  1, the member's role and a `sync_id` (`initialize_members()`), and the writer
  stamps its writes with the epoch;
- a member whose record has an epoch refuses a request that carries epoch 0
  with `-ESTALE`; epoch 0 is legal only for a copy with no record;
- on `-ESTALE` a one-member writer reads the value from its one voter (a
  majority of one) and adopts it, through the same path as a mirrored one.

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
selected by the accepted `(plan_seq, membership_phase)`, not arrays sent to OSTs. A register
decision changes that pair and each addressed slot's local fields. Clients
compute quorums and orchestrate requests; the backend only accepts and fences
its local record.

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
    X->>M: OBJ_RECONFIGURE_BEGIN: persist layouts and immutable memberships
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
    X->>M: OBJ_RECONFIGURE_FINALIZE: layout = S', leaving members out of version records
    X->>S: decide settled membership on S'   [majority of S']
    X->>M: record settle, retire this chunk's old and transition layouts
    X->>S: RELEASE the members that left
```

1. **Begin.** The MDS places the added slots and persists the plan with both
   new layouts and all membership records needed by add, joint commit, settle
   and abort before replying. Ordinary opens still get the published
   layout (see [Resolving slots](#resolving-slots-during-a-change)).
2. **Allocate** blank copies on the added locations (a witness is a minimum-size
   volume, as today), each record naming the plan's `plan_seq`; a copy left
   there by another plan is released first ([Idempotency](#idempotency)).
   Versions, if any, are copied now, before the copy takes live writes
   ([Versions](#versions)).
3. **Add.** A decision of the voters `S` selects the add membership pair. The
   MDS record includes the new non-voters; their local role is syncing, with
   the executor as `resync_owner`. The quorum is unchanged: `N` is `|S|`.
4. **Fill.** The existing resync copies the data, the writers duplicate their
   writes; a witness has nothing to copy.
5. **Commit.** One decision selects the joint membership pair, whose MDS record
   sets `voter` to `S'` and `prev_voters = S`, retaining the leaving members
   as non-voters. The decision gives those slots local role EXCLUDED,
   raises the epoch and moves the `sync_id` on. It is decided only once accepted
   by **a majority of `S` and a majority of `S'`**, and it is sent to every member
   of `S ∪ S'`, the leaving ones included. A leaving member that accepts it
   refuses every write below the new epoch and serves no I/O, but still answers
   the register: it is part of the majority of `S` that completing the commit
   needs.
   It goes to the added members first and to `S` only after all of them
   accepted it. Until it is decided the plan can still be aborted, by a
   conditional decision of `S` that drops the added members or, if the commit is
   found in its majority, completes it instead
   ([Completing a commit](#completing-a-commit)).
6. **Finalize.** In one MDS transaction the chunk's layout becomes `S'` and the
   leaving members are removed from the records of the chunk's versions (which
   by then name the added members instead, [Versions](#versions)).
7. **Settle.** A decision of `S'` alone selects the settled membership pair,
   whose record has no `prev_voters` or leaving members. Once the executor
   reports that decision, the MDS records settle and retires the chunk's old and transition layouts in
   one transaction. If the executor dies before reporting settle, its
   successor can read the settled value and repeat the report. The plan keeps
   the information needed to release the leaving volumes.
8. **Release.** The volumes of the members that left, versions included, are
   destroyed, later and without hurry.

The published layout switches once, at finalize. Until then it lists `S`, afterwards
`S'`; since the commit was accepted by majorities of both, an open that reads
the members the layout lists reaches a member holding the newest value either way.
`RESOLVE` returns [one list of slot addresses](#resolving-slots-during-a-change)
for the requested membership pair, including its voter sets and transition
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

**Local-role recovery must preserve membership.** The current
`RegisterTransport::recover()` reconstructs matching local roles and excludes
unconfirmed members at a higher epoch. Stage 1 must resolve the selected pair
before applying that rule. A missing local role cannot remove a voter from
MDS membership, clear `prev_voters`, substitute an older pair, or turn a joint
commit into an ordinary decision. Missing or older local records make roles
unconfirmed; they do not prove that the referenced membership was decided.
Every proposal carrying a joint pair still needs both quorums. Recovery may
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

An attached writer such as `rawstor-vhost` keeps the MDS target and caches
immutable membership records by object, chunk, plan sequence and membership
phase. On `-ESTALE` it reads the register. A health-only epoch change preserves the pair,
so the writer can reconstruct local roles against its cached targets without
MDS. A new pair requires `RESOLVE` for that exact membership, even if the slot
addresses or layout revision have not changed. The reply supplies the ordered
targets, allocation kinds, current and previous voters and phase. Client
sessions can be reused by target across index changes.

A fresh open gets the published membership for bootstrap and reads `META`
there. Before using a different pair observed in a reply, it resolves that pair
and follows the register protocol for its voter sets. A partially accepted
joint commit follows the [completion rules](#completing-a-commit) before it
can serve writes. New syncing members receive duplicated writes; departed
sessions close as directed by the adopted membership.

A writer pauses acknowledgements when an observed membership pair is unknown
and MDS cannot resolve it. It must not infer the new layout from local roles,
`sync_id`, epoch or a plan's reported phase. On a retired pair it bootstraps from
the published membership and rereads the register. Ordinary I/O proceeds from
a matching cached membership without contacting MDS.

### Failure cases

| Failure | Result |
|---|---|
| Executor dies before the commit | Its resync lease runs out; another writer excludes the added members, which stay non-voters. Its plan lease runs out; the same command resumes the plan (the resync starts over, F8) or `--abort` drops it ([Stuck and repeated runs](#stuck-and-repeated-runs)) |
| Executor dies while sending the commit | Only added members hold it: void, `S` goes on. A member of `S` holds it: every added member does too, and the next reader that meets it completes it ([Completing a commit](#completing-a-commit)) |
| Executor dies after the commit, before finalize or settle | The register has `S'`; writers already run on it. Resuming finds the commit in the value, finalizes and settles |
| MDS unreachable | Begin and finalize wait. Writers are affected only if they need to resolve an unknown membership pair |
| An added member fails while filling | Excluded like any member, still a non-voter: `S` keeps serving. The resync restarts when it returns, or the plan is aborted |
| A member of `S` fails | Ordinary decisions of `S`. The commit needs a majority of `S` without it; with `S = {A}`, losing `A` loses the data, a change or not |
| The resync source fails | The owner aborts; another in-sync member is the source, or the plan waits |
| Two runs on one chunk | One owns the chunk's plan at a time ([Stuck and repeated runs](#stuck-and-repeated-runs)) |
| A leaving member that missed the commit comes back | Before the settle it is still named by the value (a non-voter of `prev_voters`) and answers the register, which completing the commit may need. After the settle it names itself in an older value: a stale copy by `sync_id` ancestry, in no layout, its volume garbage to release |

## Operations

### Changing the number of mirrors

`rawstor object mirrors TARGET N`:

1. The descriptor's policy `width` is set to `N` first, so that a resize places
   its new chunks with it.
2. Every existing chunk is reconfigured, a bounded number at a time:
   - **grow**: the added slots (and a witness, when the new width is even) are
     placed on locations of weight > 0 in failure domains different from every kept
     member; impossible means that chunk fails and is reported, never placed
     under the policy ([MDS placement](mds.md#placement-function));
   - **shrink**: the executor chooses who leaves: members on weight-0
     locations first, then the fullest; never the only in-sync data copy. The
     operator may name the locations.

The witness follows the parity of the width: 2 → 3 replaces the witness by a
data copy in one change, 3 → 2 does the reverse, 1 → 2 adds a copy and a witness,
2 → 1 removes both.

### Migrating a disk

`rawstor object migrate TARGET --from LOCATION [--to LOCATION] [--chunk OFFSET]`
replaces, in every chunk of the object with a slot on the `--from` location,
that slot by one on another location (`S' = S − {A} + {B}`). A `LOCATION` is a
topology entry of the object's MDS, named by its URI or its topology id:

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
4. stop the OST                                     its entry goes: nothing refers to it
```

`MDS` is the `mds://` location whose topology has the entry; `LOCATION` names
the entry by its URI or its topology id; `rawstor location list MDS` prints the URIs.
`rawstor location info mds://…` without
an entry keeps reporting the aggregate it reports now. Step 2 walks the objects
that `LIST` of the MDS reports for the entry ([MDS side](#mds-side)). It is resumable, and runs while the VMs run. A
chunk whose versions are on the location blocks it until stage 5.

### Dead location

`rawstor location drain MDS LOCATION --dead` drains a location that will not
come back: its
members are left out of `S'` without being asked, are never a resync source,
and are not released. The commit still needs a majority of `S`, which the
survivors provide when the chunk had more than one voter; that majority also
fences any writer still reaching the dead location. A chunk whose survivors are not a
majority of `S` stays as it is and is reported. A one-copy chunk on a dead location
has no source: that is a data loss no mechanism repairs.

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
- a capability bit of `HANDSHAKE` for each wire change, so that a server and a
  client that do not share it refuse each other instead of misreading a frame
  ([Breaking changes](#breaking-changes)).

## Versions

A chunk's versions are native snapshots on the members that held it
([Versions](mds.md#versions-stage-2)); `versions[version_id].members` names
those locations.

- **Until stage 5: refuse.** A change that removes a member holding a version is
  refused (`-EBUSY`) unless the versions are removed first. Adding a member is
  allowed: the new member holds the live chunk only, and the version records
  keep their members, as a degraded object's versions already may.
- **Stage 5: copy, before the member takes live writes** (step 2 above). The
  allocated blank volume is written with the oldest version's content (read
  through `SET_OBJECT(id, version_id)` from a member holding it), snapshotted
  natively as `s<version_id>`, then written with the next version, and so on.
  Versions are immutable, so no barrier is needed. Each copied version is added
  to `versions[version_id].members` as it is done (a reader may use it from
  then on). The finalize removes the leaving members from those records in the
  same transaction that moves the layout, so no record names a member that is
  about to be released; the release comes after it, and a crash in between
  leaves volumes no record refers to, garbage to collect. Drain status counts
  version records, so it reaches 0 only after the finalize.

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
- a `reconfigurations` table, one row per chunk in flight: the operation, the
  chunk index, source, transition and final layout revisions, the phase, and its
  ownership: `owner` (a random id an executor draws once per run), `lease_until`
  and `generation`; written in the same transaction as the mutation, like
  `applied_mutations`;
- `OBJ_OPERATION_START` (creates the object's operation, or returns the one
  that asks for the same; another one is `-EBUSY`), `OBJ_OPERATION_ABORT`
  (state `aborting`);
- `OBJ_RECONFIGURE_BEGIN` (places, records, and gives the plan to the caller),
  `OBJ_RECONFIGURE_CLAIM` (takes over a plan whose lease ran out, `generation++`),
  `OBJ_RECONFIGURE_RENEW` (extends the lease; answers the operation's state, so
  an executor learns of an abort), `OBJ_RECONFIGURE_FINALIZE` (publish the
  recorded final layout, update the chunk's snapshot member records and advance
  the object descriptor version),
  `OBJ_RECONFIGURE_ABORT` (drops a plan whose abort was decided in the
  register). Every request about a plan carries its `generation`; an older one
  is refused `-ESTALE`. All are idempotent
  ([Idempotent mutations](mds.md#idempotent-mutations)). A chunk plan in flight
  refuses a resize, a version and a removal of its object with `-EBUSY`, so
  these never meet a half-changed chunk on the MDS side;
- immutable membership records keyed by object, chunk, plan sequence and membership phase,
  referencing retained ordered layouts by revision. Begin persists source,
  add, joint, settled and abort bindings before any corresponding register
  accept. These records and the membership-aware `RESOLVE` are stage-1
  prerequisites; stage 2 adds production placement and operation ownership;
- a placement function for added slots next to `place_chunk()` in
  `mds/src/placement.cpp`: the same hierarchical HRW, with the kept members'
  domains excluded, keyed per object for K < all;
- `LIST` limited to one location: the objects that have a slot or a version
  member on a location of the topology, one row per object, paged by id (the location
  URI in the body of the request, `-ENOENT` for a location the topology does not have). It is what a drain
  walks; the slots of an object on the entry are then read from its layout
  (`RESOLVE`). The counts of slots and version members `rawstor location info`
  reports are a query of their own, with the drain status.

### Resolving slots during a change

Ordinary `RESOLVE` returns the published membership pair and its immutable
record for bootstrap. A qualified request supplies object, chunk and
`(plan_seq, membership_phase)`; it returns exactly that membership's ordered
targets, allocation kinds, current and previous voters, phase and layout revision,
with the existing TLS peer information. Layout revisions remain MDS/client
cache keys; they never appear in slot records or OST register payloads.

For example, 2 → 3 mirrors may use layouts 40 = `[A, B, W]`,
41 = `[A, B, C, W]`, 42 = `[A, B, C]`. For plan `q`, the accepted pairs are:

| After | Ordinary open | Pair accepted on slots | Layout resolved for that pair | Current / previous voters |
|---|---|---|---|---|
| Begin and allocation | source | source pair | 40 | A, B, W / none |
| Add and fill | source | `(q, ADD)` | 41 | A, B, W / none; C is a syncing non-voter |
| Commit | source | `(q, JOINT)` | 41 | A, B, C / A, B, W |
| Finalize | `(q, SETTLED)` | `(q, JOINT)` | 41 | A, B, C / A, B, W |
| Settle | `(q, SETTLED)` | `(q, SETTLED)` | 42 | A, B, C / none |

Finalize publishes the settled membership for bootstrap; clients must still
read the register and complete any joint value they encounter. Publication
alone never permits skipping a register round. Add and joint share layout
41 but have different pairs: caching addresses is insufficient to identify
which quorums a register decision needs. Epoch advances independently of both.

Settle reporting and abort reporting update plan progress atomically with
retirement of unneeded memberships/layouts. An abort publishes a distinct
stable membership pair over the source layout; it does not reuse an old pair.
Qualified requests for retired pairs answer `-ESTALE` and clients bootstrap
from the published membership. Retain local retirement and non-reuse evidence
sufficient for reconstruct; unknown pairs after database loss must first be
reconciled by the scan. Cleanup is per chunk; the plan retains release targets
and snapshot resolves keep their own recorded slots.

### Reconstructing after loss of the MDS database

**Reconstruct restores all metadata necessary to open and safely use the
objects, including changed membership, without the previous MDS database.**
It scans local recovery fragments and register records, rebuilds membership
bindings and layouts, and uses the register protocol to establish the value
it can publish. Object/account identity, version membership and allocation
and plan high-water marks are part of recovery, not an optional old-database
backup. Version reconstruction remains stage-5 work; before it is implemented,
operations that remove version holders remain refused.

The operation queue, requested destination, progress and ownership leases
need not survive. An unfinished migration can be abandoned and the operator
can issue a fresh command after reconstruct. This does not authorize rolling
back an already decided membership:

- **Before add or while filling:** recover the source membership; decide abort
  through its quorum, raise the epoch and fence the old executor before
  releasing added allocations. Discard the partial sweep and operation.
- **Only added slots hold a tentative commit:** use the old-quorum recovery
  and [completion rules](#completing-a-commit); abort only if the register
  permits it. The existence of those prepared copies is not a decision.
- **Partially accepted joint commit seen by the recovering proposer:** rebuild
  both voter sets from fragments and complete the register round with both
  quorums. Do not treat the highest accepted ballot as a decided value or
  discard the new voters merely because MDS was lost.
- **Decided commit or settle:** preserve the new membership; recover published
  layout and version bindings, finish settle and clean up leaving copies.
  Already acknowledged writes may depend on the new voters.

Different chunks may recover at different widths or migration stages. A new
command starts from each recovered membership, with a plan sequence above
all recovered allocation and register high-water marks and a new ownership
generation. An abandoned plan's stable abort must record at least its sequence
and generation on the surviving quorum before its last prepared allocation
is released; otherwise a stale executor could become valid after a later scan.
Before serving, recovery must fence old executors through the register and prevent stale MDS mutations from a previous control-plane
instance from recreating discarded plans. Cached clients reread the register
and refresh membership before acknowledging writes under a changed value.
Layout revisions are MDS cache validators only; reset caches/sessions across
reconstruct so old revisions and idempotent replies cannot alias rebuilt
records. Do not reuse a retired membership pair.

Reconstruct needs the same surviving data and quorum evidence as ordinary
recovery. A missing required quorum, lost data or contradictory fragments can
leave a chunk unavailable; preserve its candidate slots and report why.
Complete loss of the old database alone is not such a reason. No reconstruction
step may invent votes, acknowledge stale writes, adopt a blank allocation as
an in-sync copy, or silently classify an unknown managed pair as a plain target.

See the matching [MDS recovery contract](mds.md#reconstruct--dr). A backup can
accelerate recovery, but cannot be required to supply otherwise missing
membership bindings in the supported reconstruction cases.

## Executor

The mover is a client process that opens the chunk as one more writer: it needs
the proposer, the resync engine and the MDS access every writer has, and
multi-attach lets it run beside the VM's own process. It is a set of
`rawstor` subcommands (`object migrate`, `object mirrors`, `location drain`); a
balancer daemon over the same code would be a later consumer, not another
mechanism.

- A bounded number of chunks in flight (`--parallel N`); every step idempotent,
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
  fill makes it fail and start over. The fill is paced by the same limiter as
  a resync ([Rate of a copy](mirroring.md#rate-of-a-copy)), with a pacer and a
  rate of its own, `RAWSTOR_OPTS_RECONFIGURE_RATE`, so that a drain does not
  take the bandwidth of the foreground I/O. The default is no limit, and a
  rate low enough to reach the limit above is the operator's to avoid until
  the record is coarser (ranges merged into fixed blocks once the limit
  nears), which is not part of this design.

## Idempotency

Two different things repeat, and each has its own guard:

- **A request whose reply was lost** is sent again by the same call: an MDS
  mutation keeps its `idempotency_key` across the retries of one call and the
  MDS replays the recorded result ([Idempotent mutations](mds.md#idempotent-mutations));
  a register request is answered with the member's record either way
  ([The register](multiattach.md#the-register-caspaxos)).
- **A step repeated by a later run**, or by an old owner that wakes up after its
  plan was taken over or finished, carries a new key or none. It is guarded by
  the state: the plan's phase in the MDS, and `plan_seq`/`plan_gen` in the
  register value and the members' records. An idempotency key expires after a
  day; a drain may last longer, and its steps never rely on one across runs.

`plan_seq` is a per-chunk counter the MDS takes at `OBJ_RECONFIGURE_BEGIN`, never
reused; `plan_gen` is the plan's `generation`, raised by every claim. A
reconfiguration decision names both and is a function of the value it finds:

| The value has | A decision of plan `q`, generation `g` |
|---|---|
| its change already | nothing to do: the retry has succeeded |
| `plan_seq < q`, no change in flight | applies (the first decision of a new plan) |
| `plan_seq = q`, `plan_gen ≤ g` | applies, and records `plan_gen = g` (a takeover is written into the register by its first decision) |
| `plan_seq = q`, `plan_gen > g` | refused: the plan has another owner |
| `plan_seq > q` | refused: a later plan has changed the members; this one is over |

Recovery must restore high-water marks for plan sequences and layout revisions
and immutable membership bindings so a delayed executor or cached layout
cannot alias a newer allocation. Membership pairs are never reassigned.

| Step | Lost reply, same call | Repeated by a later run or an old owner |
|---|---|---|
| `OBJ_OPERATION_START` | replay | The operation id is generated once per command; a later run with a new id gets the running operation if it asks for the same, `-EBUSY` otherwise |
| `OBJ_RECONFIGURE_BEGIN` | replay; the reply carries the plan, its placement, `plan_seq` and generation, which the caller needs to go on | The chunk has a plan: the caller gets it to claim, never a second placement |
| `OBJ_RECONFIGURE_CLAIM` | replay | The current owner claiming again gets its own generation back; another owner while the lease holds gets `-EBUSY` |
| `OBJ_RECONFIGURE_RENEW` | sets the lease again | `-ESTALE` for an older generation |
| `ALLOCATE` of an added member | `EEXIST`, and the new record names this `plan_seq`: done (as for *resize*) | `EEXIST` with a record of an **older** plan (`plan_seq` below this one): a leftover of an aborted or finished plan on the same location (the physical name `<id>/<offset>` is the same). It is released with the bound `plan_seq − 1` (below) and allocated again; a leftover is never adopted as a blank copy. `EEXIST` with a record of a **newer** plan: this plan is over (a later one exists only once this one is aborted or done), and the caller stops without touching the copy |
| Version copy | a version whose snapshot `s<version_id>` exists is done; the content written before it is redone | same; versions are immutable, so a snapshot of a version id has its content whoever took it |
| Add, commit, settle, abort decisions | the register request is idempotent | the table above |
| Fill | restarts from scratch (F8) | same, under the new resync owner |
| `OBJ_RECONFIGURE_FINALIZE` | replay | A finalized plan answers success; an aborted one `-EINVAL` |
| `OBJ_RECONFIGURE_ABORT` | replay | A finalized plan answers `-EINVAL`: the register decided the commit, and the caller has missed it |
| Version records (finalize) | in the finalize's transaction | adding and removing a member of a version record are set operations |
| `RELEASE` of a leaving member or a leftover | `ENOENT`: done | see below |

**A release must not destroy a copy of a newer plan.** Two cases lead there. A
plan moves a chunk from `B` to `C`, `B` waits in `releasing`, and a later plan
places the chunk on `B` again: a late release from the first plan, by its
`releasing` retry or by an old owner, would destroy the new member. Or an old
owner of a plan wakes up, retries its `ALLOCATE` on a location where a newer
plan has just allocated a blank copy, and takes that copy for a leftover. An
epoch does not separate these, since a blank copy has not yet taken part in any
decision; the plan does.

So `RELEASE` carries a bound in its `val`: a `plan_seq`, 0 meaning no bound (as
every `RELEASE` outside a reconfiguration sends: object removal, version
removal). The location removes the copy only if the `plan_seq` in its record is
not above the bound, under the record lock, and answers `-ESTALE` otherwise.
Every copy's record names a plan: the one that allocated it (`ALLOCATE` writes
it), or a later one whose decision it accepted. A plan `P` releases its leaving
members with the bound `P`, and a leftover it meets with the bound `P − 1`; a copy
allocated or named by any later plan is above both. The MDS also does not place
a chunk on a location where a release of it is pending, so these cases are
rare, but the bound is what makes them safe.

## Stuck and repeated runs

An operation is the object-level request (`migrate`, `mirrors`, a drain reaching
the object), recorded in the MDS; its chunks are changed by per-chunk plans.
The register keeps the change safe whoever runs it; the MDS records keep it
orderly: one operation per object, one owner per chunk plan at a time.

**Ownership.** An executor draws a random id per run. It takes a chunk's plan by
`OBJ_RECONFIGURE_BEGIN` or, when the plan's lease ran out, by
`OBJ_RECONFIGURE_CLAIM`, which raises the plan's `generation`; it renews the
lease (60 s, renewed every 20 s) while it works on the chunk. The plan's owner is
also the resync owner in the register; a new owner takes the resync over only
after the register's own lease of the previous one ran out
([Resync across processes](multiattach.md#resync-across-processes)), so two
executors never sweep one member at once. An executor that wakes up after losing
a plan gets `-ESTALE` from the MDS on its next request about it, its register
proposals lose to higher ballots or find their change already made, and it
drops the chunk. A lapsed lease permits takeover. With the MDS database
intact, an unattended plan stays pending until an executor resumes or aborts it.

### Running a command again

| Second run | Result |
|---|---|
| The same command while the first runs | Joins the operation (`OBJ_OPERATION_START` returns it) and takes chunks nobody owns: two executors share the work, never a chunk |
| The same command after the first died | Resumes: claims the plans whose leases ran out, then the chunks not started |
| The same command after the first finished | Nothing to do: no chunk has a slot on `--from`, or every chunk has width `N`. Exit 0 |
| Another operation on the object (`--to C` while `--to B` runs, `mirrors 3` while `mirrors 2` runs) | `-EBUSY`, naming the running operation. It is aborted first, or waited for |
| `--abort` | State `aborting`; executors learn it at their next renewal. A chunk not yet committed is aborted (the conditional decision, then `OBJ_RECONFIGURE_ABORT`, then the added members' volumes are released); a committed one is finished, as it cannot be undone. The object is left with some chunks moved; moving them back is another `migrate` |
| A drain of `L` reaching an object whose operation removes `L` (`migrate --from L`) | Counts it as covered and goes on: the operation empties `L` |
| A drain of `L` reaching an object with another operation | Skips it, reports it, and comes back to it on its next pass |
| Two drains of one location | The same command twice: they join |
| Resize, version, removal of the object | `-EBUSY` while one of its chunk plans is in flight (begun, not finalized); allowed between chunks. A scheduled snapshot retries |

### When a run gets stuck

| Situation | What happens | What the operator sees and does |
|---|---|---|
| Executor killed, host lost | Writers go on (the added members stay non-voters, excluded once the resync lease runs out). The object refuses resize, version and removal while its plan is in flight | `rawstor object chunks` shows the plan and its lapsed owner. Run the command again, or `--abort` |
| Executor hung (stopped process, blocked I/O) | Its renewals stop: the same as killed for everyone else. When it wakes up it is refused (`-ESTALE`) and exits | As above |
| The fill never completes (the added member keeps failing; `-ENOBUFS` under random writes, [Executor](#executor)) | The executor counts attempts per chunk; after `--attempts` (3 by default) it aborts that chunk's plan, records the error in the operation and goes on with the next chunk | The command ends with the failed chunks listed and a nonzero exit; the object is not blocked by them |
| No location satisfies the placement | `OBJ_RECONFIGURE_BEGIN` fails for that chunk; recorded the same way | Add capacity or relax the operation (`--to`, the failure domain), run again |
| An added member does not accept the commit | The executor sends nothing to `S`, the commit is void; it retries, then counts it as a failed attempt | As for a failing fill |
| `S'` loses its majority after the commit | The chunk is not writable, as after any lost majority; the plan stays committed and cannot be aborted | Bring the members back; the run resumes and finalizes |
| The MDS is unreachable | Begin, claim, renewal and finalize wait with backoff. A lease is counted by the MDS and survives its restart, so an executor that could not renew during an outage may find its plans claimed when the MDS is back | Nothing; the run goes on, or another one has taken over |
| A leaving location cannot be released (dead, unreachable) | The plan stays in `releasing` and is retried by later runs; the layout and the version records no longer name it, so drain status is 0 and the entry can leave the topology | Nothing, or remove the entry: its volume is garbage on a location that is gone |
| Settle fails (`S'` briefly short of a majority) | Retried. Until it succeeds every decision needs both majorities ([Completing a commit](#completing-a-commit)) | Nothing |

## Breaking changes

There are no live installations ([Compatibility stance](mds.md#compatibility-stance)),
so none of these needs a compatibility layer; each is listed so that the stages
know what they break, and test stands know what to rebuild.

| Area | Change | Who breaks | How it is handled |
|---|---|---|---|
| Wire: `RawstorFrameConfig` | Adds `plan_seq`, `plan_gen` and `membership_phase`; keeps one local synchronization role. No layout revision, roster or voter masks | Old and new clients/servers, plain targets included | Stage-1 `HANDSHAKE` capability; update `META` and `SYNC_*` sizes together |
| Wire: `ALLOCATE` | Carries `plan_seq` for the local allocation | Old clients creating copies on new servers | The same capability |
| Wire: `RELEASE` | `val` is a `plan_seq` bound, 0 meaning none | Existing callers send 0 | Existing behavior for unbounded removal |
| Wire: epoch 0 | Already refused by a member with a recorded epoch | Clients omitting epoch | Reconfiguration refuses slots without a register |
| Wire: `RESOLVE` | Published membership bootstrap and exact lookup by object, chunk and plan sequence and membership phase; returns targets, voter sets and phase | Clients/MDS using different reply layouts | Land with durable membership records in stage 1 |
| Wire: new opcodes | `OBJ_OPERATION_*`, `OBJ_RECONFIGURE_*` | Old servers answer `-ENOSYS` | Stage 2 orchestration |
| Record on members | `plan_seq`, `plan_gen`, `membership_phase` and bounded local recovery fragments; retain local role, allocation kind, common register fields and ballots | Old binaries cannot parse new records | Choose the next metadata format version at implementation time; upgrade servers before clients |
| Record size | Bounded local evidence for stable membership plus one transition; validate `META_MAX_SIZE` on every backend | No new 16-slot mask or 15-member at-rest limit | Check transition sizes against client/MDS protocol limits |
| MDS database | Immutable membership bindings, retained layouts, publication and retirement state in stage 1; ownership and operation tables in stage 2 | Requires a new schema version | Reconstruct rebuilds bindings from local recovery fragments; an old database backup is optional |
| C API and ABI (`<rawstor/target.h>`) | Local config gains membership phase and plan guards; metadata APIs expose local recovery fragments, not a peer vector; MDS APIs expose assembled membership | Consumers and Python bindings need corresponding updates | ABI/soname handling and bindings updated with the final encoding |
| API semantics: member order | Indices address the resolved MDS layout or plain URI list; recovery fragments retain only this slot's own positions | Register API and CLI consumers using indices | CLI assembles configuration from local records and MDS membership; backend acceptance is local |
| API semantics: `width` | Current redundancy comes from MDS membership; copy metadata width is not compared for managed opens | Callers treating local width as current redundancy | Document distinction; size and chunk size remain validated |
| API semantics: `-EBUSY` | Resize, version and removal refused while a chunk plan is in flight | Scripts and scheduled snapshots | Document retry behavior |
| Contract: MDS after open | Resolve an unknown membership pair before using it, including a voter-only change with unchanged addresses | Deployments assuming MDS is needed only at open | Pause acknowledgements until resolved; cached membership supports ordinary I/O |
| Documentation | MDS assembles reconstructible membership; revision stays in MDS/clients and epoch fences slots | Planned migration and recovery sections in `mds.md` | Keep both documents aligned in this change |

Stage 1 delivers the slot reference, durable MDS bindings, resolution protocol
and client quorum changes together. Servers are upgraded before clients;
capability negotiation prevents mixed wire interpretations. The wire must
also expose bounded recovery fragments for reconstruct; local fragments do
not add a peer roster to the register value. No deployed compatibility layer is required, but the implementation must explicitly
choose how old local records are initialized or refused. Do not infer a
membership from a copy's persisted width.

## Permissions and capacity

- **Who may do what** ([Accounts](accounts.md)): changing the number of mirrors
  of an object is an operation on the object, allowed to its owner like resize.
  Migrating a disk and draining a location choose locations and are allowed to
  the provider administrator only; an account cannot name a location. Each versioned
  `RESOLVE` uses the ordinary object authorization and returns slots only
  for the requested chunk of that object.
- **Capacity.** Adding mirrors multiplies the space an object takes; copied
  versions take their full size on the new member ([Versions](#versions)), and
  a migration holds the space of the added members until the release frees the
  old ones. Account quotas are separate, not yet designed work
  ([Security](security.md)); when they exist, the added members count against
  the owner and a change that would exceed the quota is refused before
  `OBJ_RECONFIGURE_BEGIN`.

## Tests

Each stage is tested at the layer it adds, through existing interfaces:

- stage 1: a one-member chunk refuses epoch 0 once recorded and a running writer
  adopts a new member; replacement of a copy, `{A}` → `{B}`, 2 → 3 with the
  witness swap, 3 → 2, all under a writer process; an added member excluded and
  rejoined stays a non-voter; executor killed at every step; a commit sent to
  the added members only (void) and to a minority of `S` (carried or
  superseded); an abort that meets the commit completes it; a writer and a
  proposer that missed the commit; the ASAN stress shape used for resync.
  Verify local records contain no peer identities, layout revision, peer
  indices or voter vectors; each slot may retain its own positions. Health
  changes preserve the membership pair and work
  with cached membership while MDS is unavailable; unknown pairs pause I/O.
  A voter-only change with unchanged layout still resolves a different pair.
  Incomplete local-role recovery cannot drop joint quorums, promote a
  non-voter or bypass fencing on a leaving EXCLUDED slot. Test HEALING for
  voters and non-voters, epoch bumps on role/membership-pair changes, and
  restore with
  a completely empty MDS database (bindings reconstructed from local fragments).
  Crash before/after fragment persistence, accept, settle/abort and fragment
  retirement. Missing members retain recorded quorum denominators; blank
  allocations never become voters; stale executors cannot resume old plans;
- stage 2: placement of added slots never reuses a kept domain and keeps K=1 on
  one location; plan rows, idempotent replay, one operation per object and one
  owner per plan, a claim after the lease and `-ESTALE` for the old owner,
  `-EBUSY` for resize and versions. Open between begin and add, and between
  finalize and settle. Resolve a membership referencing an older layout
  revision after another chunk advances the object counter. Repeat settle
  reporting after a crash and verify `-ESTALE` for
  retired memberships. Exercise recovery before, during and after commit
  from an empty database, including unavailable targets and chunks at
  different widths. Abort an unfinished fill and run a fresh migration;
  preserve a decided commit and complete a partial joint value. Reconstruct
  twice; recover high-water marks, invalidate old caches and reject delayed
  old-generation MDS mutations. Losing bindings must not manufacture a quorum;
- stage 3 also: every step repeated after a lost reply and by a second run; a
  decision of an old owner and of a finished plan refused by the register; a
  release from an old plan of a member placed there again by a newer one
  (`-ESTALE`, the copy kept); an allocation that meets a leftover, and an old
  owner's allocation that meets a newer plan's blank copy (left alone);
  two runs of one command sharing an object, a run stopped
  (`SIGSTOP`) and continued after another took over, `--abort` with chunks on
  both sides of the commit, the attempt limit on a fill that keeps failing;
- stage 3: end to end, `migrate` and `mirrors` under vhost-like writes;
- stage 4: drain of a live and of a dead location in a multi-location topology,
  `ost://` and `file://` entries alike.

## Implementation stages

0. **Preparation.** Test and document `weight 0`; the MDS query of slots and
   version members by location.
1. **MDS membership and local slot references.** First implement immutable
   MDS membership records, durable before proposal, and `RESOLVE` by plan
   sequence and membership phase. Add `membership_phase` alongside the local
   plan guards; keep layout revisions, rosters, peer identities and voter
   vectors off OSTs. Update
   client `MirrorConfig` and cached membership, width validation, voter-based
   and joint quorums, local-role recovery, fencing of leaving slots and
   bounded release and local recovery fragments. Test a running writer
   through membership and index
   changes using actual durable MDS bindings, including same-layout voter
   changes. Implement empty-database reconstruct, durable fragment ordering,
   retirement and fencing of old executors before migration is enabled.
   Upgrade servers before clients
   ([Breaking changes](#breaking-changes)).
2. **MDS plans.** Add ownership leases, generations, placement,
   `OBJ_OPERATION_*` and `OBJ_RECONFIGURE_*` around the stage-1 membership
   store and register protocol. Include atomic publication, settle/abort
   retirement, `-EBUSY` rules and reconstruction that may discard unfinished
   operation records while preserving all necessary membership evidence.
3. **Executor and CLI.** `rawstor object migrate`, `rawstor object mirrors`,
   join and resume, `--abort`, `--attempts`, per-chunk progress.
4. **Drain.** `rawstor location drain` (with `--dead`) and its status in
   `rawstor location info`; removal from the topology.
5. **Versions.** Copy before the commit; drain no longer blocks on them.
6. **Backend and format.** Verification of migration across zfs, lvm and file;
   mixed format versions in one chunk; the protocol version handshake.

Stage 1 is the substance; the rest is policy, bookkeeping and tools.

## Open questions

- **Recovery fragment encoding.** Specify the bounded local format, common
  cardinalities, crash-atomic preparation and retirement, witness recovery,
  stale-owner fencing and revision-cache reset. These are stage-1 acceptance
  requirements, not reasons to depend on a backup of the MDS database.
- **Many chunks, one plan.** A plan per chunk is simple and resumable; an object
  of thousands of chunks may want a coalesced record.
- **Coarser resync record** for a fill paced to a low rate (see *Executor*).
- **Automatic rebalancing** by weight is a consumer of `migrate`, not part of
  this design.
