# Account quotas

This design proposes a quota to bound the bytes, objects and versions one
[account](accounts.md) may provision on an MDS.
The provider administrator sets it. The MDS enforces it when the
account's objects are created, grown, versioned or transferred in, and refuses
the request that would exceed it with `-EDQUOT`. Quota enforcement lives
on the MDS. See [Direct OST allocation](#direct-ost-allocation) for the
planned handling of direct allocations.

A quota is a **provisioning limit**, not a measure of physical use. It is
checked against the sizes the MDS records, never against what an OST holds
(sparse files, compression and ZFS sharing make that unknowable to the MDS, see
[Space and the member digest](mds.md#space-and-the-member-digest)), and it does not
replace the free-space accounting that placement already uses.

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet. *Stage* is this
document's own numbering (see [Implementation stages](#implementation-stages)).

| Feature | Stage | Status | Where |
|---|---|---|---|
| Quota limits and usage counters of an account in the MDS store | 1 | ❌ | [MDS side](#mds-side) |
| `OBJ_CREATE`, `OBJ_RESIZE` refused with `-EDQUOT` | 1 | ❌ | [What is charged](#what-is-charged) |
| Removal and failed creation refund the account | 1 | ❌ | [Usage counters](#usage-counters) |
| `ACCOUNT_SET_QUOTA` and `ACCOUNT_INFO` for one account UUID | 2 | ❌ | [Wire protocol](#wire-protocol) |
| CLI `rawstor account quota`, C API, pyrawstor | 2 | ❌ | [CLI](#cli) |
| Versions charged and counted | 3 | ❌ | [Versions](#versions) |
| Transfer into an account checks its quota and moves the charge | 1, 3 | ❌ | [Transfer](#transfer) |
| `--reconstruct` recomputes usage and freezes provisioning until limits are restored | 1 | ❌ | [Reconstruct](#reconstruct) |
| Startup consistency check and backup/restore verification | 4 | ❌ | [Tests](#tests) |
| Mirror count change and migration charge the owner | — | ❌ | depends on [Migration](migration.md#permissions-and-capacity) |
| OST reports per-account usage of the members it holds (no limits) | 5 | ❌ | [Direct OST allocation](#direct-ost-allocation) |
| MDS-issued allocation grants, charged to the quota and verified by the OST | 6 | ❌ | [Direct OST allocation](#direct-ost-allocation) |

## Model

- A quota belongs to an account and has three independent limits, each
  optional: **`bytes`**, **`objects`** and **`versions`**. An account without a
  limit is unlimited in that dimension. Account UUIDs come from the CA or
  control plane. In a normally initialized database a UUID with no quota
  row has zero usage and unlimited limits.
- A limit of `0` means *no new provisioning*, not *unlimited*: the account may
  keep and remove what it has and nothing else. Unlimited is the absence of a
  limit (`NULL` in the store, `-` in the CLI), so a mistyped `0` cannot lift a
  limit by accident, and an account can be frozen without being removed.
- **Usage** is what the account's objects hold at the moment, kept next to the
  limits. A limit may be set below the current usage: nothing is removed, the
  account can still remove objects and versions. Each positive delta must
  fit under the limit for its dimension.
- Quotas are **per MDS**. The same account UUID on two MDSes has two
  independent quotas; there is no cluster-wide total.
- Only the provider administrator sets quotas. An account client may read its
  own quota and usage, which is what lets a control plane show the limit
  without admin credentials, and nothing else about it.

## What is charged

The unit of `bytes` is the **provisioned size**, the same number a client asks
for and the MDS records as `logical_size`, multiplied by the configured
**data width** (`objects.width`). Witnesses are outside the data width, and
a degraded layout retains its charge. A 10 GiB object with two data copies
charges 20 GiB.

- It is known when the request arrives, before anything is allocated, so the
  decision is made once, in the MDS, without asking an OST.
- It does not depend on the backend. A sparse `file://` object and a `zfs://`
  one with a reservation charge the same; an account cannot gain space by
  choosing the thinner backend, and the provider cannot be surprised by a
  guest that fills a thin disk.
- It makes the limit predictable for the account: the bill and the limit are
  the sum of what it asked for.

What each operation does to the counters:

| Operation | `bytes` | `objects` | `versions` | Refused with `-EDQUOT` when |
|---|---|---|---|---|
| `OBJ_CREATE` | `+ size × copies` | `+ 1` | | either would pass its limit |
| `OBJ_RESIZE` (grow) | `+ added × copies` | | | `bytes` would pass its limit |
| `OBJ_REMOVE` | `− size × copies` | `− 1` | | never for quota. Returns `-EBUSY` while versions exist |
| `OBJ_COMMIT_VERSION` | `+ size × copies` (worst case, see [Versions](#versions)) | | `+ 1` | either would pass its limit |
| `OBJ_REMOVE_VERSION` | `− version's charge` | | `− 1` | never |
| `OBJ_TRANSFER` | moves with the object and versions | moves | moves | the destination would pass a limit |

Create and resize require sizes that are exact multiples of `chunk_size`.
With 256 MiB chunks, 10 GiB charges 40 chunks per data copy. A size of
10 GiB + 1 byte returns `-EINVAL`. Resize is grow-only, and charges only
the added size.

Reads, `LIST` and `META` do not affect quota. Direct OST `ALLOCATE` and
`SET_OWNER` do not mutate the MDS layout or its counters. See
[Direct OST allocation](#direct-ost-allocation).

## Usage counters

The MDS keeps `used_bytes`, `used_objects` and `used_versions` alongside the
limits. One SQLite write transaction checks the limit and commits the
counters together with the object or version rows, placement slots and
replay result. Two concurrent creates that fit individually but exceed a
limit together yield one success and one refusal.

The [MDS schema](mds-database.md#objects-and-placement) stores both live
objects and versions in `objects`. Count rows with a null `origin_id` as live
objects and rows with a non-null `origin_id` as versions. Sum
`logical_size × width` over the rows charged to the account. Use that
calculation to rebuild usage and to verify the counters at startup. The
counters keep quota checks and `ACCOUNT_INFO` independent of the number
of objects the account owns.

[Idempotency](mds.md#idempotent-mutations) already keeps a retried mutation
from being applied twice, so a replay of `OBJ_CREATE` after a lost reply
charges once: the recorded result is returned and the counters are not touched.

### Reserving before the OSTs are touched

`OBJ_CREATE` charges the account when the MDS commits the layout, which is before
the client `ALLOCATE`s the chunks on the OSTs. The sequence is therefore:

```mermaid
sequenceDiagram
    participant C as account client
    participant M as MDS
    participant O as OST

    C->>M: OBJ_CREATE (size, copies)
    M->>M: used + charge > limit ?
    alt over the limit
        M-->>C: -EDQUOT (nothing recorded)
    else within the limit
        M->>M: object, slots and counters in one transaction
        M-->>C: descriptor: OST locations
        C->>O: ALLOCATE (account UUID)
        O-->>C: ok / error
        opt allocation failed
            C->>M: OBJ_REMOVE (refund)
        end
    end
```

This is the order the client already follows for any create, and the existing
rollback refunds the quota when it removes the MDS object. If a client
dies before allocating the chunks or rolling back, the object remains in
`LIST` and stays charged until `rawstor object remove` removes it. A resize
whose OST allocation fails retains its larger layout and charge so the
client can retry and finish allocating the missing chunks.

## Versions

A version is the costly part, because what it takes on disk depends on the
backend: a `zfs://` snapshot shares blocks with the object and costs almost
nothing until they diverge, while an `lvm://` classic snapshot reserves a
copy-on-write area the size of the whole origin ([MDS design](mds.md#versions-stage-2)).

The first implementation charges every version the **worst case**,
`logical_size × width` from the version's stored descriptor, and counts it
in `versions`. It is backend-independent and never under-charges, at the price
of over-charging on ZFS. Versions therefore share the `bytes`
limit with the objects, and there is no way to make snapshots free in bytes
while limiting objects; `versions` is the separate control, it caps how many
an account keeps ("at most 5 per account"). A separate byte limit for versions
is not provided. Whether to let a ZFS-only deployment charge less is an
[open question](#open-questions). Later changes to the live layout leave
the version's charge intact. `OBJ_REMOVE_VERSION` refunds the stored charge.
The client removes versions before sending the live object's `OBJ_REMOVE`.

The client creates native snapshots before sending `OBJ_COMMIT_VERSION`.
If the MDS refuses the commit with `-EDQUOT`, the quota implementation
must clean up the native snapshots from that attempt and thaw any frozen
members. Snapshots on an unreachable OST can remain as unregistered
leftovers. The charge covers committed versions.

## Transfer

The destination account's quota is checked when ownership changes, like a
create: the object's whole charge (live copies and every version) must fit
under the destination's limits, otherwise the transfer is refused with
`-EDQUOT` and nothing moves. On success the charge leaves the source and joins
the destination in the one MDS transaction that records the new owner
(`OBJ_TRANSFER`); the members are then updated by the client as today.

A provider administrator also needs the charge to fit. Raising the
destination's limits before retrying permits an otherwise over-limit
transfer. A transfer to the current owner leaves usage unchanged.

The planned [transfer by mutual consent](accounts.md#planned-transfer-by-mutual-consent)
checks the destination at **accept**, and again at commit, since the quota can
change while an offer is pending. An offer does not reserve quota.

## Wire protocol

Two proposed MDS commands take an explicit non-nil account UUID
([Protocol](protocol.md)). Both return `-EINVAL` for a nil UUID. An OST
answers `-ENOSYS` until the usage report stage adds a read handler.

| Command | Who | Does |
|---|---|---|
| `ACCOUNT_SET_QUOTA` | `admin` | sets or clears limits for the UUID, including before it owns storage or has a certificate |
| `ACCOUNT_INFO` | `admin` for any account, an account client for its own | returns effective limits and current usage, including defaults for a UUID with no quota row |

`ACCOUNT_SET_QUOTA` carries, for each supported limit, one of three
actions: **keep** it, **set** it to a value, or make it **unlimited**. The MDS
applies them to the account's row in one transaction, so two administrators
changing different limits at once both succeed and neither overwrites the
other; a client never reads a row and writes it back. Setting the same limit
twice is the last writer's, which is the intent of setting. Like the object
mutations, it carries an `idempotency_key` ([MDS design](mds.md#idempotent-mutations)).
A request resent after a lost reply receives the recorded result, so a delayed retry
of an earlier `set` cannot restore a limit a later one has changed. The
replay record uses the command type and account UUID with the existing
24-hour retention. An explicit action represents unlimited.

A limit is a value of `0` to `INT64_MAX` (2^63 − 1 bytes or items), the range
of the store's signed 64-bit integers; a larger one is refused with `-EINVAL`.
That is eight exbibytes, past any real provisioning, and "unlimited" covers
what is meant by more. Usage counters are in the same range. An unlimited
limit is checked as `INT64_MAX`: a charge that would take a counter past it is
refused with `-EDQUOT` like any other, and the size × copies of a request is
computed with overflow checking, so a counter is always representable.

The control plane supplies the UUIDs it wants to query from its identity
inventory. `ACCOUNT_INFO` reads one UUID at a time.

`OBJ_CREATE`, `OBJ_RESIZE`, `OBJ_COMMIT_VERSION` and `OBJ_TRANSFER` return
`-EDQUOT` when a charge exceeds the quota. The library propagates that errno.
A negotiated error payload identifies the failing dimension (bytes, objects
or versions) so the CLI can report it. Without the payload the CLI reports
the errno.

Clients send the new commands only when the server accepts the quota
`HANDSHAKE` feature bit. The server still enforces quota for existing
object commands over connections that did not negotiate the new payload.
See [Compatibility stance](mds.md#compatibility-stance).

## MDS side

Add a quota table keyed by account UUID next to the
[MDS tables](mds-database.md). The quota table stores limits and counters.
Object and witness owner UUIDs continue to come from the PKI and require
no foreign key to quota state.

```text
account_quotas(account_id PRIMARY KEY,
               quota_bytes, quota_objects, quota_versions,
               used_bytes, used_objects, used_versions)
```

The six values use signed 64-bit integers in the range from 0 to
`INT64_MAX`. A `NULL` limit means unlimited. Create a row on the first
charge or explicit quota update. A successful update against an unused UUID
persists policy with zero usage. The default account uses the same quota
rules and can be limited by its [fixed UUID](accounts.md#model).

Bump the SQLite schema version. Opening an older schema fails with
`-EPROTO`. Plan for the recovery limitations before replacing an older
database. See [Reconstruct](#reconstruct).

`ObjectStore` centralizes charge and refund logic in the write transactions
for the mutations listed above. Validate inputs and check the quota before
placement. A transfer applies the destination charge, source refund and
ownership change in one transaction.

## Direct OST allocation

An account with a `manage` certificate may `ALLOCATE` a member directly on an
OST, without the MDS. Its certificate authorizes the account, but not a
particular object UUID, so such an account can fill nodes with members of UUIDs
it does not own and obstruct the legitimate owner's later placement (see
[allocation namespace isolation](accounts.md#planned-allocation-namespace-isolation)).
The MDS never sees these allocations, so its quota does not cover them.

**An OST gets no limits.** A per-OST limit is not an account quota: objects are
spread over many nodes unevenly, so a node's limit either cuts an honest account
that happens to hold much there or is too high to protect anything, and a
squatter can take the limit on every node. The total over the cluster is
the only meaningful bound, and only the MDS knows it. The quota is therefore a
guarantee for objects the MDS manages and **not** a cap on what an account can
force onto an OST directly.

What can be done about direct allocation, in the order of cost:

1. **Visibility (stage 5).** The OST already keeps every member's owner in its
   metadata record, so it can report, per account, how many members and bytes it
   holds, and `ACCOUNT_INFO` on an OST answers with these figures and no limit.
   The administrator or control plane can compare these totals with MDS
   usage to investigate discrepancies. Degraded layouts, outstanding
   creates or deletes, backend rounding and unregistered versions also
   affect the comparison. Identifying a specific direct allocation requires
   comparing member identities with the MDS layout.
2. **Allocation grants (stage 6).** The MDS issues a signed grant naming the
   account, the object UUID, the OST, the offset and the size, and binds it
   to the quota charge already committed for the MDS layout. Replies to
   `OBJ_CREATE` and `OBJ_RESIZE` would carry the grants. An OST verifies
   the signature against a trusted MDS key without an online MDS. An `ALLOCATE`
   that carries a valid grant is within the quota by construction. This is both
   the global bound and the *verifiable ownership evidence* that the
   [namespace plan](accounts.md#planned-allocation-namespace-isolation) asks
   for: B cannot obtain a grant for A's UUID, so it cannot occupy A's key. The
   price is that a direct allocation without an MDS stops being possible where
   an OST requires grants, which today is an intended feature of `manage`. It is
   therefore designed together with the ownership model there, not here, and
   until that decision this document does not specify the grant format.

Until stage 6 a direct allocation is not bounded by any quota, and the
[acceptance criteria of the namespace plan](accounts.md#acceptance-tests) that
require B to be unable to obstruct A are not met by anything in this document.

## Reconstruct

[`--reconstruct`](mds.md#reconstruct--dr) rebuilds the live object layouts
from the surviving DATA members. Recompute usage from the descriptors in
the reconstructed database in the same transaction. Use each recovered
object's `logical_size` and `width`, just as for an ordinary quota check.
The current scan skips versions, so its rebuilt `used_versions` is zero.
An operator restoring capacity after recovery must account for OST data
outside the recovered layout.

OSTs hold no quota limits. Reconstruction sets all limits to zero and
persists that fallback for UUIDs with no quota row, including accounts that
owned no recovered objects. Use that fallback until the control plane
restores the saved policy for each UUID with `account quota set`. This
includes explicitly setting unlimited limits for accounts that had them.
Existing data stays accessible under the ordinary permissions and removal
continues to refund usage. Restoring a database backup without running
`--reconstruct` preserves its recorded limits and counters.

## CLI

These commands describe the proposed CLI.

```bash
rawstor account quota show mds://10.0.0.2:7776 <uuid>
rawstor account quota set  mds://10.0.0.2:7776 <uuid> --bytes 1T --objects 100 --versions 20
rawstor account quota set  mds://10.0.0.2:7776 <uuid> --bytes -        # unlimited again
rawstor account quota set  mds://10.0.0.2:7776 <uuid> --bytes 0        # no new provisioning
rawstor account quota show mds://10.0.0.2:7776                        # own account from the certificate
```

`set` changes only the limits it names and leaves the rest as they are; the
MDS applies the named ones atomically (see [Wire protocol](#wire-protocol)),
so concurrent updates to different limits do not interfere. Sizes use the
same suffixes as `object create --size`. `show` prints each limit, its usage
and what remains. An account client can omit the UUID to query the account
in its certificate. An administrator supplies the UUID explicitly.

The C API (`rawstor_location_account_quota()`, `rawstor_location_set_account_quota()`)
and pyrawstor (`Location.account_quota(account)`, `Location.set_account_quota(account,
bytes=..., objects=..., versions=...)`) take the same fields.

## Permissions

`ACCOUNT_SET_QUOTA` requires a provider `admin` certificate. An account
client can read the limit and usage of its own UUID with `ACCOUNT_INFO`
regardless of its object permissions. The MDS uses the signed account
identity and checks the requested UUID against it. In plaintext
`--insecure` mode, callers can perform both operations without credentials.
See [Authorization](configuration.md#authorization).

## Not here

- **Physical usage and thin accounting.** The quota never reads what an OST
  actually stores. Overcommitment of the pool (the sum of quotas above its free space) is
  an operator's decision; the existing free-space report tells whether the
  pool is in trouble.
- **Rate limits, IOPS and bandwidth, noisy-neighbour control.** Separate work;
  nothing here limits the speed of an account.
- **Soft limits, grace periods, warnings.** A limit is a hard one. A control
  plane that wants a warning level reads `ACCOUNT_INFO` and acts on the figure.
- **A cluster-wide quota over several MDSes.**

## Tests

Each stage is tested through the interfaces it adds.

- Stage 1. Create and grow up to the limit. The next charge returns `-EDQUOT`
  and leaves the layout and counters unchanged. Removal and failed create
  rollback refund the charge once. A failed OST allocation during resize
  keeps the larger layout charged. Replayed creates and resizes charge once.
  A live-object transfer moves its charge once, with no change for a
  same-owner transfer. Test the default account and two concurrent creates
  that fit separately but cannot both fit. After reconstruction, verify the
  charge against a degraded live layout and check zero limits for recovered
  owners and UUIDs with no row. Reopen the database to verify the default
  persists.
- Stage 2. Set limits on an unused UUID, clear them and verify default reads
  for a UUID with no row. Verify nil UUID rejection, own-account reads and
  cross-account and write authorization. Concurrent partial updates both
  take effect. A replayed update does not undo a later one. Reject limits
  above `INT64_MAX` and charges that would overflow an unlimited counter.
  Verify CLI output with and without the negotiated error payload.
- Stage 3. Count and charge a version using its committed descriptor,
  including when the live object later grows. Verify cleanup on quota
  rejection, refund on removal and `-EBUSY` on direct `OBJ_REMOVE` with
  versions. A transfer checks and moves the live and version usage once.
- Stage 4. Restoring a backup keeps the saved quota. The startup check
  detects corrupted counters.
- Stage 5. Verify the OST report against member metadata, including direct
  allocations and a restart. Verify that an account client reads only its
  own totals.
- Stage 6. Define tests with the grant format and ownership model.

An end-to-end test creates objects under a vhost-like writer until the quota
is hit and checks that the writer on the objects it already has is not
disturbed by the refusal.

## Implementation stages

1. **The store.** Add the quota table and charge live objects on create,
   grow, remove and transfer. Set limits through the store interface in
   tests. Replays and accounting use the same transaction. Rebuild usage
   with the live layouts during reconstruction and persist zero defaults.
2. **Administration.** Add `ACCOUNT_SET_QUOTA`, `ACCOUNT_INFO` and the
   negotiated error detail. Expose live-object limits and usage through the
   CLI, C API and pyrawstor. Update [Accounts](accounts.md),
   [Security](security.md), [Protocol](protocol.md) and
   [Known limitations](limitations.md).
3. **Versions.** Add the worst-case version charge to bytes and expose
   the count and limit. Before enforcing the new accounting, include
   the version rows already registered in the database. Move version
   usage together with live usage on transfer.
4. **Recovery verification.** Add the startup counter check and verify that
   restoring database backups preserves usage and limits.
5. **OST usage report.** Read per-account local usage from member metadata
   through `ACCOUNT_INFO` on OST. This stage is independent of stages 1–4.
6. **Allocation grants.** Have the OST verify MDS-signed grants bound to
   charged allocations. Design the grant with the
   [namespace plan](accounts.md#planned-allocation-namespace-isolation).

Mirror count changes and migration use the same accounting when implemented.
[The migration plan](migration.md#permissions-and-capacity) charges temporary
copies at `OBJ_RECONFIGURE_BEGIN` before allocating them and releases the
charge for copies discarded on completion or rollback.

## Open questions

- **Charging a version on ZFS.** Worst case over-charges a snapshot that shares
  almost everything. A backend-aware charge needs the OST to report a real
  figure on commit, which the MDS does not have today. Keep the worst case until
  somebody needs the difference.
- **Logical or raw bytes in the limit.** The limit multiplies by copies, so an
  account that is moved from 1 to 2 mirrors doubles its use. The alternative,
  charging the logical size only and letting the provider price redundancy, is
  simpler for a user and wrong for a provider who sells capacity. Chosen: raw.
  Revisit if accounts want to see logical figures too (both can be reported
  without changing what is limited).
- **Limits and `--reconstruct`.** Restoring limits from the OSTs would need them
  in the chunk record, which would put administration into the data. Rejected
  for now; the control plane keeps them.
- **Reservation of a pending create.** An object created and never allocated
  stays charged. A lease on the charge, released if the client does not confirm
  within a time, would close it at the price of a new protocol step; the
  existing leftover is visible and removable, so left as is.
- **Per-location limits from the MDS.** Limiting an account to chosen locations
  is placement policy, not a quota, and belongs with [Migration](migration.md)
  location control.
