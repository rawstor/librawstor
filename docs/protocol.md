# RawStor wire protocol

## Native conversions

`<rawstor/protocol.h>` provides C-compatible `static inline` conversions in
both directions: `rawstor_frame_{config,meta,allocate}_{encode,decode}`
for configuration, metadata and allocation. Encode writes a wire
record; decode writes the corresponding native rawstor structure. The first
argument is always the `RawstorFrame*` record (destination for encode, source
for decode). Fallible conversions return zero on success or a positive errno
value; output is unspecified on failure. Ballots use `RawstorObjectBallot`
directly, with a compile-time wire-size check in the same header. These functions
check representation. Unknown metadata sync-state bytes are rejected with
`EPROTO`; `UNREACHABLE` (0) remains a valid decoded state. Slot and backends
validate state transitions. The allocation encoder preserves
`object_id` and `chunk_offset`, which the caller sets separately.

## Status

Legend: ✅ implemented · 🟡 partial · ❌ not implemented yet.

| Area | Status | Where |
|---|---|---|
| Frame head, `rstr` magic, `cid` pipelining | ✅ | `include/rawstor/protocol.h` |
| Response `hash` (xxh3 with libxxhash) | ✅ | `librawstd/src/hash.c` |
| Session: `SET_OBJECT` | ✅ | OST `ost/src/client.cpp`, MDS `mds/src/client.cpp` |
| Data: `READ` `WRITE` `DISCARD` `ALLOCATE` `RELEASE` `FLUSH` `WRITE_ZEROES` | ✅ | OST server + `src/ost_backend.cpp` (I/O), `src/wire_backend.cpp` (member lifecycle) |
| Metadata: `META` `LEAVE` `CREATE_VERSION` `LIST_VERSIONS` | ✅ | OST server + `src/wire_backend.cpp` |
| Write barrier: `FREEZE` `THAW` | ✅ | OST `ost/src/freeze_gate.cpp`, `ost/src/client.cpp` + `src/wire_backend.cpp` |
| `LIST`, `LOCATION_INFO` | ✅ | OST and MDS servers, both clients |
| `LIST_LOCATIONS`: the locations of an MDS topology | ✅ | MDS server, `src/wire_backend.cpp`; an OST answers `-ENOSYS` |
| Object: `OBJ_CREATE` `RESOLVE_OBJECT` `RESOLVE_MEMBERSHIP` `OBJ_REMOVE` | ✅ | MDS server + `src/mds_backend.cpp` |
| Object versions: `OBJ_BEGIN_VERSION` `OBJ_COMMIT_VERSION` `OBJ_REMOVE_VERSION` | ✅ | MDS server + `src/mds_backend.cpp` |
| `idempotency_key` on mutating `OBJ_*` | ✅ | `mds/src/store.cpp` (`applied_mutations`) |
| `-ENOSYS` for commands outside a server's role | ✅ | `ost/src/client.cpp`, `mds/src/client.cpp` |
| `HANDSHAKE`: the first request of every connection, feature bits (no protocol version) | ✅ | `include/rawstor/protocol.h`, OST `ost/src/client.cpp`, MDS `mds/src/client.cpp`, `src/wire_backend.cpp` |
| Account: owner of an object (`ALLOCATE`, `OBJ_CREATE`, `META`), filter of `LIST` | ✅ | OST `ost/src/client.cpp`, MDS `mds/src/client.cpp`; [Accounts](accounts.md) |
| Explicit `len` field in the response (`{res, len, hash}`) | ❌ | `res` still carries the payload size |
| Authentication: mutual TLS on every connection, identity from the certificate | ✅ | [Security design](security.md) (stage 2) |
| Authorization: certificate account roles and object restrictions, checked by MDS and OST | ✅ | [Security design](security.md), `librawtls/authorization.hpp`, MDS and OST dispatch |

One binary protocol is spoken by every rawstor server role: `rawstor-ost`
(object storage) and `rawstor-mds` (metadata server). The authoritative
definition is [`include/rawstor/protocol.h`](https://github.com/rawstor/librawstor/blob/main/include/rawstor/protocol.h);
this page describes the same layouts for a reader.

- **Transport:** a stateful TCP connection.
- **Byte order:** host order, i.e. little-endian on every supported platform.
- **Structs:** packed (no implicit padding; reserved fields are explicit), with every multi-byte
  field on its natural alignment inside the struct. Every struct's size is
  checked at compile time.
- **Magic:** `0x72737472` (`"rstr"` in ASCII) opens every frame, as a sanity
  and endianness check.
- **Names:** `RawstorFrame*` for frames and payloads any role may use,
  `RawstorFrameObj*` for the payloads of the object (`OBJ_*`) commands.

In the diagrams below every row is 8 bytes: the left column is the row's
byte offset, the ruler on top each byte's position within the row. A
field's height is its size (a 64-bit field takes one row, a 16-byte id
two), fields smaller than 8 bytes share a row, and a `~` edge marks data
that follows the struct.

## Connection

A client may pipeline requests: each carries a `cid` (command id) and its
response echoes it back, so responses are matched by `cid`, not by order.

The first request on a connection is `HANDSHAKE`: the client offers its
features and the server answers with the ones it accepts. A server serves
nothing before it: any other first request is answered `-EPROTO` and the
connection is closed, and so is a second `HANDSHAKE`. Then, on an OST,
`SET_OBJECT` binds the connection to a copy through a Slot, identified by `object_id`, `offset`
(the chunk offset within the object), and `version_id`. I/O offsets are
relative to that chunk; the OST does not open an Object or route I/O
between chunks; on the MDS it binds nothing. A server answers any
command outside its role with `res = -ENOSYS`.

```mermaid
sequenceDiagram
    participant C as client
    participant S as OST / MDS

    C->>S: HANDSHAKE (features offered)
    S-->>C: HANDSHAKE (features accepted)
    C->>S: SET_OBJECT, then requests

    Note over C,S: any other first request, or a second HANDSHAKE:<br/>-EPROTO, connection closed
```

## Frame head

Every request and every response starts with the same 8-byte head.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +-------------------------------------------+---------------------+---------------------+
  0  |              uint32_t magic               |    uint16_t cmd     |    uint16_t cid     |
     |                                           |                     |                     |
     +-------------------------------------------+---------------------+---------------------+
```

## Commands

One command space for every role, grouped into ranges: `0x00` session (every
role), `0x01..0x1f` data (OST), `0x20..0x3f` metadata shared by OST and MDS,
`0x40..0x5f` object (MDS). `META` predates the grouping and keeps `0x0c`.

| cmd | name | role | request payload | response payload |
|---|---|---|---|---|
| `0x00` | `SET_OBJECT` | all | SetObject (`val` = open flags, e.g. `RAWSTOR_READONLY`) | — |
| `0x01` | `READ` | OST | IO | data (`res` bytes) |
| `0x02` | `WRITE` | OST | IO (`flags`: `SYNC`, `RESYNC`), then `len` bytes of data | — |
| `0x03` | `DISCARD` | OST | IO | — |
| `0x04` | `ALLOCATE` | OST / MDS (witness only) | Allocate | — |
| `0x05` | `RELEASE` | OST / MDS (witness only) | Basic (non-nil `version_id`: that version only; `val` = 1: [bounded by a plan](#bounded-release)) | — |
| `0x06` | `LIST` | OST, MDS | List | List rows |
| `0x07` | `HANDSHAKE` | all | Handshake | Handshake |
| `0x08` | `LOCATION_INFO` | OST / MDS | Basic (unused) | `RawstorLocationInfo` |
| `0x09` | `FLUSH` | OST | Basic (`val` = epoch) | — |
| `0x0a` | `WRITE_ZEROES` | OST | IO (`flags`: `SYNC`, `UNMAP`, `RESYNC`) | — |
| `0x0c` | `META` | OST / MDS (witness only) | Basic (`offset` = chunk offset, `version_id`, nil = live) | Meta |
| `0x0d` | `CREATE_VERSION` | OST | Basic (`version_id` = new version) | — |
| `0x0e` | `LIST_VERSIONS` | OST / MDS | Basic (`offset` = chunk offset on an OST, unused on the MDS) | Version rows |
| `0x0f` | `LEAVE` | OST | Basic (unused) | — |
| `0x10` | `SYNC_PREPARE` | OST / MDS (witness only) | SyncPropose (`ballot` only) | SyncReply |
| `0x11` | `SYNC_ACCEPT` | OST / MDS (witness only) | SyncPropose | SyncReply |
| `0x12` | `FREEZE` | OST | Basic (`offset` = chunk offset, `version_id` = the holder's token, `val` = lease in ms) | — |
| `0x13` | `THAW` | OST | Basic (`offset` = chunk offset, `version_id` = the holder's token) | — |
| `0x14` | `SET_OWNER` | OST / MDS (witness only) | Basic (`offset` = chunk offset, `version_id` = the new owner) | — |
| `0x15` | `RDMA_CONNECT` | OST with RDMA negotiated | RDMA connection parameters (40 bytes) | Same layout |
| `0x16` | `COMMIT_VERSION` | OST | Basic (`offset` = chunk offset, `version_id`, `val` = the size of the object) | — |
| `0x17` | `EC_WRITE` | OST | EcIO and data unless ZERO | Delta if SWAP_DELTA |
| `0x18` | `EC_WRITE_XOR` | OST | EcIO and XOR delta | — |
| `0x19` | `EC_UNDO_QUERY` | OST | EcControl | Undo header and entries |
| `0x1a` | `EC_ROLLBACK` | OST | EcControl | — |
| `0x20` | Reserved | — | — | — |
| `0x21` | `LIST_LOCATIONS` | MDS | ListLocations | Location rows |
| `0x40` | `OBJ_CREATE` | MDS | ObjCreate | ObjCreated |
| `0x41` | `RESOLVE_OBJECT` | MDS | Basic (`version_id`, nil = live) | ObjDescriptor + chunks |
| `0x42` | reserved | — | — | — |
| `0x43` | `OBJ_REMOVE` | MDS | ObjOp | ObjDescriptor + chunks (the removed layout) |
| `0x45` | `OBJ_COMMIT_VERSION` | MDS | ObjCommitVersion + members | ObjVersionCommitted |
| `0x46` | `OBJ_REMOVE_VERSION` | MDS | ObjOp (`version_id`, `val` = 0) | ObjVersionMember records |
| `0x47` | Reserved | — | — | — |
| `0x48` | Reserved | — | — | — |
| `0x49` | `OBJ_TRANSFER` | MDS | ObjOp (`version_id` = the new owner) | ObjTransferred |
| `0x4a` | `OST_REGISTER` | MDS | OstRegister, then the location and the domain | OstRegistered |
| `0x4b` | `RESOLVE_MEMBERSHIP` | MDS | ResolveMembership | One chunk entry + its slots |
| `0x4c` | `OBJ_OPERATION_START` | MDS | ObjOperation | ObjOperation |
| `0x4d` | `OBJ_OPERATION_ABORT` | MDS | ObjOp (`version_id` = the operation) | ObjOperation |
| `0x4e` | `OBJ_OPERATION_FINISH` | MDS | ObjOp (`version_id` = the operation) | ObjOperation |
| `0x4f` | `OBJ_PLAN_CREATE` | MDS | ObjPlanCreate | ObjPlan |
| `0x51` | `OBJ_PLAN_RENEW` | MDS | ObjOp (`id` = the plan, `val` = generation) | ObjRenewed |
| `0x52` | `OBJ_PLAN_PUBLISH` | MDS | ObjOp (`id` = the plan, `val` = generation) | ObjPlan |
| `0x53` | `OBJ_PLAN_CLOSE` | MDS | ObjOp (`id` = the plan, `val` = generation) | ObjPlan |
| `0x54` | `OBJ_PLAN_ABORT` | MDS | ObjOp (`id` = the plan, `val` = generation) | ObjPlan |
| `0x55` | `OBJ_PLAN_RELEASES` | MDS | ObjOp (`id` = the object) | ObjRelease records |
| `0x56` | `OBJ_PLAN_RELEASED` | MDS | ObjOp (`id` = the plan, `version_id` = the OST) | — |
| `0x57` | `OBJ_BEGIN_VERSION` | MDS | ObjOp (`version_id`) | — |
| `0x58` | `OST_RELEASES` | MDS | OstRelease | OstReleaseEntry records |
| `0x59` | `OST_RELEASED` | MDS | OstRelease (`plan_id` = the plan) | — |
| `0x5a` | `OST_BALLOTS` | MDS | OstBallots | OstBallotEntry records |
| `0x5b` | `OST_VOTE` | MDS | OstVote | — |

Ids (`object_id`, `version_id`, `ost_id`, ...) are 16-byte UUIDs; a nil
`version_id` means the live version. Object and version ids are generated by
the client.

Every mutating `OBJ_*` request (`OBJ_CREATE`, `OBJ_REMOVE`,
`OBJ_BEGIN_VERSION`, `OBJ_COMMIT_VERSION`, `OBJ_REMOVE_VERSION`, `OBJ_TRANSFER`) carries an `idempotency_key`: a UUID the client
generates once per operation and keeps across its retries. The MDS records
the result of the first request that applies an `idempotency_key` and answers any
repeat of it with that same result instead of applying it again, so a
request resent after a lost reply is safe (see
[MDS design](mds.md), "Idempotent mutations"). Replies that a retry needs
in order to finish the client's side of the operation carry it:
`OBJ_REMOVE` the layout
the object had, `OBJ_TRANSFER` the owner the object has.
`OBJ_BEGIN_VERSION` records no result: a repeat succeeds until the version it
reserved is registered.

The requests of [operations and plans](#operations-and-plans) carry one too,
but for `OBJ_PLAN_RENEW`, `_RELEASES` and `_RELEASED`, which change
nothing that a repeat could change again. A repeat of one of the others answers
with the operation or the plan as it is then, or `-ESTALE` once the object has
another operation or the plan another owner.

## Responses

Every response is the head followed by a 12-byte body; a payload, if any,
follows right after.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +-------------------------------------------+---------------------+---------------------+
  0  |              uint32_t magic               |    uint16_t cmd     |    uint16_t cid     |
     |                                           |                     |                     |
     +-------------------------------------------+---------------------+---------------------+
  8  |                                     uint64_t hash                                     |
     |                                                                                       |
     +-------------------------------------------+-------------------------------------------+
 16  |                int32_t res                |          payload (res bytes)...           |
     |                                           |                                           |
     +-------------------------------------------+~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~+
```

- `res < 0` is `-errno`; no payload follows.
- `res >= 0` is the payload size in bytes (for `READ`/`WRITE`/`DISCARD`/
  `WRITE_ZEROES`, the number of bytes handled); `0` means no payload.
- `hash` covers the payload (the data, for `READ`) and is checked by the
  receiver: xxh3 when built with libxxhash, 0 otherwise and whenever the
  sender doesn't compute one (the MDS never does).

## Request payloads

### Basic — 48 bytes

Shared by every command that only names an object: `RELEASE`,
`CREATE_VERSION`, `COMMIT_VERSION`, `META`, `LOCATION_INFO`, `FLUSH`, `FREEZE`, `THAW` and the
MDS's `RESOLVE_OBJECT`. `offset` is the chunk offset of the object `object_id` names
(0 for a plain object); `version_id` binds a version for `RELEASE`,
`CREATE_VERSION`, `COMMIT_VERSION`, `META` and `RESOLVE_OBJECT` (nil = live), and is the holder's token
for `FREEZE`/`THAW`; `val` is command-specific: `FLUSH` carries the writer's
epoch in it, as IO does, `FREEZE` the lease in milliseconds.

### Bounded release

`RELEASE` with `val` = 1 removes the live copy only on behalf of one plan:
`version_id` holds a `plan_id`, and the location removes the copy if its
record names that plan, or has no decision yet (epoch 0) -- such a copy was
never published. Otherwise it answers `-ESTALE` and keeps the copy. The check
and the removal run under the lock of the copy's record, so a release that
arrives late does not destroy the copy a newer plan made under the same name.

`FREEZE`/`THAW` are the write barrier of a consistent version
([design](mds.md#the-write-barrier)). `FREEZE` makes the OST hold new `WRITE`,
`WRITE_ZEROES` and `DISCARD` to the member (they wait, they do not fail), wait
for the ones already admitted, `FLUSH` the member and only then answer; it
answers `-ETIMEDOUT`, with the barrier lifted, if that outlasts the lease
(`val`, 0 = 30 s, capped at 10 min) and `-EINVAL` for a nil token. A `FREEZE`
by the token already holding the member renews the lease, another token's waits
its turn. `THAW` lifts the barrier; it answers `-ESTALE` when the token holds
none any more -- the lease ran out and the barrier lifted itself.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                 uint8_t object_id[16]                                 |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 24  |                                                                                       |
     |                                uint8_t version_id[16]                                 |
     |                                                                                       |
 32  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 40  |                                     uint64_t val                                      |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

### Handshake — 8 bytes

`HANDSHAKE`'s request and response payload. `features` is the bit mask of
optional protocol features. Bit 0 (`RAWSTOR_FEATURE_RDMA`) permits
`RDMA_CONNECT` after binding an object on an authenticated OST connection.
See [RDMA](rdma.md) for the setup and data frames. The client offers what it
has and the server answers with the subset it accepts, which the connection
then uses. Each side ignores the bits it does not know. Feature bits are the
protocol negotiation mechanism.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                   uint64_t features                                   |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

### SetObject — 64 bytes

`SET_OBJECT`: names the session the connection serves, then the copy to bind
(Basic's `object_id`, `offset`, `version_id`, `val`). `session_id` identifies
the client session (never nil). `val` is the open flags (`RAWSTOR_READONLY` or
0); `version_id` binds a version (nil = live), which is always opened
read-only.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                 uint8_t session_id[16]                                |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                 uint8_t object_id[16]                                 |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 40  |                                                                                       |
     |                                uint8_t version_id[16]                                 |
     |                                                                                       |
 48  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 56  |                                     uint64_t val                                      |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

### IO — 29 bytes

`READ`, `WRITE`, `DISCARD`, `WRITE_ZEROES` on the bound object. `hash`
covers the data that follows a `WRITE` (same hash as a response's), 0
otherwise. `flags`:
`RAWSTOR_FLAG_SYNC` (durable before the response; `WRITE`, `WRITE_ZEROES`),
`RAWSTOR_FLAG_UNMAP` (may deallocate; `WRITE_ZEROES`),
`RAWSTOR_FLAG_RESYNC` (a resync's copy onto a `SYNCING` or `HEALING` member: written
only where no client write reached since the member entered that role,
answered with the whole length; `WRITE`, `WRITE_ZEROES`). A copy that
keeps no record of client writes -- neither `SYNCING` nor `HEALING`, or tracking since
before the server started -- refuses it with `-ESTALE`
([multi-attach](multiattach.md#resync-across-processes)).

`epoch` is the client's chunk configuration epoch for `READ`, `WRITE`,
`DISCARD` and `WRITE_ZEROES`. `FLUSH` carries it in Basic's `val`.
A copy with a newer accepted epoch returns `-ESTALE`, including for a
request stamped 0. Only copies without a record accept 0
([multi-attach](multiattach.md#epoch-on-io)). Since 0.3.9 this also
applies to older clients that leave the existing `READ` field at 0.
A server with no copy of its own -- several
locations, or one it reaches through another server -- refuses a
stamped write or `RESYNC` request with `-EOPNOTSUPP`.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
  8  |                                     uint64_t hash                                     |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                    uint64_t epoch                                     |
     |                                                                                       |
     +-------------------------------------------+----------+--------------------------------+
 24  |               uint32_t len                |  flags   |         WRITE data...          |
     |                                           |          |                                |
     +-------------------------------------------+----------+~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~+
```

### EC shard operations

EcIO is 56 bytes. In wire order it contains five 64-bit fields
(`offset`, `hash`, `seq`, `trimmed_seq`, `boot_id`), three 32-bit fields
(`epoch`, `write_set`, `len`), one flags byte and three reserved bytes.
The write set is a bit mask of shard indices. ZERO (bit 3) omits the
write body. SWAP_DELTA (bit 4) returns the XOR of the old and new data.

EcControl is 24 bytes. Two 64-bit sequence numbers (`seq`, `trimmed_seq`)
precede a 32-bit epoch, flags byte and three reserved bytes. A rollback
with sequence zero only advances the trim point. SYNC requests a flush.

An undo query returns a 24-byte header with 64-bit boot ID and durable
trim point, then 32-bit fenced epoch and entry count. Each 24-byte entry
contains a 64-bit sequence, 32-bit epoch, write set and starting allocation
unit, 16-bit length in units, flags byte and reserved byte.

### List — 40 bytes, then the location

`limit` ids per page, starting after `token_id` (nil = from the start). `scope`
says which objects are listed ([Accounts](accounts.md)): 0 (`ALL`) every object
the peer can see, `account_id` ignored (send it all 0); 1 (`ACCOUNT`) the
objects that account owns, the nil UUID being an account like any other. Any
other `scope` is refused with `-EINVAL`. `reserved` is all 0. `held_by_len` bytes follow the 40: a location URI of
the topology of an MDS, not null-terminated, such as `ost://host:port` (the
password of its user information, if any, is not part of it), which limits the
listing to the objects that have a slot or a version member on that location;
0 and no bytes is no limit. Only an MDS answers a limit (`-ENOENT` for a
location its topology does not have); an OST reads the bytes and refuses it
with `-EINVAL`.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                 uint8_t account_id[16]                                |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                 uint8_t token_id[16]                                  |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +-------------------------------------------+---------------------+----------+----------+
 32  |              uint32_t limit               |uint16_t held_by_len |  scope   | reserved |
     |                                           |                     |          |          |
     +-------------------------------------------+---------------------+----------+----------+
```

### ListLocations — 20 bytes

`limit` locations per page (0 = the server's own cap), resuming at `token`
(all 0 = from the start). The token means something to the server only: the
client sends back the one the previous page returned and does not read it.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t token[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +-------------------------------------------+-------------------------------------------+
 16  |              uint32_t limit               |
     |                                           |
     +-------------------------------------------+
```

### Config — 152 bytes

The configuration carries the sync set, the current recovery owner,
this copy's role and the membership the value refers to. The role is
`UNKNOWN = 0`, `IN_SYNC = 1`, `SYNCING = 2`, `EXCLUDED = 3`,
`HEALING = 4`. A heal decides `HEALING` before copying, then `IN_SYNC`
after flush at a higher epoch. The copy keeps its quorum vote while
healing. Both `SYNCING` and `HEALING` record client-written ranges for
protected `RESYNC` writes. Their transition to `IN_SYNC` clears only
that copy's LOST state.

The membership ([Migration](migration.md#membership-and-local-slot-records))
is a reference and a fixed-size summary, never the addresses of other
copies: `revision` is the UUID of its immutable membership record, `phase`
how the voter sets count (`SETTLED = 0`, `ADD = 1`, `JOINT = 2`), `plan_id`
and `plan_gen` the UUID of the plan that last changed the members (nil for
none) and its owner's generation, and `source` and `target` the voter sets. A
plain target has none: every membership field is zero. Otherwise `revision`
and `source` are set, and
`target` is set exactly when the phase is not `SETTLED`. A copy accepts a
value that changes the membership, its own `member` bits included, or its
role only with a strictly higher `epoch`. A malformed membership is
refused with `-EINVAL`.

`reserved` is zero on send and ignored on receive.

SYNC_ACCEPT proposes one member's `role`. The complete role vector
is internal client state. META returns the same per-copy configuration.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                     uint64_t epoch                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
  8  |                               uint64_t sync_history[5]                                |
     |                                                                                       |
 16  |                                                                                       |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
 32  |                                                                                       |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                 uint64_t resync_owner                                 |
     |                                                                                       |
     +----------+----------+-----------------------------------------------------------------+
 56  |   role   |  phase   |                       uint8_t reserved[6]                       |
     |          |          |                                                                 |
     +----------+----------+-----------------------------------------------------------------+
 64  |                                  uint8_t revision[16]                                 |
     |                                                                                       |
 72  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 80  |                                  uint8_t plan_id[16]                                  |
     |                                                                                       |
 88  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 96  |                                   uint64_t plan_gen                                   |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
104  |                               VoterSet source (24 bytes)                              |
     |                                                                                       |
112  |                                                                                       |
     |                                                                                       |
120  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
128  |                               VoterSet target (24 bytes)                              |
     |                                                                                       |
136  |                                                                                       |
     |                                                                                       |
144  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
152
```

### VoterSet — 24 bytes

One voter set of the membership summary. The set is named by the
`revision` (a UUID) that first made it count; `data` and
`witnesses` are its size by allocation kind, unreachable members
included; `member` is 1 if the receiving copy belongs to it. All zero:
no set.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                  uint8_t revision[16]                                 |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +----------+----------+----------+------------------------------------------------------+
 16  |   data   |witnesses |  member  |                 uint8_t reserved[5]                  |
     |          |          |          |                                                      |
     +----------+----------+----------+------------------------------------------------------+
24
```


### Ballot — 16 bytes

A ballot of the configuration register (`RawstorObjectBallot`):
`(counter, proposer)`, ordered by counter, then by proposer
([CASPaxos](caspaxos.md)).

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                   uint64_t counter                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
  8  |                                   uint64_t proposer                                   |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
16
```

`LEAVE` (Basic, unused) is a session's clean departure from the object it
set: the server closes it cleanly, and a copy with no session open for
writing left marks itself `CLEAN`. A session that wrote and ends any other
way -- disconnect, a new `SET_OBJECT` -- leaves a `DIRTY` copy `LOST`.

`SET_OBJECT` names the connection's session in `session_id`: the identity of
the client session, which the client keeps when it replaces a broken
connection. If another connection with the same session id is open on the
copy when the departed one ends without `LEAVE`, it takes over what the
departed one wrote instead of leaving the copy `LOST` and answers for it in
turn. So does a connection with the same session id that opens within two
seconds after the departed one ended; the server leaves the copy `DIRTY` for
that time and counts the departed writer in the `writers` of `META`.
OST shutdown stops socket reception, including incomplete requests, then
drains admitted requests and slot departures before destroying the I/O queue,
allowing the final consistency state to reach storage.

### SyncPropose — 208 bytes

SYNC_PREPARE uses the object ID, chunk offset and ballot. SYNC_ACCEPT also
sends `next` and the receiving member's configuration. The role is carried
in `config.role`.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                 uint8_t object_id[16]                                 |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                 uint64_t chunk_offset                                 |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 24  |                                Ballot ballot (16 bytes)                               |
     |                                                                                       |
 32  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 40  |                                 Ballot next (16 bytes)                                |
     |                                                                                       |
 48  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 56  |                               Config config (152 bytes)                               |
     |                                                                                       |
 64  |                                                                                       |
     |                                                                                       |
 72  |                                                                                       |
     |                                                                                       |
 80  |                                                                                       |
     |                                                                                       |
 88  |                                                                                       |
     |                                                                                       |
 96  |                                                                                       |
     |                                                                                       |
104  |                                                                                       |
     |                                                                                       |
112  |                                                                                       |
     |                                                                                       |
120  |                                                                                       |
     |                                                                                       |
128  |                                                                                       |
     |                                                                                       |
136  |                                                                                       |
     |                                                                                       |
144  |                                                                                       |
     |                                                                                       |
152  |                                                                                       |
     |                                                                                       |
160  |                                                                                       |
     |                                                                                       |
168  |                                                                                       |
     |                                                                                       |
176  |                                                                                       |
     |                                                                                       |
184  |                                                                                       |
     |                                                                                       |
192  |                                                                                       |
     |                                                                                       |
200  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
208
```


### Allocate — 60 bytes

Creates one copy of one chunk. `account_id` is the account that owns the
object (nil for none), recorded in the copy's metadata. `chunk_shift` is `log2(chunk_size)`, 0 for an
unchunked object; `stripe_width`/`failure_domain`/`width`/`member_role` are the
chunk's placement identity, stored with it.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                 uint8_t account_id[16]                                |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                 uint8_t object_id[16]                                 |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                 uint64_t chunk_offset                                 |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 40  |                                     uint64_t size                                     |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                 uint64_t stripe_width                                 |
     |                                                                                       |
     +----------+----------+----------+----------+-------------------------------------------+
 56  |  chunk_  | failure_ |  width   | member_  |
     |  shift   |  domain  |          |   role   |
     +----------+----------+----------+----------+
60
```

## Response payloads

### List rows — 48 bytes each

One row per (id, chunk offset); an id with several chunks spans consecutive
rows. `type` says what the row addresses: `CHUNK` (1) is one chunk stored at
`chunk_offset`; `OBJECT` (2) is a whole object addressed by id alone, with
`chunk_offset` 0. The MDS answers one `OBJECT` row per `mds://` object and one
`CHUNK` row per witness member. `account_id` is the owner of the object,
whoever asked. `reserved` is all 0. The **last** row is
always the resume cursor for the next page (a nil id once nothing is left),
never a result. An empty payload means the far end is already exhausted.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                 uint8_t account_id[16]                                |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                 uint64_t chunk_offset                                 |
     |                                                                                       |
     +----------+----------------------------------------------------------------------------+
 40  | uint8_t  |                            uint8_t reserved[7]                             |
     |   type   |                                                                            |
     +----------+----------------------------------------------------------------------------+
```

### Version rows — 16 bytes each

`LIST_VERSIONS`' answer: one row per version id,
in no particular order. An empty payload means the object has no versions
(always, on a backend without them).

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                uint8_t version_id[16]                                 |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```


### Location page — 16 bytes, then the locations

`LIST_LOCATIONS`' answer starts with the 16-byte `token` that resumes the
listing after the page, all 0 once nothing is left. A record follows for each
location of the page: its 2-byte `location_len`, then that many bytes of the
location, a rawstor location URI such as `ost://host:port`, not
null-terminated. An OST answers `-ENOSYS`.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t token[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------+-----------------------------------------------------------------+
 16  |uint16_t location_len|
     |                     |
     +---------------------+
```

### Meta — 233 bytes

The response describes one copy. `config.role` is its own
`RawstorObjectMemberRole` at `config.epoch`. Clients reconstruct membership from the
local roles reported by the members.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                 uint8_t account_id[16]                                |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                     uint64_t size                                     |
     |                                                                                       |
     +----------+----------+----------+----------+-------------------------------------------+
 24  |  state   |  chunk_  |  width   | member_  |              uint32_t writers             |
     |          |  shift   |          |   role   |                                           |
     +----------+----------+----------+----------+-------------------------------------------+
 32  |                               Config config (152 bytes)                               |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
 48  |                                                                                       |
     |                                                                                       |
 56  |                                                                                       |
     |                                                                                       |
 64  |                                                                                       |
     |                                                                                       |
 72  |                                                                                       |
     |                                                                                       |
 80  |                                                                                       |
     |                                                                                       |
 88  |                                                                                       |
     |                                                                                       |
 96  |                                                                                       |
     |                                                                                       |
104  |                                                                                       |
     |                                                                                       |
112  |                                                                                       |
     |                                                                                       |
120  |                                                                                       |
     |                                                                                       |
128  |                                                                                       |
     |                                                                                       |
136  |                                                                                       |
     |                                                                                       |
144  |                                                                                       |
     |                                                                                       |
152  |                                                                                       |
     |                                                                                       |
160  |                                                                                       |
     |                                                                                       |
168  |                                                                                       |
     |                                                                                       |
176  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
184  |                               Ballot promised (16 bytes)                              |
     |                                                                                       |
192  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
200  |                               Ballot accepted (16 bytes)                              |
     |                                                                                       |
208  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
216  |                                 uint64_t stripe_width                                 |
     |                                                                                       |
     +----------+----------------------------------------------------------------------------+
224  | failure_ |                           uint64_t version_size                            |
     |  domain  |                                                                            |
     +----------+----------------------------------------------------------------------------+
232  |          |
     +----------+
233
```

`stripe_width` and `failure_domain` are the placement policy the copy was
allocated under, 0 for none.

`version_size` is set in the `META` of a version whose copy `COMMIT_VERSION` has
marked as one of a registered version, to the `val` it gave, the logical size
of the object the version is of
([design](mds.md#a-version-the-database-lost)); it is 0 otherwise. `COMMIT_VERSION`
answers `-ENOENT` if the location has no such version, and succeeds on a
committed one.

### SyncReply — 234 bytes

`SYNC_PREPARE` and `SYNC_ACCEPT` return an `ok` byte followed by
[Meta](#meta--233-bytes) at offset 1. Both acceptance and refusal return the
copy's actual record. The C callback returns 1 for acceptance, 0 for
refusal, or negative errno for failure.

### RawstorLocationInfo — 16 bytes

`uint64_t used`, `uint64_t total` (see `<rawstor/location.h>`).

## Object (MDS) payloads

### ObjPolicy — 11 bytes

Embedded in ObjCreate and ObjDescriptor, at an 8-byte offset in both; the
`chunk_shift` that follows it there rounds its 3 trailing bytes out to 4, so
ObjDescriptor's `nchunks` stays aligned.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                 uint64_t stripe_width                                 |
     |                                                                                       |
     +----------+----------+----------+------------------------------------------------------+
  8  |redundancy|  width   | failure_ |
     |          |          |  domain  |
     +----------+----------+----------+
```

### ObjCreate — 68 bytes

`chunk_shift` is `log2(chunk_size)`; 0 is one chunk that spans the object, and
anything from 64 on is rejected.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                 uint8_t account_id[16]                                |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                                                                       |
     |                              uint8_t idempotency_key[16]                              |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                 uint64_t logical_size                                 |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 56  |                                  policy.stripe_width                                  |
     |                                                                                       |
     +----------+----------+----------+----------+-------------------------------------------+
 64  |redundancy|  width   | failure_ |  chunk_  |
     |          |          |  domain  |  shift   |
     +----------+----------+----------+----------+
```

ObjCreated and ObjVersionCommitted are a single `uint64_t revision`.

### ObjOp — 56 bytes

`OBJ_REMOVE`, `OBJ_REMOVE_VERSION`
(`version_id` = the version to remove), `OBJ_BEGIN_VERSION` (`version_id` =
the id to reserve) and the requests about
[operations and plans](#operations-and-plans); fields a command doesn't use are
0/nil.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                              uint8_t idempotency_key[16]                              |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                                                                       |
     |                                uint8_t version_id[16]                                 |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                     uint64_t val                                      |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

### ObjTransferred — 16 bytes

`OBJ_TRANSFER`'s reply: the `account_id` that owns the object when the MDS
answers (the request is refused with `-EBUSY` while the object has an operation
that is not done). A repeat of the request (the same `idempotency_key`) applies nothing
and reports the owner as it is then, which tells the client whether another
transfer has come in since its own.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                 uint8_t account_id[16]                                |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

### ObjDescriptor — 48 bytes, then the chunk layout

`RESOLVE_OBJECT`'s reply (and `OBJ_REMOVE`'s: the layout the object had): the
descriptor, then `nchunks` chunk entries of 34 bytes, each followed by its
`width` slots. A slot is 21 bytes followed by `location_len` bytes of its OST's
location URI (e.g. `ost://host:7777`, not null-terminated); `location_len` is 0
when the topology no longer lists that OST. A slot with a nil
`ost_id` and zero `location_len` represents a member missing from a recovery
scan. Clients retain its voting flags and skip connecting to it.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                     uint8_t id[16]                                    |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                 uint64_t logical_size                                 |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 24  |                                   uint64_t revision                                   |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                  policy.stripe_width                                  |
     |                                                                                       |
     +----------+----------+----------+----------+-------------------------------------------+
 40  |redundancy|  width   | failure_ |  chunk_  |              uint32_t nchunks             |
     |          |          |  domain  |  shift   |                                           |
     +----------+----------+----------+----------+-------------------------------------------+
```

The descriptor policy width counts DATA copies. A live chunk with a newly
placed even DATA width has one additional witness; its slot index equals the
policy width, after all DATA slots. The chunk entry width counts every slot,
including that witness. Version layouts contain DATA members only.

Each chunk entry is a live chunk's published membership record
([Migration](migration.md#immutable-membership-records-in-mds)): its
`revision` (a UUID), the record's `phase` (`0` settled, `1` add, `2` joint)
and the `plan_id` of the plan that introduced it, nil for none. A version's
layout has no record: a nil `revision`.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                  uint8_t revision[16]                                 |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                  uint8_t plan_id[16]                                  |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +----------+----------+-----------------------------------------------------------------+
 32  |  phase   |  width   |                          width slots...                         |
     |          |          |                                                                 |
     +----------+----------+~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~+
```

Each slot carries its `member_role` (`1` DATA, `2` WITNESS) and `flags`:
bit 0 (`RAWSTOR_OBJ_SLOT_VOTER`) when the member counts in the record's voter
set, bit 1 (`RAWSTOR_OBJ_SLOT_PREV_VOTER`) when it counts in the previous one
during a joint change. A version's members have neither.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                   uint8_t ost_id[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------+----------+----------+----------+--------------------------------+
 16  |uint16_t location_len|slot_index| member_  |  flags   |          location...           |
     |                     |          |   role   |          |                                |
     +---------------------+----------+----------+----------+~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~+
```

### ObjCommitVersion — 52 bytes, then members

Registers a version: `nmembers` ObjVersionMember records follow, one per
chunk copy that holds it, with the revision of the chunk's membership record it
was taken under, which has to be the published one still (`-ESTALE`
otherwise). The id has to be reserved by an `OBJ_BEGIN_VERSION` with the same
`idempotency_key` (`-ECANCELED` otherwise, `-EEXIST` for a registered one).
`OBJ_REMOVE_VERSION` replies with the same records, their revisions
nil (the copies to destroy), and keeps the version id used.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                uint8_t version_id[16]                                 |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                                                                       |
     |                              uint8_t idempotency_key[16]                              |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +-------------------------------------------+-------------------------------------------+
 48  |             uint32_t nmembers             |
     |                                           |
     +-------------------------------------------+
```

ObjVersionMember — 40 bytes:

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                uint64_t logical_index                                 |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
  8  |                                                                                       |
     |                                  uint8_t ost_id[16]                                   |
     |                                                                                       |
 16  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 24  |                                                                                       |
     |                                 uint8_t revision[16]                                  |
     |                                                                                       |
 32  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```


### OstRegister — 64 bytes, then the location and the domain

An OST enters itself in the topology of the MDS of its cluster and keeps
itself there by sending it again every heartbeat interval ([MDS
design](mds.md#ost-registration)). `ost_id` is the OST's id: an OST peer may
send only its own (the id of its certificate, `-EPERM` otherwise), and no other
peer may send it at all (`-EACCES`). `location_len` bytes follow the 64: the
location URI clients reach the OST's store at, such as `ost://host:port`; then
`domain_len` bytes: its failure domain path, `[[[dc/]row/]rack/]server`. Neither
is null-terminated. `weight` is the OST's share of new chunks. With
`OST_SAMPLED` (bit 0) in `flags`, `used` and `total` (as `LOCATION_INFO` reports
them) and `members`/`members_hash` (the [member digest](mds.md#space-and-the-member-digest))
are the OST's latest sample; without it they are 0 and the MDS keeps the sample
it has. `OST_LEAVING` (bit 1) says the OST is stopping: nothing more is placed on
it until it registers again. `-EINVAL` for a malformed location or domain, or a location with user
information,
`-EEXIST` for an id that is available at another location.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                   uint8_t ost_id[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                    uint64_t weight                                    |
     +---------------------------------------------------------------------------------------+
 24  |                                     uint64_t used                                     |
     +---------------------------------------------------------------------------------------+
 32  |                                    uint64_t total                                     |
     +---------------------------------------------------------------------------------------+
 40  |                                   uint64_t members                                    |
     +---------------------------------------------------------------------------------------+
 48  |                                 uint64_t members_hash                                 |
     +----------+--------------------------------+---------------------+---------------------+
 56  |  flags   |        uint8_t reserved[3]     |uint16_t location_len| uint16_t domain_len |
     +----------+--------------------------------+---------------------+---------------------+
```

### OstRegistered — 16 bytes

What the MDS asks of the OST, in milliseconds: `heartbeat_interval` until it
registers again (an OST that has not registered for three of them is
unavailable), `info_interval` that a sample is good for, and
`info_refresh_delay` after the OST created or removed a member before it takes
the next one. `reserved` is 0.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +-------------------------------------------+-------------------------------------------+
  0  |        uint32_t heartbeat_interval        |          uint32_t info_interval           |
     +-------------------------------------------+-------------------------------------------+
  8  |        uint32_t info_refresh_delay        |             uint32_t reserved             |
     +-------------------------------------------+-------------------------------------------+
```

### ResolveMembership — 40 bytes

`RESOLVE_MEMBERSHIP`'s request: one live chunk (`id` and the chunk's `offset`)
and its membership record by `revision`
([Migration](migration.md#resolving-slots-during-a-change)). The reply is that
chunk's entry and slots, as in ObjDescriptor's chunk layout. `-ESTALE` for a
revision the chunk does not have, `-ENOENT` for an unknown object or chunk.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                     uint8_t id[16]                                    |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 24  |                                  uint8_t revision[16]                                 |
     |                                                                                       |
 32  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

## Operations and plans

The change of an object's members ([Migration](migration.md#mds-side)): an
operation on the object, carried out one chunk at a time by plans that an
executor drives.

`OBJ_OPERATION_START` answers with the object's operation: the one it started,
or the one the object has when that asks for the same; `-EBUSY` for another
one. `operation_id` names the run that carries the operation out, which holds
it for a plan lease, extended by the calls about its plans: the same ask under
another id is `-EAGAIN` while the lease holds, and once it has lapsed takes the
operation over under its id, after which the earlier one is `-ESTALE`: the
plans in flight get the next `generation`, with no lease. A resize
is held by nobody and keeps its id. A drain is started, aborted and finished by
an administrator only (`-EACCES`). `OBJ_OPERATION_ABORT` and `_FINISH` answer
with it too; `_FINISH` is
`-EBUSY` while a plan is in flight, and `-EINVAL` for a running `MIRRORS` that
not every chunk has the width of yet.
A `RESIZE` to the size the object has is answered with `state` done and starts
nothing.

`OBJ_PLAN_CREATE` answers with the chunk's new plan, or with the one it has,
in an aborting operation too; `-ECANCELED` for a chunk with none then. A plan
of another `owner` whose lease holds is `-EBUSY`; one whose lease has run out
is answered to the caller, who owns it from then on under the next
`generation`. The requests about a
plan name it in ObjOp's `id`: `RENEW` extends the lease and tells the
operation's state, `PUBLISH`, `CLOSE` and `ABORT` move the plan on, all four with the
owner's `generation` (`-ESTALE` for an older one). The membership records a
plan names are read by `RESOLVE_MEMBERSHIP`. `RELEASED` records that a copy
the plan leaves behind -- a replaced one of a closed plan, an added one of an
aborted one -- is gone. One still in flight is `-EINVAL`. An unknown plan is
`-ENOENT`, which an ended one with
nothing left to release may become a day after its end.

`OBJ_PLAN_RELEASES` names the object, not a plan: it answers with an ObjRelease
record for every such copy of the object's chunks that is not released yet, so
that an executor needs no plan id to finish what another one left. The records
of a removed object stay, for an administrator: it has no owner any more.

`OBJ_PLAN_PUBLISH` adds the data members the plan adds to the layouts of the
chunk's versions, so the executor copies the versions to them first. It is
`-ETXTBSY` if a version would be left with no copy.

### ObjOperation — 111 bytes

Both `OBJ_OPERATION_START`'s request (`state` 0) and the reply of the three
operation commands (`idempotency_key` nil). `id` is the object;
`operation_id` is generated by the client. `type` is `MIGRATE` = 1, `MIRRORS` =
2, `DRAIN` = 3 or `RESIZE` = 4; `state` is `RUNNING` = 1, `ABORTING` = 2 or `DONE` = 3.
`from_ost` and `to_ost` are the entries of a `MIGRATE` or `DRAIN`, `width` the
data copies a `MIRRORS` asks for and `size` the bytes a `RESIZE` grows the
object to; what a type does not use is nil or 0. A `MIRRORS` of `width` 0 asks
for as many copies as the object has when the MDS starts it, and is answered
with that number. `account_id` is answered: the owner of the object.

A request may name an entry by its location URI instead of its id: the id is
then nil, and `from_len` or `to_len` bytes follow the payload, not
null-terminated, `from` before `to`. The MDS answers `-ENOENT` for a location
its topology does not have and `-EINVAL` for one that several entries are at,
or for an entry named both ways or by an operation other than `MIGRATE` and
`DRAIN`. Where the object's unfinished operation already has an entry at that
location, it is the one meant. An answer has no such bytes.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                              uint8_t idempotency_key[16]                              |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                                                                       |
     |                               uint8_t operation_id[16]                                |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                                                                       |
     |                                 uint8_t from_ost[16]                                  |
     |                                                                                       |
 56  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 64  |                                                                                       |
     |                                  uint8_t to_ost[16]                                   |
     |                                                                                       |
 72  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 80  |                                     uint64_t size                                     |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 88  |                                                                                       |
     |                                uint8_t account_id[16]                                 |
     |                                                                                       |
 96  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
104  | type | state | width |     from_len    |      to_len     |
     +------+-------+-------+-----------------+-----------------+
111
```

### ObjPlanCreate — 72 bytes

`OBJ_PLAN_CREATE`'s request: the chunk at `offset` of the object `id`,
under the object's operation `operation_id`; `owner` is the id the executor
drew for this run.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                              uint8_t idempotency_key[16]                              |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                                                                       |
     |                               uint8_t operation_id[16]                                |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                                                                       |
     |                                   uint8_t owner[16]                                   |
     |                                                                                       |
 56  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 64  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

### ObjPlan — 161 bytes

A chunk's plan: its owner with the `generation` of that ownership, and the
revisions of the membership record it starts from and of those of the change.
`state` is `CREATED` = 1, `PUBLISHED` = 2, `CLOSED` = 3 or `ABORTED` = 4.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                  uint8_t plan_id[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                                                                       |
     |                               uint8_t operation_id[16]                                |
     |                                                                                       |
 40  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 48  |                                                                                       |
     |                                   uint8_t owner[16]                                   |
     |                                                                                       |
 56  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 64  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 72  |                                  uint64_t generation                                  |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 80  |                                                                                       |
     |                              uint8_t source_revision[16]                              |
     |                                                                                       |
 88  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 96  |                                                                                       |
     |                               uint8_t add_revision[16]                                |
     |                                                                                       |
104  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
112  |                                                                                       |
     |                              uint8_t joint_revision[16]                               |
     |                                                                                       |
120  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
128  |                                                                                       |
     |                             uint8_t settled_revision[16]                              |
     |                                                                                       |
136  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
144  |                                                                                       |
     |                              uint8_t abort_revision[16]                               |
     |                                                                                       |
152  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
160  | state |
     +-------+
```

### ObjRelease — 42 bytes + location

A copy `OBJ_PLAN_RELEASES` reports: the plan that left it behind, the OST it is
on and the chunk's `offset`. `location_len` bytes of the OST's location follow,
none for an OST the topology no longer has.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                  uint8_t plan_id[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                  uint8_t ost_id[16]                                   |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 40  |     location_len      |
     +-----------------------+
```

### ObjRenewed — 1 byte

`OBJ_PLAN_RENEW`'s reply: the operation's `state`, as in ObjOperation.

## Releases of an OST

An OST asks which copies ended plans left in its store, releases them and
reports each one ([migration](migration.md#releases-an-ost-collects)). An OST
peer may name its own id only.

`OST_RELEASES` answers with an OstReleaseEntry for every copy `ost_id` still
has to release of the plans after `plan_id` (nil: from the start), in the order
of their ids, at most 256 of them: a full page is followed by a request for
the plans after its last one. With `flags` = 1 it answers for `plan_id` alone,
with one entry or none. `OST_RELEASED` records that the copy `plan_id` left on
`ost_id` is gone, as `OBJ_PLAN_RELEASED` does.

### OstBallots, OstBallotEntry, OstVote

The register requests of the plans the MDS ends itself
([migration](migration.md#plans-the-mds-ends)). `OST_BALLOTS` carries the
asking OST's `ost_id` (16 bytes) and answers with at most 16 entries, each
handed out once. `OST_VOTE` answers one of them.

| OstBallotEntry | Size | Meaning |
|---|---|---|
| `request` | 8 | names the request in its `OST_VOTE` |
| `plan_id` | 16 | the plan being ended |
| `cmd` | 2 | `SYNC_PREPARE` or `SYNC_ACCEPT` |
| `reserved` | 6 | zero |
| `propose` | as SyncPropose | the request's body; `config` of an accept alone |

| OstVote | Size | Meaning |
|---|---|---|
| `ost_id` | 16 | the answering OST |
| `request` | 8 | the entry's |
| `res` | 4 | 0, or the negative errno of a request the copy could not take |
| `reserved` | 4 | zero |
| `reply` | as SyncReply | zero when `res` is not 0 |

### OstRelease — 40 bytes

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                  uint8_t ost_id[16]                                   |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                  uint8_t plan_id[16]                                  |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |   flags    |                              reserved[7]                                 |
     +------------+--------------------------------------------------------------------------+
```

### OstReleaseEntry — 40 bytes

The plan that left the copy, and the object and chunk `offset` it is of.

```text
     +0         +1         +2         +3         +4         +5         +6         +7
     +---------------------------------------------------------------------------------------+
  0  |                                                                                       |
     |                                  uint8_t plan_id[16]                                  |
     |                                                                                       |
  8  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 16  |                                                                                       |
     |                                    uint8_t id[16]                                     |
     |                                                                                       |
 24  |                                                                                       |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
 32  |                                    uint64_t offset                                    |
     |                                                                                       |
     +---------------------------------------------------------------------------------------+
```

## Witness member operations

URI schemes do not encode member roles. `META.member_role` identifies the
addressed member. If the last member is unavailable, its role follows from
the complete target and data width. A quorum always uses the complete
address count.

Both OST and MDS accept `ALLOCATE` with `member_role = 2` to create a
metadata-only member, `META` to read it and `RELEASE` to remove it.
The register's `SYNC_PREPARE` and `SYNC_ACCEPT` requests record the
configuration and the ballots atomically, serialized with member state
transitions and persisted before the reply. Proposals list all members in
the target's stable order. Each receiver persists and returns its own `config.role`. The witness is in-sync while it takes
part. A witness that misses a transition keeps its preceding epoch and
requires reattachment when it returns. A
witness holds no copy and no writer session: its `state` stays as created.
MDS accepts these operations independently of its `OBJ_*` layout registry.
`width` is data-copy redundancy. The proposal and client-side role vectors
include the witness. One witness per chunk is allowed only with an even data-member count.

A manual branch resolution records EXCLUDED for every non-winner through
`SYNC_ACCEPT` under a ballot above every one seen, regardless of its member
type.
Witnesses do not accept data I/O or object versions.

Ordinary `LIST` reports every registered MDS object and native witness member,
using `RawstorFrameListEntry` rows plus the final pagination cursor row.
Registered objects are `OBJECT` rows at offset zero; witness records are
`CHUNK` rows carrying their real chunk offsets. Limits count IDs, and all
offsets of an ID stay on one page. The row type alone says which kind of
address was listed.


## Authorization

MDS and OST read the access policy from the authenticated leaf certificate.
No authorization payload is added to `RESOLVE_OBJECT` or `OBJ_REMOVE` layouts; their
chunk slots contain the member identity and location. Both services check
certificate expiry for new account commands, the closed command table in
[Security](security.md#roles-and-permissions-per-command), object restrictions and
the object's owner. Foreign objects return `-ENOENT`; insufficient permissions
return `-EACCES`. The account of an allocation must match the certificate.

The signed policy is a noncritical private X.509 extension with UUID-derived
OID `2.25.110097391626234565544022595913142399087` (UUID
`52d3fc80-54f7-49a5-932b-28eb45da706f`). Its extnValue contains the DER encoding
of a UTF8String with this canonical ASCII content:

```text
rawstor-access
3
018f4e2a-2222-7000-8000-000000000002=1
018f4e2a-2222-7000-8000-000000000003=0
```

The second line is the default role: none=0, reader=1, writer=2, manager=3. Following lines
are optional per-object restrictions, sorted by canonical lowercase UUID,
with decimal masks (`read=1`, `write=2`, `manage=4`). Each line,
including the final one, ends in a newline. At most 128 objects are allowed;
duplicate objects, nil UUIDs, unknown roles/bits, noncanonical content,
trailing DER data and duplicate policy extensions are rejected. A missing
extension grants no account permissions. Provider certificates must not carry it.

An explicit object mask overrides the account role's default permissions and
covers all chunks and versions of that object. Objects not listed retain the
role's defaults. With `none`, every unlisted object is denied. All snapshot
data is read-only; a manager may manage versions of an allowed object.
The certificate SAN provides the account; it is not duplicated in the policy.

The policy is noncritical so standard TLS certificate verification remains
in effect without suppressing unknown-critical-extension errors. RawStor
itself requires a usable policy for account access and parses it strictly.
The CA signs it along with the identity, expiry and other certificate fields.

A removal retry checks the certificate's current policy and the account saved
with the removal record. It can return the recorded layout only to the owning
account or provider admin; OST independently checks the owner of each member.
