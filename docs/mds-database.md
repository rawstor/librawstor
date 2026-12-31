# MDS database schema

[rawstor-mds](mds-server.md) stores the object layouts, topology and
MDS-hosted witness records in SQLite. The diagrams show the physical tables.
Solid links are SQLite foreign keys. Dashed arrows show references resolved
by MDS. `PK` marks the primary-key columns.

## Objects and placement

Live objects and read-only versions share the UUID namespace in `objects`.
A live object has a null `origin_id`. A version uses its version UUID as
`id`, points to its live object through `origin_id`, and stores the
descriptor at commit time. A transfer updates the owner of the live
object and its versions together.

A row with `deleted` set is no version: it keeps a version id from being
used again. `rawstor-mds` records one before the first copy of a version is
taken, naming in `creation_key` the creation that may register it, keeps it when
the version is removed, and removes it with the object. `creation_key` is NULL
for a removed version. It is the nil UUID for an id that no creation holds, but
that `--reconstruct` has not seen removed either: a reservation the database
had, or an id found on unmarked copies only. A later scan registers such a
version if it finds a marked copy of it.

MDS routes objects and versions using `slots`. Each row names a location
in `osts` for one byte offset, membership revision and slot index. Live
objects record their placement slots. Versions record the DATA copies that
hold the snapshot, under a nil revision with no votes. The OST addresses a snapshot
by the origin UUID, byte offset and version UUID.

Each chunk of a live object has a row in `chunks` for each of its immutable
membership records, one per revision
([Migration](migration.md#immutable-membership-records-in-mds)). A record
holds its phase (`0` settled, `1` add, `2` joint) and the `plan_id` (a UUID)
of the plan that introduced it, nil for none. Its slots are the `slots` rows of the
same object, offset and revision: each with its `member_role` (`1` DATA,
`2` WITNESS) and whether it counts in the record's voter set (`voter`) and,
during a joint change, in the previous one (`prev_voter`). A revision is a
UUID the MDS draws. One record per chunk is `published`:
the one `RESOLVE_OBJECT` returns. The others belong to a
[plan](#operations-and-plans), and their
slots do not count as members of the object.

```mermaid
classDiagram
    direction LR
    objects "1" *-- "*" chunks : object_id, cascade
    objects "1" *-- "*" slots : object_id, cascade
    objects "0..1" -- "*" objects : origin_id, restrict
    chunks "1" ..> "*" slots : offset, revision
    slots "*" ..> "1" osts : ost_id
    class objects {
      id PK
      origin_id
      account_id
      logical_size
      chunk_size
      width
      failure_domain
      stripe_width
      revision
      deleted
      creation_key
    }
    class chunks {
      object_id PK
      offset PK
      revision PK
      phase
      plan_id
      published
    }
    class slots {
      object_id PK
      offset PK
      revision PK
      slot_index PK
      ost_id
      member_role
      voter
      prev_voter
    }
    class osts {
      id PK
      location
      weight
      roles
      domain
      used
      total
      members
      members_hash
    }
```

A live object's `revision` tracks changes to its descriptor and layout.
A version keeps the revision assigned when it was committed. The
`origin_id` foreign key prevents deleting a live object with versions.
MDS reports `EBUSY` in that case.

`objects_by_origin` indexes `(origin_id, id)` for listing versions.
`chunks_published` is a unique partial index on `(object_id, offset)`
over the published records: at most one per chunk.
`slots_by_ost` indexes `(ost_id, object_id)` to find live and version slots
held at a location.

## Operations and plans

A change of an object's members is an operation on the object, carried out
one chunk at a time by plans
([Migration](migration.md#mds-side)).

`operations` holds at most one row per object: what is asked for (`type`:
`1` migrate, `2` mirrors, `3` drain; `from_ost`, `to_ost`, `width`), its
`state` (`1` running, `2` aborting, `3` done) and `lease_until`, the end of the
lease of the run `operation_id` names (milliseconds since the epoch; 0 for a
resize, which no run holds).

`plans` holds the plans of the chunks, one per `plan_id`. A plan
names the `operation_id` it carries out, its `owner` with the `generation`
of that ownership, the end of the owner's lease (`lease_until`, milliseconds
since the epoch) and its `state` (`1` created, `2` published, `3` closed,
`4` aborted). A plan in state `1` or `2` is in flight. The five revision
columns name `chunks` records of the plan's chunk: the one the change starts
from (`source`), the `add`, `joint` and `settled` steps of the change, and
the one an abort decides (`abort`). Closing or aborting a plan deletes the
records that are no longer published, so an ended plan may name records that
are gone. A plan is not tied to its object by a foreign key: removing the
object keeps its plans, and with them what is still to be released.
`ended_at` is when the plan was closed or aborted, in seconds since the epoch.
A day later, as long as an `applied_mutations` record lives, a plan with nothing
left to release and no record naming it is removed with its changes, by the next
plan creation.
Reconstruct removes all of them: it does not know the database they came from,
and a copy one of them was to release may be a member again.

`plan_changes` holds the members a plan takes away from the chunk
(`added` = 0) and the ones it puts in (`added` = 1). The end of the plan
leaves the copies of one of the two behind, the first for a closed plan and
the second for an aborted one, and `released` marks those already released.

```mermaid
classDiagram
    direction LR
    objects "1" *-- "0..1" operations : object_id, cascade
    plans "*" ..> "0..1" objects : object_id
    plans "1" *-- "*" plan_changes : plan_id, cascade
    plans "1" ..> "*" chunks : offset, revisions
    operations "*" ..> "0..2" osts : from_ost, to_ost
    plan_changes "*" ..> "1" osts : ost_id
    class operations {
      object_id PK
      operation_id
      type
      from_ost
      to_ost
      width
      size
      state
      lease_until
    }
    class plans {
      plan_id PK
      object_id
      offset
      operation_id
      owner
      generation
      lease_until
      state
      source_revision
      add_revision
      joint_revision
      settled_revision
      abort_revision
      ended_at
    }
    class plan_changes {
      plan_id PK
      ost_id PK
      added
      released
    }
```

`plans_in_flight` is a unique partial index on
`(object_id, offset)` over the plans in flight: at most one per chunk.
`plans_by_chunk` indexes `(object_id, offset, state)` to find the
ended plans of a chunk.

## Local witness state

When MDS hosts a witness, it persists that member's quorum state in
`witnesses.record`. The witness is addressed by object ID and byte offset.
It can serve a directly addressed chunk and keeps its state when MDS
reconstructs the placement index.

```mermaid
classDiagram
    direction LR
    class witnesses {
      object_id PK
      chunk_offset PK
      account_id
      record
    }
```

## Mutation replay

MDS records a mutation and its replay result in the same transaction. For
removals, it also records the former owner so it can authorize retries after
the object or version has been deleted.

```mermaid
classDiagram
    direction LR
    applied_mutations "1" *-- "0..1" removed_owners : idempotency_key, cascade
    class applied_mutations {
      idempotency_key PK
      type
      id
      result
      created_at
    }
    class removed_owners {
      idempotency_key PK
      id
      account_id
    }
```

The `account_id` columns store owner UUIDs; the nil UUID is an account like
any other.
`applied_mutations.result` holds the encoded result of the operation.
When recording a new result, MDS uses `created_at` to remove replay
records older than 24 hours.

## SQLite storage

MDS enables WAL, `synchronous=FULL` and foreign-key enforcement. UUIDs are
16-byte `BLOB` values. The encoded witness and replay records are also
`BLOB` values. `osts.location` and `osts.domain` are `TEXT`.
The remaining columns are `INTEGER`. All tables except `objects` use
`WITHOUT ROWID`.

MDS uses `PRAGMA user_version` to decide whether to initialize or open a
database. The current schema is version 0: its tables are created on open if
they are not there. Other versions are rejected.
See [reconstruction](mds.md#reconstruct--dr) for which live object
metadata can be recovered from OSTs, and
[MDS on PolarDB](mds-polardb.md#postgresdatabase-in-rawstor-mds) for the
planned PostgreSQL / PolarDB-on-RawStor backend mapping of this schema.
