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

MDS routes objects and versions using `slots`. Each row names a location
in `osts` for one byte offset, membership revision and slot index. Live
objects record their placement slots. Versions record the DATA copies that
hold the snapshot, at revision 0 with no votes. The OST addresses a snapshot
by the origin UUID, byte offset and version UUID.

Each chunk of a live object has immutable membership records in
`memberships`, one per revision
([Migration](migration.md#immutable-membership-records-in-mds)). A record
holds its phase (`0` settled, `1` add, `2` joint) and the `plan_seq` of the
plan that introduced it, 0 for none. Its slots are the `slots` rows of the
same object, offset and revision: each with its `member_role` (`1` DATA,
`2` WITNESS) and whether it counts in the record's voter set (`voter`) and,
during a joint change, in the previous one (`prev_voter`). Revisions are drawn
from the object's `membership_counter`. One record per chunk is `published`:
the one `RESOLVE` returns.

```mermaid
classDiagram
    direction LR
    objects "1" *-- "*" memberships : object_id, cascade
    objects "1" *-- "*" slots : object_id, cascade
    objects "0..1" -- "*" objects : origin_id, restrict
    memberships "1" ..> "*" slots : offset, revision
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
      placement_seed
      revision
      membership_counter
    }
    class memberships {
      object_id PK
      offset PK
      revision PK
      phase
      plan_seq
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
`memberships_published` is a unique partial index on `(object_id, offset)`
over the published records: at most one per chunk.
`slots_by_ost` indexes `(ost_id, object_id)` to find live and version slots
held at a location.

## Incarnation

The single row of `mds` holds the database's `incarnation`: a random nonzero
64-bit value drawn when the database is created and drawn again by
reconstruct. Membership revisions are meaningful only within it; MDS returns
it in `RESOLVE` and in the reply to an OST's registration.

```mermaid
classDiagram
    direction LR
    class mds {
      id PK
      incarnation
    }
```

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

The `account_id` columns store owner UUIDs issued through the PKI. A nil UUID
represents an unowned record where applicable.
`applied_mutations.result` holds the encoded result of the operation.
When recording a new result, MDS uses `created_at` to remove replay
records older than 24 hours.

## SQLite storage

MDS enables WAL, `synchronous=FULL` and foreign-key enforcement. UUIDs are
16-byte `BLOB` values. The encoded witness and replay records are also
`BLOB` values. `osts.location` and `osts.domain` are `TEXT`.
The remaining columns are `INTEGER`. All tables except `objects` and `mds`
use `WITHOUT ROWID`; `mds.id` is always 0.

MDS uses `PRAGMA user_version` to decide whether to initialize or open a
database. Version 0 triggers initialization and version 1 identifies the
current schema. Other versions are rejected. Databases created with an
earlier schema require a new file, even if they also report version 1.
See [reconstruction](mds.md#reconstruct--dr) for which live object
metadata can be recovered from OSTs.
