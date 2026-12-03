# MDS database schema

[rawstor-mds](mds-server.md) stores the object layouts, topology and
MDS-hosted witness records in SQLite. The diagrams show the physical tables.
Solid links are SQLite foreign keys. Dashed arrows show references resolved
by MDS. `PK` marks the primary-key columns.

## Objects and placement

MDS routes objects using `slots`. Each row identifies one slot by the
chunk's byte offset within the object and the slot index within that chunk.
The row names the slot's location in `topology`.
A committed version records its own size and DATA member locations.

A witness record is addressed by object ID and byte offset. It has its own
lifecycle and can exist independently of the object's placement rows.

```mermaid
classDiagram
    direction TB
    objects "*" ..> "0..1" accounts : account_id
    witnesses "*" ..> "0..1" accounts : account_id
    objects "1" *-- "*" slots : id, cascade
    objects "1" -- "*" versions : id
    versions "1" *-- "*" version_members : id and version_id, cascade
    slots "*" ..> "1" topology : ost_id
    version_members "*" ..> "1" topology : ost_id
    class accounts {
      id PK
      created_at
    }
    class objects {
      id PK
      account_id
      logical_size
      chunk_size
      width
      failure_domain
      stripe_width
      placement_seed
      revision
      created_at
    }
    class slots {
      id PK
      offset PK
      slot_index PK
      ost_id
    }
    class versions {
      id PK
      version_id PK
      logical_size
      created_at
    }
    class version_members {
      id PK
      version_id PK
      logical_index PK
      ost_id PK
    }
    class witnesses {
      id PK
      chunk_offset PK
      account_id
      record
    }
    class topology {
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

`witnesses.record` holds encoded member metadata.

`objects.revision` tracks changes to the object descriptor and layout.
The foreign key from `versions` prevents deleting an object with registered
versions. MDS reports `EBUSY` in that case.

Both `slots_by_ost` and `version_members_by_ost` index `(ost_id, id)`.
MDS uses them to find the live slots and version members held at a location.

## Mutation replay

MDS records a mutation and its replay result in the same transaction. For
removals, it also records the former owner so it can authorize retries after
the object or version has been deleted.

```mermaid
classDiagram
    direction TB
    removed_owners "*" ..> "0..1" accounts : account_id
    applied_mutations "1" *-- "0..1" removed_owners : idempotency_key, cascade
    class accounts {
      id PK
      created_at
    }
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

A nil account UUID represents an unowned record where applicable.
`applied_mutations.result` holds the encoded result of the operation.

## SQLite storage

MDS enables WAL, `synchronous=FULL` and foreign-key enforcement. UUIDs are
16-byte `BLOB` values. The encoded witness and replay records are also
`BLOB` values. `topology.location` and `topology.domain` are `TEXT`.
The remaining columns are `INTEGER`. All tables except `objects` use
`WITHOUT ROWID`.

MDS uses `PRAGMA user_version` to decide whether to initialize or open a
database. Version 0 triggers initialization and version 1 identifies the
current schema. Other versions are rejected. Older placement schemas
require a new file. See
[reconstruction](mds.md#reconstruct--dr) for which live object metadata
can be recovered from OSTs.
