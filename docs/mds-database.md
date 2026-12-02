# MDS database schema

[rawstor-mds](mds-server.md) stores the object layouts, topology and
MDS-hosted witness records in SQLite. The diagrams show the physical tables.
Solid links are SQLite foreign keys. Dashed arrows show references resolved
by MDS. `PK` marks the primary-key columns.

## Objects and placement

An object is routed through `chunk_layout`. Each row identifies one slot
by chunk index and slot index, and names its location in `topology`.
A committed version records its own size and DATA member locations.

```mermaid
classDiagram
    direction TB
    objects "*" ..> "0..1" accounts : account_id
    objects "1" *-- "*" chunk_layout : id, cascade
    objects "1" -- "*" versions : id
    versions "1" *-- "*" version_members : id and version_id, cascade
    chunk_layout "*" ..> "1" topology : ost_id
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
    class chunk_layout {
      id PK
      logical_index PK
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

`objects.revision` tracks changes to the object descriptor and layout.
The foreign key from `versions` prevents deleting an object with registered
versions. MDS reports `EBUSY` in that case.

Both `chunk_layout_by_ost` and `version_members_by_ost` index `(ost_id, id)`.
MDS uses them to find the live slots and version members held at a location.

## Witnesses and mutation replay

A witness record is addressed by object ID and byte offset. It has its own
lifecycle and can exist independently of the object's placement rows.
MDS records a mutation and its replay result in the same transaction. For
removals, it also records the former owner so it can authorize retries after
the object or version has been deleted.

```mermaid
classDiagram
    direction TB
    witnesses "*" ..> "0..1" accounts : account_id
    removed_owners "*" ..> "0..1" accounts : account_id
    applied_mutations "1" *-- "0..1" removed_owners : idempotency_key, cascade
    class accounts {
      id PK
      created_at
    }
    class witnesses {
      id PK
      chunk_offset PK
      account_id
      record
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
`witnesses.record` holds encoded member metadata, and
`applied_mutations.result` holds the encoded result of the operation.

## SQLite storage

MDS enables WAL, `synchronous=FULL` and foreign-key enforcement. UUIDs are
16-byte `BLOB` values. The encoded witness and replay records are also
`BLOB` values. `topology.location` and `topology.domain` are `TEXT`.
The remaining columns are `INTEGER`. All tables except `objects` use
`WITHOUT ROWID`.

The schema uses `PRAGMA user_version = 3`. MDS initializes a new database
file or opens one at this version. Databases with the former `chunk_map`
table require a new file. See [reconstruction](mds.md#reconstruct--dr) for
which live object metadata can be recovered from OSTs.
