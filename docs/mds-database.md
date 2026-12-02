# MDS database schema

[rawstor-mds](mds-server.md) stores its placement and witness state in SQLite.
It enables write-ahead logging (WAL), `synchronous=FULL`, and foreign-key
enforcement on each connection. UUIDs are stored as 16-byte `BLOB` values.

The schema uses `PRAGMA user_version = 3`. On startup, MDS initializes a new
database or opens a database at this version. It rejects older and newer
versions. Databases with the former `chunk_map` table require a new database
file. See [reconstruction](mds.md#reconstruct--dr) for which live object
metadata can be recovered from OSTs.

## Tables

All columns are required. The table below lists primary-key columns separately
from the other columns. All tables except `objects` use `WITHOUT ROWID`.

| Table | Primary key | Other columns | Purpose |
|---|---|---|---|
| `accounts` | `id` | `created_at` | Account registry, including the default account. |
| `topology` | `id` | `location`, `weight`, `roles`, `domain`, `used`, `total`, `members`, `members_hash` | Registered OSTs and the MDS's own witness location, with placement policy and the latest reported space and membership sample. |
| `objects` | `id` | `account_id`, `logical_size`, `chunk_size`, `width`, `failure_domain`, `stripe_width`, `placement_seed`, `revision`, `created_at` | Live object descriptor, owner and placement policy. `revision` is the object-level counter. |
| `chunk_layout` | `id, logical_index, slot_index` | `ost_id` | One row per slot of a live chunk. `logical_index` identifies the chunk, and `slot_index` orders its slots. |
| `versions` | `id, version_id` | `logical_size`, `created_at` | Registered object versions with their sizes at commit. |
| `version_members` | `id, version_id, logical_index, ost_id` | | Locations of the DATA copies belonging to a version. |
| `witnesses` | `id, chunk_offset` | `record`, `account_id` | Durable records of witnesses hosted by the MDS. The key uses a byte offset. `record` is the encoded member metadata. |
| `applied_mutations` | `idempotency_key` | `type`, `id`, `result`, `created_at` | Idempotent mutation results. MDS stores a mutation and its replay result in the same transaction. |
| `removed_owners` | `idempotency_key` | `id`, `account_id` | Former owner used to authorize a removal retry after the object or version was deleted. |

Most fields besides UUIDs are SQLite `INTEGER` values. `topology.location`
and `topology.domain` are `TEXT`. `witnesses.record` and
`applied_mutations.result` are encoded `BLOB` values.

## Relationships and indexes

| Referencing columns | Referenced columns | On delete |
|---|---|---|
| `chunk_layout.id` | `objects.id` | Cascade |
| `versions.id` | `objects.id` | No action. MDS reports `EBUSY` when versions remain. |
| `version_members.(id, version_id)` | `versions.(id, version_id)` | Cascade |
| `removed_owners.idempotency_key` | `applied_mutations.idempotency_key` | Cascade |

The placement rows' `ost_id` values refer to `topology.id` in the application.
Account IDs refer to the account registry, with the nil UUID representing an
unowned record where applicable. These references have no SQL foreign keys.
MDS-hosted witness records are independent of live placement and version
records.

`chunk_layout_by_ost` and `version_members_by_ost` index `(ost_id, id)`.
They support looking up the slots and version members held by a topology entry.
