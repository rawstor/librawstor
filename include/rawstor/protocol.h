/**
 * Copyright (C) 2025-2026, Vasily Stepanov (vasily.stepanov@gmail.com)
 *
 * SPDX-License-Identifier: LGPL-3.0
 */

#ifndef RAWSTOR_PROTOCOL_H
#define RAWSTOR_PROTOCOL_H

#include <rawstor/target.h>

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RAWSTOR_PACKED __attribute__((packed))

#define RAWSTOR_MAGIC 0x72737472 // "rstr" as ascii

/*
 * Capabilities negotiated by HANDSHAKE. The default mask applies to all
 * connections. An OST connection can additionally negotiate RDMA.
 */
#define RAWSTOR_FEATURE_RDMA (UINT64_C(1) << 0)
#define RAWSTOR_FEATURE_EC (UINT64_C(1) << 1)
#define RAWSTOR_FEATURES_SUPPORTED UINT64_C(0)

/*
 * Accounts (docs/accounts.md). An object has one account, its owner, recorded
 * when it is created (OBJ_CREATE, ALLOCATE) and reported by META; it is not
 * part of the object's address: an object id is unique on its own. LIST names
 * the scope of the objects it lists (RawstorListScope). The nil UUID is an
 * account like any other. On creation without an explicit account, the client
 * uses the account from its certificate or RAWSTOR_DEFAULT_ACCOUNT
 * (<rawstor/location.h>).
 */

/*
 * One command space for every server role, grouped into reserved ranges
 * (docs/mds.md, "Wire protocol"):
 *
 *   0x00        session   -- every role
 *   0x01..0x1f  data      -- OST
 *   0x20..0x3f  metadata  -- shared between OST and MDS (the witness subset)
 *   0x40..0x5f  object    -- MDS
 *
 * A server answers -ENOSYS to any opcode outside its role. SET_SYNC_STATE
 * (0x0b) and META (0x0c) predate this grouping and keep the values they were
 * released with instead of moving to their canonical 0x21/0x20 slots --
 * they already cover the "shared metadata" role those slots were reserved
 * for, so 0x20/0x21 stay unused rather than aliasing a second command onto
 * the same purpose.
 *
 * Every wire struct is named after the protocol, not a server role:
 * RawstorFrame* for frames and payloads any role may use, and
 * RawstorFrameObj* for the payloads of the object (RAWSTOR_CMD_OBJ_*)
 * commands.
 */
/*
 * Binds the connection to a copy (RawstorFrameSetObjectPayload): `val` =
 * open flags, `version_id` = the version to bind for a RAWSTOR_READONLY
 * open (nil = live), `session_id` = the identity of the client session the
 * connection serves, kept by the client across reconnects. A session that
 * wrote and whose connection ends without LEAVE leaves the copy LOST --
 * unless another connection of the same session id is open on the copy by
 * then, which takes over the departed one's writes (docs/mirroring.md,
 * "DIRTY, CLEAN and LOST").
 */
#define RAWSTOR_CMD_SET_OBJECT 0x00
#define RAWSTOR_CMD_READ 0x01
#define RAWSTOR_CMD_WRITE 0x02
#define RAWSTOR_CMD_DISCARD 0x03
#define RAWSTOR_CMD_ALLOCATE 0x04
/*
 * Removes an object/chunk -- or, if `version_id` is non-nil, one previously
 * created version of it instead (nil-means-live, same convention as
 * SET_OBJECT/RESOLVE_OBJECT) -- rides RawstorFrameBasicPayload.
 * With `val` = 1 the removal of the live copy is bounded by a plan:
 * `version_id` holds a plan_id, and the copy is removed only if its record
 * names that plan or it has no record yet; -ESTALE otherwise.
 */
#define RAWSTOR_CMD_RELEASE 0x05
#define RAWSTOR_CMD_LIST 0x06
/*
 * The first request of every connection, to every server role: the client
 * offers the optional capabilities it has (`features`, RAWSTOR_FEATURE_*) in
 * RawstorFrameHandshakePayload, the server answers with the same payload
 * holding the subset it accepts. Each side uses only that subset and ignores
 * the bits it does not know. There is no protocol version; capabilities are
 * the only negotiation. A server serves nothing before it: any other first
 * request is answered -EPROTO and the connection is closed, and so is a
 * second HANDSHAKE.
 */
#define RAWSTOR_CMD_HANDSHAKE 0x07
#define RAWSTOR_CMD_LOCATION_INFO 0x08
#define RAWSTOR_CMD_FLUSH 0x09
#define RAWSTOR_CMD_WRITE_ZEROES 0x0a
#define RAWSTOR_CMD_META 0x0c
/*
 * Native CoW version of one stored object (docs/mds.md,
 * "Versions"): rides RawstorFrameBasicPayload, version_id is the
 * caller's own already-generated version id (like every object id,
 * client-generated -- never nil, nil is reserved for the live version).
 * -ENOTSUP on backends without CoW (file://, classic LVM).
 */
#define RAWSTOR_CMD_CREATE_VERSION 0x0d
/*
 * Every version one stored object has: rides
 * RawstorFrameBasicPayload (object_id, offset = the chunk), its response
 * payload is a packed array of RawstorFrameVersionEntry (body.res =
 * count * sizeof(RawstorFrameVersionEntry)), in no particular order. An
 * empty array on backends without versions (file://, classic LVM). The MDS
 * answers it for a whole mds:// object, where `offset` plays no part, and
 * replies -ENOENT for an object it doesn't know.
 */
#define RAWSTOR_CMD_LIST_VERSIONS 0x0e
/*
 * Commits a native version the MDS has registered (docs/mds.md, "A version the
 * database lost"): rides RawstorFrameBasicPayload (object_id, offset = the
 * chunk, version_id, val = the logical size of the object the version is of,
 * never 0). The size goes into the META record of the version's copy, which
 * reports it as `version_size`. ENOENT if there is no such version; committing
 * a committed one succeeds.
 */
#define RAWSTOR_CMD_COMMIT_VERSION 0x16
/*
 * A session's clean departure from the object it set (Basic, unused): the
 * server closes it cleanly, and a copy with no session open for writing
 * left marks itself CLEAN (docs/mirroring.md, "DIRTY, CLEAN and LOST").
 * A session that wrote and ends any other way leaves a DIRTY copy LOST.
 */
#define RAWSTOR_CMD_LEAVE 0x0f
/*
 * The two requests of a chunk's configuration register (docs/multiattach.md,
 * "The register"): RawstorFrameSyncPropose in, RawstorFrameSyncReplyPayload
 * out.
 */
#define RAWSTOR_CMD_SYNC_PREPARE 0x10
#define RAWSTOR_CMD_SYNC_ACCEPT 0x11
/*
 * Write barrier for a consistent version (docs/mds.md, "Versions"). Both
 * ride RawstorFrameBasicPayload: object_id/offset address the chunk member,
 * version_id is the holder's token (the version being taken). FREEZE: `val`
 * is the lease in milliseconds (0 = the server default). The server stops
 * admitting new WRITE/WRITE_ZEROES/DISCARD for that member (they wait, they
 * do not fail), waits for the ones already admitted, FLUSHes the member and
 * only then answers; if that takes longer than the lease, it lifts the
 * barrier and answers -ETIMEDOUT. FREEZE with the token already holding the
 * barrier renews its lease; with another token it waits its turn. The
 * barrier lifts by THAW with the same token, or by itself when the lease
 * runs out, so a dead holder never wedges the writers. THAW answers -ESTALE
 * when the barrier it names is no longer held (lease expired): the version
 * taken under it is not a consistent point and the caller must discard it.
 */
#define RAWSTOR_CMD_FREEZE 0x12
#define RAWSTOR_CMD_THAW 0x13

/*
 * SET_OWNER (docs/accounts.md): records the account in `version_id` as the
 * owner of the member `object_id`/`offset` names, in the member's own metadata.
 * Rides RawstorFrameBasic, has no response payload and is idempotent: setting
 * the owner a member already has changes nothing.
 */
#define RAWSTOR_CMD_SET_OWNER 0x14

/*
 * RDMA_CONNECT: upgrades an authenticated OST connection's READ/WRITE data
 * path to an RDMA RC QP (docs/rdma.md). Rides RawstorFrameRdmaConnect; the
 * server replies with RawstorFrameRdmaConnectPayload holding its own QP
 * parameters.
 */
#define RAWSTOR_CMD_RDMA_CONNECT 0x15

/*
 * Erasure Coding versioned CoW rollback log commands:
 * - EC_WRITE / EC_WRITE_XOR: optimistic RoW write or atomic parity XOR-delta
 *   carrying (epoch, seq, write_set, trimmed_seq, boot_id, flags).
 * - EC_UNDO_QUERY: returns boot_id, durable trimmed_seq, fenced_epoch, and
 *   untrimmed undo-log entries for barriered recovery.
 * - EC_ROLLBACK: O(1) CoW rollback of tail seq and/or explicit trimmed_seq
 *   advance with optional SYNC barrier.
 */
#define RAWSTOR_CMD_EC_WRITE 0x17
#define RAWSTOR_CMD_EC_WRITE_XOR 0x18
#define RAWSTOR_CMD_EC_UNDO_QUERY 0x19
#define RAWSTOR_CMD_EC_ROLLBACK 0x1a

/* 0x20 is reserved. */
/*
 * The locations of an MDS's topology (docs/mds.md), paged like LIST: rides
 * RawstorFrameListLocations, its response payload is a RawstorFrameLocationPage
 * and the page's RawstorFrameLocationEntry records. An OST answers -ENOSYS.
 */
#define RAWSTOR_CMD_LIST_LOCATIONS 0x21

/*
 * Object (MDS) commands -- docs/mds.md, "Wire protocol": create/resolve/
 * resize/remove a whole, possibly multi-chunk mds:// object. RESOLVE_OBJECT
 * rides RawstorFrameBasicPayload (object_id = id, version_id = the bound
 * version, nil = live). The mutating ones carry an idempotency_key, the
 * client's idempotency key (docs/mds.md, "Idempotent mutations"): OBJ_REMOVE
 * rides RawstorFrameObjOpPayload, OBJ_CREATE its own payload. An object grows
 * by a RESIZE operation (OBJ_OPERATION_START).
 */
#define RAWSTOR_CMD_OBJ_CREATE 0x40
#define RAWSTOR_CMD_RESOLVE_OBJECT 0x41
/* 0x42 is reserved. */
#define RAWSTOR_CMD_OBJ_REMOVE 0x43
/*
 * Object versions (docs/mds.md, "Versions"): the client generates
 * version_id itself, like every object id, before taking any per-chunk CoW
 * copy -- COMMIT registers exactly who ends up holding them once every
 * reachable chunk has one (rides RawstorFrameObjCommitVersionPayload). REMOVE
 * unregisters first (no new readers) and returns the member set for the
 * client's fan-out destroy (rides RawstorFrameObjOpPayload: version_id =
 * the version to remove).
 */
#define RAWSTOR_CMD_OBJ_COMMIT_VERSION 0x45
#define RAWSTOR_CMD_OBJ_REMOVE_VERSION 0x46
/* 0x47 and 0x48 are reserved. */
/*
 * OBJ_TRANSFER: makes the account in `version_id` the owner of the object `id`
 * (-ENOENT for an unknown object, -EBUSY while it has an operation that is not
 * done). It rides
 * RawstorFrameObjOpPayload and carries an idempotency_key like every mutating
 * OBJ_* request. Its response is a
 * RawstorFrameObjTransferredPayload: the owner the object has when the MDS
 * answers, which a repeat of the request (same idempotency_key) reads without
 * applying anything again, so that the client can see whether another transfer
 * has come in since. The client records the owner with every member through
 * SET_OWNER, and again with the owner it then reads, until they agree.
 */
#define RAWSTOR_CMD_OBJ_TRANSFER 0x49
/*
 * OST_REGISTER: an OST enters itself in the topology of the MDS of its cluster
 * (docs/mds.md, "OST registration"), and keeps it alive by sending it again
 * every heartbeat interval: rides RawstorFrameOstRegister, its response
 * payload is a RawstorFrameOstRegisteredPayload. Only an OST sends it, with its
 * own id (-EPERM for another one, -EACCES for any other peer). An OST answers
 * -ENOSYS.
 */
#define RAWSTOR_CMD_OST_REGISTER 0x4a
/*
 * RESOLVE_MEMBERSHIP: one chunk's membership record by its exact revision
 * (docs/migration.md, "Resolving slots during a change"): rides
 * RawstorFrameResolveMembership, and its response payload is the chunk's
 * RawstorFrameObjChunkEntry followed by its RawstorFrameObjChunkSlot records,
 * as in RESOLVE_OBJECT. -ESTALE for a revision the chunk does not have, -ENOENT
 * for an unknown object or chunk. An OST answers -ENOSYS.
 */
#define RAWSTOR_CMD_RESOLVE_MEMBERSHIP 0x4b
/*
 * The change of an object's members (docs/migration.md, "MDS side"): an
 * operation on the object, carried out one chunk at a time by plans, which an
 * executor drives. An OST answers -ENOSYS to all of them.
 *
 * OPERATION_START takes RawstorFrameObjOperation and answers with the object's
 * operation, a RawstorFrameObjOperationPayload: the one it started, or the one
 * the object has when that asks for the same, -EAGAIN while the run another
 * operation_id names holds it. OPERATION_ABORT and
 * OPERATION_FINISH answer with it too and ride RawstorFrameObjOpPayload
 * (version_id = the operation).
 *
 * PLAN_CREATE takes RawstorFrameObjPlanCreate and answers with the chunk's
 * plan, a RawstorFrameObjPlanPayload, whose membership records
 * RESOLVE_MEMBERSHIP resolves. The requests about a plan ride
 * RawstorFrameObjOpPayload with id = the plan: PUBLISH, CLOSE and ABORT
 * (val = the generation) answer with the plan; RENEW (val = the generation)
 * with RawstorFrameObjRenewedPayload;
 * RELEASED (version_id = the OST) with nothing. RELEASES, with id = the object,
 * answers with `res` bytes of RawstorFrameObjReleasePayload records.
 */
#define RAWSTOR_CMD_OBJ_OPERATION_START 0x4c
#define RAWSTOR_CMD_OBJ_OPERATION_ABORT 0x4d
#define RAWSTOR_CMD_OBJ_OPERATION_FINISH 0x4e
#define RAWSTOR_CMD_OBJ_PLAN_CREATE 0x4f
#define RAWSTOR_CMD_OBJ_PLAN_RENEW 0x51
#define RAWSTOR_CMD_OBJ_PLAN_PUBLISH 0x52
#define RAWSTOR_CMD_OBJ_PLAN_CLOSE 0x53
#define RAWSTOR_CMD_OBJ_PLAN_ABORT 0x54
#define RAWSTOR_CMD_OBJ_PLAN_RELEASES 0x55
#define RAWSTOR_CMD_OBJ_PLAN_RELEASED 0x56
/*
 * OBJ_BEGIN_VERSION: reserves `version_id` for one creation of a version of
 * the object `id`, before it takes any copy (docs/mds.md, "Versions"). It
 * rides RawstorFrameObjOpPayload; its idempotency_key names the creation, and
 * the OBJ_COMMIT_VERSION that registers it carries the same one.
 * -EEXIST for an object or a registered version; -ECANCELED for an id held by
 * another creation or of a removed version. The id is never freed.
 */
#define RAWSTOR_CMD_OBJ_BEGIN_VERSION 0x57
/*
 * An OST's own requests about the copies ended plans left on it, both riding
 * RawstorFrameOstRelease (docs/migration.md, "Releases an OST collects"):
 * RELEASES answers with a RawstorFrameOstReleaseEntry per copy still to be
 * released, RELEASED reports the copy of one plan gone.
 */
#define RAWSTOR_CMD_OST_RELEASES 0x58
#define RAWSTOR_CMD_OST_RELEASED 0x59
/*
 * The register requests the MDS has for the copies of an OST, of the plans it
 * ends itself (docs/migration.md, "Plans the MDS ends"). OST_BALLOTS, a
 * RawstorFrameOstBallots, answers with a RawstorFrameOstBallotEntry per
 * request waiting, at most RAWSTOR_OST_BALLOT_PAGE; each is handed out once.
 * The OST applies it to its own copy and answers with OST_VOTE, a
 * RawstorFrameOstVote.
 */
#define RAWSTOR_CMD_OST_BALLOTS 0x5a
#define RAWSTOR_CMD_OST_VOTE 0x5b

typedef uint16_t RawstorCommandType;

// Wire representation of enum RawstorObjectSyncStateValue
// (<rawstor/target.h>, values RAWSTOR_OBJECT_SYNC_STATE_*) -- a fixed-width
// typedef rather than the enum itself, same reasoning as
// RawstorCommandType above: an enum's underlying type isn't guaranteed
// portable across compilers, which a RAWSTOR_PACKED wire struct can't risk.
// uint8_t covers the copy and witness states (same size class as
// RawstorFrameIOPayload::flags below).
typedef uint8_t RawstorSyncStateType;

struct RawstorFrameHead {
    uint32_t magic;
    RawstorCommandType cmd;
    uint16_t cid;
} RAWSTOR_PACKED;

/* request frames */

/* HANDSHAKE's request and response payload. */
struct RawstorFrameHandshakePayload {
    uint64_t features;
} RAWSTOR_PACKED;

struct RawstorFrameHandshake {
    struct RawstorFrameHead head;
    struct RawstorFrameHandshakePayload payload;
} RAWSTOR_PACKED;

/*
 * Minimalistic protocol frame, shared by every command that doesn't need
 * one of the bigger, dedicated payloads elsewhere (READ/WRITE/DISCARD/
 * WRITE_ZEROES, SET_SYNC_STATE, ALLOCATE, LIST). `offset` is the
 * chunk_offset of the object/chunk `object_id` names (0 for a plain,
 * non-chunked object) for META; unused (0) for LOCATION_INFO/FLUSH.
 * `version_id` binds to a previously created version instead of the
 * live one, for the handful of commands that use it (RELEASE,
 * CREATE_VERSION, META, RESOLVE_OBJECT -- each command's own doc comment above
 * says which; nil means "the live version" where that's a meaningful state for
 * the command, RELEASE/META/RESOLVE_OBJECT, while CREATE_VERSION always
 * carries a real, non-nil version); left nil (unused) by every other
 * command. `val` is command-specific (e.g. the writer's configuration
 * epoch for FLUSH, as RawstorFrameIOPayload::epoch); unused (0) for RELEASE/
 * CREATE_VERSION/META/RESOLVE_OBJECT. `version_id` and
 * `val` are never both meaningful on the same command, but living in one
 * struct means every command that carries
 * object_id/offset shares one wire shape and one C++-side request path
 * (Backend::_basic_request(), ost_backend.cpp) instead of two nearly identical
 * ones.
 */
struct RawstorFrameBasicPayload {
    uint8_t object_id[16];
    uint64_t offset;
    uint8_t version_id[16];
    uint64_t val;
} RAWSTOR_PACKED;

struct RawstorFrameBasic {
    struct RawstorFrameHead head;
    struct RawstorFrameBasicPayload payload;
} RAWSTOR_PACKED;

/*
 * SET_OBJECT's request. `object_id`/`offset` address the copy.
 * `val` is the open flags (RAWSTOR_READONLY, <rawstor/target.h>, or 0).
 * `version_id` binds a previously created version (nil = live), which a
 * bound version always opens read-only. `session_id` identifies the client
 * session the connection serves; it is never nil.
 */
struct RawstorFrameSetObjectPayload {
    uint8_t session_id[16];
    uint8_t object_id[16];
    uint64_t offset;
    uint8_t version_id[16];
    uint64_t val;
} RAWSTOR_PACKED;

struct RawstorFrameSetObject {
    struct RawstorFrameHead head;
    struct RawstorFrameSetObjectPayload payload;
} RAWSTOR_PACKED;

/*
 * LIST's request: `scope` says which objects are listed (RawstorListScope):
 * RAWSTOR_LIST_SCOPE_ALL every object visible to the peer, with `account_id`
 * ignored (a client sends it all 0), RAWSTOR_LIST_SCOPE_ACCOUNT the objects
 * the account `account_id` names owns, the nil UUID included; any other scope
 * is refused with -EINVAL. `reserved` is all 0. `held_by_len` bytes follow the
 * payload: the location URI of an entry of an MDS's topology, not
 * null-terminated, and the listing is limited to the objects that have a slot
 * or a version member on it (none follow, `held_by_len` 0, for no limit; an OST
 * refuses a limit with -EINVAL, a location the topology does not have is
 * -ENOENT); `token_id` resumes strictly after the id it names
 * -- every offset a listed id has is always reported together in the same page
 * (rawstor::Backend::list_chunks()'s own contract, src/backend.hpp: one page
 * entry is an id plus every offset it has, never split across pages), so
 * resuming only ever needs to name an id, unlike RawstorFrameBasicPayload's own
 * offset/version_id fields, which LIST has no use for. This is why LIST gets
 * its own dedicated request payload rather than reusing that one; its own
 * response shape (BackendOpBasic's plain array-of-T, ost_backend.cpp) doesn't
 * fit LIST's own resume-cursor-as-last-entry convention either
 * (RawstorFrameList Entry's own doc comment below). A nil token_id means "from
 * the start", matching a nil RawstdUUID.
 */
enum RawstorListScope {
    RAWSTOR_LIST_SCOPE_ALL = 0,
    RAWSTOR_LIST_SCOPE_ACCOUNT = 1,
};

struct RawstorFrameListPayload {
    uint8_t account_id[16];
    uint8_t token_id[16];
    uint32_t limit;
    uint16_t held_by_len;
    uint8_t scope;
    uint8_t reserved;
} RAWSTOR_PACKED;

struct RawstorFrameList {
    struct RawstorFrameHead head;
    struct RawstorFrameListPayload payload;
} RAWSTOR_PACKED;

/*
 * One LIST response row: one id's own one offset -- a listed id with
 * more than one offset (distinct chunks of the same multi-chunk object)
 * rides one row per offset, all sharing that id, which the receiving end
 * groups back into one rawstor::ChunkGroup (src/backend.hpp) per id.
 * Only live objects are listed. The response body is a packed array of these
 * (body.res = count * sizeof(this)), same "array of T" shape
 * RawstorFrameBasic's own response (e.g. an older LIST) used, with one
 * addition: the *last* row is always the resume cursor for the next page
 * (a nil id once nothing is left), never a real result -- the serving
 * rawstor-ost may itself be relaying across more than one local location,
 * whose own merged resume point isn't necessarily identical to the last
 * real row returned (see rawstor::Location::list()'s own doc comment).
 * An empty response body (no rows at all, not even a cursor) means the
 * far end is already exhausted.
 *
 * `type` says what the row addresses, so the receiving end never has to
 * probe the far end to find out: RAWSTOR_LIST_ENTRY_CHUNK is one chunk
 * stored at `chunk_offset`; RAWSTOR_LIST_ENTRY_OBJECT is a whole object
 * addressed by id alone (an mds:// object, whose chunks are placed by its
 * map), with `chunk_offset` 0. `reserved` is all 0. The resume cursor row
 * has type 0 and is not interpreted as a result. `account_id` is the owner of
 * the object the row addresses, whoever asked.
 */
enum RawstorListEntryType {
    RAWSTOR_LIST_ENTRY_CHUNK = 1,
    RAWSTOR_LIST_ENTRY_OBJECT = 2,
};

struct RawstorFrameListEntry {
    uint8_t id[16];
    uint8_t account_id[16]; /* owner of the object */
    uint64_t chunk_offset;
    uint8_t type; /* enum RawstorListEntryType */
    uint8_t reserved[7];
} RAWSTOR_PACKED;

/*
 * LIST_LOCATIONS' request: `token` resumes the listing where the page that
 * returned it ended (all 0 = from the start), `limit` caps the page (0 = the
 * server's own cap). The token means something to the server only: the client
 * sends back the one it got and does not read it.
 */
struct RawstorFrameListLocationsPayload {
    uint8_t token[16];
    uint32_t limit;
} RAWSTOR_PACKED;

struct RawstorFrameListLocations {
    struct RawstorFrameHead head;
    struct RawstorFrameListLocationsPayload payload;
} RAWSTOR_PACKED;

/*
 * LIST_LOCATIONS' response: a RawstorFrameLocationPage, then the page's
 * entries, each a RawstorFrameLocationEntry followed by the `location_len`
 * bytes of a location, a rawstor location URI (e.g. ost://host:port), not
 * null-terminated. `token` resumes the listing after this page, all 0 once
 * nothing is left.
 */
struct RawstorFrameLocationPage {
    uint8_t token[16];
} RAWSTOR_PACKED;

struct RawstorFrameLocationEntry {
    uint16_t location_len;
} RAWSTOR_PACKED;

/*
 * OST_REGISTER's request: the OST `ost_id`, reached at the location URI of the
 * `location_len` bytes that follow the payload, placed under the failure
 * domain path of the `domain_len` bytes after them ("[[[dc/]row/]rack/]server",
 * neither null-terminated), taking new chunks in proportion to `weight`.
 * With RAWSTOR_OST_SAMPLED in `flags`, `used`/`total` (as LOCATION_INFO
 * reports them) and `members`/`members_hash` (the member digest, docs/mds.md)
 * are its latest sample; without it they are 0 and the MDS keeps the sample it
 * has. RAWSTOR_OST_LEAVING says the OST is stopping: the MDS places nothing
 * more on it until it registers again.
 */
struct RawstorFrameOstRegisterPayload {
    uint8_t ost_id[16];
    uint64_t weight;
    uint64_t used;
    uint64_t total;
    uint64_t members;
    uint64_t members_hash;
    uint8_t flags; /* RAWSTOR_OST_* */
    uint8_t reserved[3];
    uint16_t location_len;
    uint16_t domain_len;
} RAWSTOR_PACKED;

#define RAWSTOR_OST_SAMPLED (1u << 0)
#define RAWSTOR_OST_LEAVING (1u << 1)

struct RawstorFrameOstRegister {
    struct RawstorFrameHead head;
    struct RawstorFrameOstRegisterPayload payload;
} RAWSTOR_PACKED;

/*
 * OST_REGISTER's response, in milliseconds: how long until the OST registers
 * again (`heartbeat_interval`; an OST that has not registered for three of
 * them is unavailable), how long a sample is good for (`info_interval`), and
 * how long after a member was created or removed it takes the next one
 * (`info_refresh_delay`). `reserved` is 0.
 */
struct RawstorFrameOstRegisteredPayload {
    uint32_t heartbeat_interval;
    uint32_t info_interval;
    uint32_t info_refresh_delay;
    uint32_t reserved;
} RAWSTOR_PACKED;

/*
 * OST_RELEASES' request: the OST `ost_id` asks for the copies it still has to
 * release, those of plans after `plan_id` (nil: from the start) in the order
 * of their ids, or with RAWSTOR_OST_RELEASE_ONE that of `plan_id` alone. The
 * answer holds at most RAWSTOR_OST_RELEASE_PAGE entries. OST_RELEASED's: the
 * copy `plan_id` left on `ost_id` is gone; `flags` is 0.
 */
struct RawstorFrameOstReleasePayload {
    uint8_t ost_id[16];
    uint8_t plan_id[16];
    uint8_t flags; /* RAWSTOR_OST_RELEASE_* */
    uint8_t reserved[7];
} RAWSTOR_PACKED;

#define RAWSTOR_OST_RELEASE_ONE (1u << 0)
#define RAWSTOR_OST_RELEASE_PAGE 256

struct RawstorFrameOstRelease {
    struct RawstorFrameHead head;
    struct RawstorFrameOstReleasePayload payload;
} RAWSTOR_PACKED;

/* One copy to release: the plan that left it, its object and chunk. */
struct RawstorFrameOstReleaseEntry {
    uint8_t plan_id[16];
    uint8_t id[16];
    uint64_t offset;
} RAWSTOR_PACKED;

/* One LIST_VERSIONS response row. */
struct RawstorFrameVersionEntry {
    uint8_t version_id[16];
} RAWSTOR_PACKED;

// Shared by READ/WRITE/DISCARD/WRITE_ZEROES: `hash` is only meaningful for
// WRITE (payload integrity check) and READ (of its response body) --
// DISCARD/WRITE_ZEROES carry no payload, so it's unused there (send as 0,
// ignore on receipt). `flags` is a RAWSTOR_FLAG_* bitmask, shared across
// every command that uses it: WRITE sets RAWSTOR_FLAG_SYNC and/or
// RAWSTOR_FLAG_RESYNC, WRITE_ZEROES also RAWSTOR_FLAG_UNMAP, and DISCARD
// leaves the byte unused (0). `epoch` (READ/WRITE/DISCARD/WRITE_ZEROES; FLUSH
// carries it in RawstorFrameBasicPayload::val) is the epoch of the
// configuration the client uses: the server refuses the request with
// -ESTALE when the copy's accepted configuration is newer, or when the copy
// has a record and the request carries 0 (docs/multiattach.md, "Epoch on
// I/O").
struct RawstorFrameIOPayload {
    uint64_t offset;
    uint64_t hash;
    uint64_t epoch;
    uint32_t len;
    uint8_t flags;
} RAWSTOR_PACKED;

// RawstorFrameIOPayload::flags bits above: whether the affected range
// must be durable before the response is sent (same meaning as
// rawstor_object_pwrite()'s own `sync`; meaningful for WRITE and
// WRITE_ZEROES), and, for WRITE_ZEROES only, whether the backend may
// deallocate the zeroed range's storage (same meaning as virtio-blk's
// VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP).
#define RAWSTOR_FLAG_SYNC (1u << 0)
#define RAWSTOR_FLAG_UNMAP (1u << 1)
// A resync's copy onto a member whose role is SYNCING (WRITE/
// WRITE_ZEROES): applied only to the sectors no client write reached
// since the copy became SYNCING; refused with -ESTALE by a copy that
// keeps no record of them (docs/multiattach.md, "Resync across
// processes").
#define RAWSTOR_FLAG_RESYNC (1u << 2)
/* EC_WRITE zero-block optimization: no payload bytes follow the header. */
#define RAWSTOR_EC_FLAG_ZERO (1u << 3)
/*
 * EC_WRITE swap-delta optimization: the data shard atomically reads D_old,
 * computes delta = D_old ^ D_new, stages D_new, and returns delta in the
 * response body so the client can overlap D_shard flush with parity XOR writes.
 */
#define RAWSTOR_EC_FLAG_SWAP_DELTA (1u << 4)

struct RawstorFrameIO {
    struct RawstorFrameHead head;
    struct RawstorFrameIOPayload payload;
} RAWSTOR_PACKED;

struct RawstorFrameEcIOPayload {
    uint64_t offset;
    uint64_t hash;
    uint64_t seq;
    uint64_t trimmed_seq;
    uint64_t boot_id;
    uint32_t epoch;
    uint32_t write_set;
    uint32_t len;
    uint8_t flags;
    uint8_t reserved[3];
} RAWSTOR_PACKED;

struct RawstorFrameEcIO {
    struct RawstorFrameHead head;
    struct RawstorFrameEcIOPayload payload;
} RAWSTOR_PACKED;

struct RawstorFrameEcControlPayload {
    uint64_t seq;
    uint64_t trimmed_seq;
    uint32_t epoch;
    uint8_t flags;
    uint8_t reserved[3];
} RAWSTOR_PACKED;

struct RawstorFrameEcControl {
    struct RawstorFrameHead head;
    struct RawstorFrameEcControlPayload payload;
} RAWSTOR_PACKED;

struct RawstorFrameEcUndoHeader {
    uint64_t boot_id;
    uint64_t trimmed_seq;
    uint32_t fenced_epoch;
    uint32_t entry_count;
} RAWSTOR_PACKED;

struct RawstorFrameEcUndoEntry {
    uint64_t seq;
    uint32_t epoch;
    uint32_t write_set;
    uint32_t lba_au;
    uint16_t len_aus;
    uint8_t flags;
    uint8_t reserved;
} RAWSTOR_PACKED;

/*
 * One voter set of a membership summary (struct RawstorObjectVoterSet,
 * <rawstor/target.h>): its name, its size by allocation kind and whether the
 * receiving copy belongs to it.
 */
struct RawstorFrameVoterSet {
    uint8_t revision[16];
    uint8_t data;
    uint8_t witnesses;
    uint8_t member;
    uint8_t reserved[5];
} RAWSTOR_PACKED;

/*
 * RDMA_CONNECT request/response payload (docs/rdma.md): RC QP parameters
 * exchanged on the authenticated TCP+mTLS connection after SET_OBJECT.
 * A request with zero credits releases the QP and gets an empty reply.
 */
struct RawstorFrameRdmaConnectPayload {
    uint8_t gid[16];
    uint32_t qpn;
    uint32_t psn;
    uint32_t max_payload;
    uint16_t lid;
    uint16_t mtu;
    uint16_t credits;
    uint8_t reserved[6];
} RAWSTOR_PACKED;

struct RawstorFrameRdmaConnect {
    struct RawstorFrameHead head;
    struct RawstorFrameRdmaConnectPayload payload;
} RAWSTOR_PACKED;

/*
 * The chunk's configuration (struct RawstorObjectConfig, <rawstor/
 * target.h>): its sync set, resync ownership, the receiving copy's own role
 * and the membership the value refers to (docs/migration.md, "Membership and
 * local slot records"): a fixed-size reference and summary, never the
 * addresses of other copies.
 * sync_history length must match RAWSTOR_OBJECT_SYNC_HISTORY.
 */
struct RawstorFrameConfig {
    uint64_t epoch;
    uint64_t sync_history[5];
    uint64_t resync_owner;
    uint8_t role;
    uint8_t phase; /* enum RawstorObjectMembershipPhase */
    uint8_t reserved[6];
    uint8_t revision[16];
    uint8_t plan_id[16];
    uint64_t plan_gen;
    struct RawstorFrameVoterSet source;
    struct RawstorFrameVoterSet target;
} RAWSTOR_PACKED;

/*
 * ALLOCATE's request: the object to create's size and width. Unlike
 * META's response (RawstorFrameMetaPayload below), this does need
 * object_id -- it isn't wrapped in a RawstorFrameBasicPayload of its
 * own, so object_id/chunk_offset here are the only way the server learns
 * which object (and which of its chunks) to create.
 *
 * chunk_shift/stripe_width/failure_domain/member_role are the chunk's own
 * placement policy (docs/mds.md, chunk_meta): stamped at create by the
 * volume layer, immutable afterwards. chunk_shift carries chunk_size's
 * (RawstorObjectSpec.chunk_size, target.h) own log2 rather than the full
 * value -- Target::create() already rejects a non-power-of-two chunk_size
 * before it ever reaches the wire, so a shift always round-trips exactly,
 * and it's cheaper on the wire besides; 0 means no chunking, same meaning
 * as chunk_size == 0. No volume_id/logical_index/version_id fields are
 * carried: object_id is the volume's own id for every one of its chunks
 * (docs/mds.md, "Chunk identity": obj_id = volume_id), chunk_offset
 * disambiguates which chunk, and version_id is always nil at create
 * time (RAWSTOR_CMD_CREATE_VERSION registers one afterwards) -- see
 * RawstorObjectSpec's own doc comment in target.h.
 */
struct RawstorFrameAllocatePayload {
    uint8_t account_id[16];
    uint8_t object_id[16];
    uint64_t chunk_offset;
    uint64_t size;
    uint64_t stripe_width; /* K; 0 = spread every chunk, 1 = object-local */
    uint8_t chunk_shift;
    uint8_t failure_domain; /* RAWSTOR_OBJ_DOMAIN_* */
    uint8_t width;          /* redundancy: copies per chunk */
    uint8_t member_role;    /* enum RawstorMemberRole, <rawstor/target.h> */
} RAWSTOR_PACKED;

/* ALLOCATE request */
struct RawstorFrameAllocate {
    struct RawstorFrameHead head;
    struct RawstorFrameAllocatePayload payload;
} RAWSTOR_PACKED;

/* response frames */
struct RawstorFrameResponseBody {
    uint64_t hash;
    // TODO: if we send length in res - it should be the same type
    // (signed-unsigned too)
    int32_t res;
} RAWSTOR_PACKED;

struct RawstorFrameResponse {
    struct RawstorFrameHead head;
    struct RawstorFrameResponseBody body;
} RAWSTOR_PACKED;

/*
 * Full per-copy metadata (RawstorObjectMeta, target.h): size, chunk_shift
 * (RawstorFrameAllocatePayload's own doc comment on why a shift, not the
 * full chunk_size), the copy's own state and live writer count, and the
 * chunk's configuration as last set on it (see docs/mirroring.md) -- the
 * one wire round trip that reports everything a caller could want about
 * one copy. The only per-copy response payload. No
 * object_id: this is only ever a response, correlated to its request via
 * RawstorFrameHead::cid
 * -- the caller already knows which object it asked about. Sent as a
 * RawstorFrameResponse (body.res = sizeof(this), body.hash covering
 * it) immediately followed by this payload -- no combined frame struct,
 * since every actual sender/receiver already handles header and payload
 * as two separate pieces (a fixed-size header read, then a body.res-sized
 * payload read, or a two-part iovec write).
 */
struct RawstorFrameMetaPayload {
    uint8_t account_id[16];
    uint64_t size;
    RawstorSyncStateType state;
    uint8_t chunk_shift;
    /* Rest of the placement identity (docs/mds.md, chunk_meta). */
    uint8_t width;       /* redundancy: copies per chunk */
    uint8_t member_role; /* enum RawstorMemberRole, <rawstor/target.h> */
    /* Sessions open for writing on this copy right now. */
    uint32_t writers;
    struct RawstorFrameConfig config;
    /* The copy's replica of the register: its ballots. */
    struct RawstorObjectBallot promised;
    struct RawstorObjectBallot accepted;
    /* The object's placement policy, as allocated; 0 for none. */
    uint64_t stripe_width;
    uint8_t failure_domain; /* RAWSTOR_OBJ_DOMAIN_* */
    /* META of a marked version: the size COMMIT_VERSION gave; 0 otherwise. */
    uint64_t version_size;
} RAWSTOR_PACKED;

/*
 * SYNC_PREPARE/SYNC_ACCEPT's request. SYNC_PREPARE uses object_id,
 * chunk_offset and ballot only, the rest zero. SYNC_ACCEPT also carries
 * the ballot to promise on success (`next`, zero for none), the register's
 * value (`config`). Acceptance is one vote; the caller obtains a majority
 * of register acceptors, including the witness for two data copies.
 * `config.role` is the receiving member's own role. Member selection
 * happens at the caller; the request addresses one copy.
 */
struct RawstorFrameSyncProposePayload {
    uint8_t object_id[16];
    uint64_t chunk_offset;
    struct RawstorObjectBallot ballot;
    struct RawstorObjectBallot next;
    struct RawstorFrameConfig config;
} RAWSTOR_PACKED;

/* SYNC_PREPARE / SYNC_ACCEPT request */
struct RawstorFrameSyncPropose {
    struct RawstorFrameHead head;
    struct RawstorFrameSyncProposePayload payload;
} RAWSTOR_PACKED;

/*
 * SYNC_PREPARE/SYNC_ACCEPT's response payload: whether the member promised
 * or accepted, and its whole record either way -- a refused request still
 * shows the proposer the actual value.
 */
struct RawstorFrameSyncReplyPayload {
    uint8_t ok;
    struct RawstorFrameMetaPayload meta;
} RAWSTOR_PACKED;

/* OST_BALLOTS request: the OST that asks. */
struct RawstorFrameOstBallotsPayload {
    uint8_t ost_id[16];
} RAWSTOR_PACKED;

#define RAWSTOR_OST_BALLOT_PAGE 16

struct RawstorFrameOstBallots {
    struct RawstorFrameHead head;
    struct RawstorFrameOstBallotsPayload payload;
} RAWSTOR_PACKED;

/* One register request: `cmd` is SYNC_PREPARE or SYNC_ACCEPT. */
struct RawstorFrameOstBallotEntry {
    uint64_t request; /* names the request in its OST_VOTE */
    uint8_t plan_id[16];
    uint16_t cmd;
    uint8_t reserved[6];
    struct RawstorFrameSyncProposePayload propose;
} RAWSTOR_PACKED;

/*
 * OST_VOTE request: what the request named `request` came to. `res` is 0, or
 * the negative errno of a request the copy could not take, and then `reply`
 * is zeroed.
 */
struct RawstorFrameOstVotePayload {
    uint8_t ost_id[16];
    uint64_t request;
    int32_t res;
    uint8_t reserved[4];
    struct RawstorFrameSyncReplyPayload reply;
} RAWSTOR_PACKED;

struct RawstorFrameOstVote {
    struct RawstorFrameHead head;
    struct RawstorFrameOstVotePayload payload;
} RAWSTOR_PACKED;

/*
 * Object (MDS) wire structs -- docs/mds.md, "Wire protocol" /
 * "MDS data model": a whole, possibly multi-chunk mds:// object. RESOLVE_OBJECT
 * rides RawstorFrameBasicPayload (object_id = id, version_id = the bound
 * version, nil = live); OBJ_REMOVE, OBJ_REMOVE_VERSION and OBJ_BEGIN_VERSION
 * ride RawstorFrameObjOpPayload below; OBJ_CREATE and OBJ_COMMIT_VERSION have
 * their own payloads.
 */

/* Redundancy is a policy, not a wire concept: mirror in v1. */
#define RAWSTOR_OBJ_REDUNDANCY_MIRROR 0

/*
 * Failure-domain levels of the topology tree, numbered from the leaf up so
 * a wider level (e.g. a region above dc) only ever takes the next number.
 * 0 is "not set": the client resolves it to its default (server) before
 * anything reaches the MDS or is stored.
 */
#define RAWSTOR_OBJ_DOMAIN_DEFAULT 0
#define RAWSTOR_OBJ_DOMAIN_OST 1
#define RAWSTOR_OBJ_DOMAIN_SERVER 2
#define RAWSTOR_OBJ_DOMAIN_RACK 3
#define RAWSTOR_OBJ_DOMAIN_ROW 4
#define RAWSTOR_OBJ_DOMAIN_DC 5

/* stripe_width: 1 = object-local (DRBD-like), 0 = spread (Ceph-like). */
#define RAWSTOR_OBJ_STRIPE_ALL 0

/*
 * The 64-bit field leads, so it stays 8-byte aligned wherever this is
 * embedded at an 8-byte offset (RawstorFrameObjCreatePayload,
 * RawstorFrameObjDescriptorPayload); its 3 trailing bytes are rounded out
 * to 4 by the chunk_shift that follows it in both.
 */
struct RawstorFrameObjPolicy {
    uint64_t stripe_width;
    uint8_t redundancy; /* RAWSTOR_OBJ_REDUNDANCY_* */
    uint8_t width;      /* DATA copies per chunk: mirror R */
    uint8_t failure_domain;
} RAWSTOR_PACKED;

/*
 * chunk_shift is log2(chunk_size), like RawstorFrameAllocatePayload's:
 * 0 is one chunk that spans the object, any other chunk_size a power of two
 * above 1.
 */
struct RawstorFrameObjCreatePayload {
    uint8_t account_id[16];
    uint8_t id[16];              /* client-generated, like every object id */
    uint8_t idempotency_key[16]; /* idempotency key, see OBJ_* above */
    uint64_t logical_size;
    struct RawstorFrameObjPolicy policy;
    uint8_t chunk_shift;
} RAWSTOR_PACKED;

struct RawstorFrameObjCreate {
    struct RawstorFrameHead head;
    struct RawstorFrameObjCreatePayload payload;
} RAWSTOR_PACKED;

/* OBJ_CREATE response payload. */
struct RawstorFrameObjCreatedPayload {
    uint64_t revision;
} RAWSTOR_PACKED;

/*
 * OBJ_REMOVE / OBJ_REMOVE_VERSION / OBJ_BEGIN_VERSION request payload: the
 * object, the idempotency_key of this mutation, and the command's own
 * argument (`version_id` = the version for the last two; unused fields are
 * 0/nil).
 */
struct RawstorFrameObjOpPayload {
    uint8_t id[16];
    uint8_t idempotency_key[16];
    uint8_t version_id[16];
    uint64_t val;
} RAWSTOR_PACKED;

struct RawstorFrameObjOp {
    struct RawstorFrameHead head;
    struct RawstorFrameObjOpPayload payload;
} RAWSTOR_PACKED;

/* OBJ_TRANSFER response payload: the owner of the object now. */
struct RawstorFrameObjTransferredPayload {
    uint8_t account_id[16];
} RAWSTOR_PACKED;

/*
 * RESOLVE_OBJECT (and OBJ_REMOVE: the layout the object had, for the client's
 * fan-out destroy of its chunks) response payload: the descriptor
 * followed by nchunks chunk entries, each entry followed by its width slots
 * (RawstorFrameObjChunkEntry, then that many RawstorFrameObjChunkSlot
 * records).
 */
struct RawstorFrameObjDescriptorPayload {
    uint8_t id[16];
    uint64_t logical_size;
    uint64_t revision;
    struct RawstorFrameObjPolicy policy;
    uint8_t chunk_shift; /* log2(chunk_size), see OBJ_CREATE's */
    uint32_t nchunks;
} RAWSTOR_PACKED;

/*
 * The entry width counts all slots, unlike policy.width (DATA only).
 * New even-width live chunks append a witness at slot_index == policy.width;
 * DATA indices precede it. Version layouts contain DATA members only.
 *
 * A live chunk's entry is its published membership record
 * (docs/migration.md, "Immutable membership records in MDS"): `revision`
 * (a UUID), the record's `phase` (enum RawstorObjectMembershipPhase) and the
 * `plan_id` of the plan that introduced it, nil for none. A version's layout
 * has no membership record: a nil revision.
 */
struct RawstorFrameObjChunkEntry {
    uint8_t revision[16];
    uint8_t plan_id[16];
    uint8_t phase;
    uint8_t width; /* slots that follow */
} RAWSTOR_PACKED;

/*
 * ost_id is the stable identity (HRW); the location is advisory routing
 * data resolved by the MDS from its topology so that clients stay
 * zero-config: a rawstor location URI (e.g. ost://host:port), carried as
 * the location_len bytes (not null-terminated) right after this record.
 * location_len is 0 when the topology no longer lists the OST (the client
 * treats such a member as unreachable).
 */
struct RawstorFrameObjChunkSlot {
    uint8_t ost_id[16];
    uint16_t location_len;
    uint8_t slot_index;
    uint8_t member_role; /* enum RawstorMemberRole */
    uint8_t flags;       /* RAWSTOR_OBJ_SLOT_* */
} RAWSTOR_PACKED;

/*
 * RawstorFrameObjChunkSlot flags: whether the member counts in the record's
 * voter set (VOTER), and in the previous one during a joint change
 * (PREV_VOTER). A version's members have neither.
 */
#define RAWSTOR_OBJ_SLOT_VOTER (1u << 0)
#define RAWSTOR_OBJ_SLOT_PREV_VOTER (1u << 1)

/*
 * RESOLVE_MEMBERSHIP request: the chunk (`id` and the chunk's `offset`) and
 * the membership record by its revision.
 */
struct RawstorFrameResolveMembershipPayload {
    uint8_t id[16];
    uint64_t offset;
    uint8_t revision[16];
} RAWSTOR_PACKED;

struct RawstorFrameResolveMembership {
    struct RawstorFrameHead head;
    struct RawstorFrameResolveMembershipPayload payload;
} RAWSTOR_PACKED;

/*
 * OBJ_COMMIT_VERSION request: the payload is followed by nmembers member
 * records -- the chunk copies that actually hold the version (the
 * IN-SYNC set at creation; a degraded object's version has less
 * redundancy, recorded, not repaired -- see Mds.md). version_id is the
 * client's own already-generated version id (like every object id) --
 * never nil, nil is reserved for the live version.
 *
 * OBJ_REMOVE_VERSION rides RawstorFrameObjOpPayload (id, idempotency_key,
 * version_id = the version to remove); its response payload is `res`
 * RawstorFrameObjVersionMemberPayload records: what was registered, for the
 * fan-out destroy. The version id stays used; `val` is 0.
 */
struct RawstorFrameObjCommitVersionPayload {
    uint8_t id[16];
    uint8_t version_id[16];
    uint8_t idempotency_key[16];
    uint32_t nmembers;
} RAWSTOR_PACKED;

struct RawstorFrameObjVersionMemberPayload {
    uint64_t logical_index;
    uint8_t ost_id[16];
    /* The chunk's membership record the copy was taken under; nil in an
     * OBJ_REMOVE_VERSION response. */
    uint8_t revision[16];
} RAWSTOR_PACKED;

/* OBJ_COMMIT_VERSION response payload. */
struct RawstorFrameObjVersionCommittedPayload {
    uint64_t revision;
} RAWSTOR_PACKED;

/* What an operation asks for. */
#define RAWSTOR_OBJ_OPERATION_MIGRATE 1
#define RAWSTOR_OBJ_OPERATION_MIRRORS 2
#define RAWSTOR_OBJ_OPERATION_DRAIN 3
#define RAWSTOR_OBJ_OPERATION_RESIZE 4

#define RAWSTOR_OBJ_OPERATION_RUNNING 1
#define RAWSTOR_OBJ_OPERATION_ABORTING 2
#define RAWSTOR_OBJ_OPERATION_DONE 3

#define RAWSTOR_OBJ_PLAN_CREATED 1
#define RAWSTOR_OBJ_PLAN_PUBLISHED 2
#define RAWSTOR_OBJ_PLAN_CLOSED 3
#define RAWSTOR_OBJ_PLAN_ABORTED 4

/*
 * An object's operation, both as asked for (OPERATION_START, `state` 0) and as
 * answered (idempotency_key nil). `from_ost` and `to_ost` are the entries of a
 * MIGRATE or DRAIN. A request may name either by its location URI instead: the
 * id is then nil and `from_len` or `to_len` bytes follow the payload, not
 * null-terminated, `from` before `to`. -ENOENT for a location the topology
 * does not have, -EINVAL for one that several entries are at; an answer has no
 * such bytes. `width` is the DATA copies a MIRRORS asks for, 0 for as many
 * as the object has (answered with that number), and `size` the bytes a RESIZE
 * grows the object to; what a type does not use is nil or 0.
 * `account_id` is answered: the owner of the object.
 */
struct RawstorFrameObjOperationPayload {
    uint8_t id[16];
    uint8_t idempotency_key[16];
    uint8_t operation_id[16]; /* client-generated */
    uint8_t from_ost[16];
    uint8_t to_ost[16];
    uint64_t size;
    uint8_t account_id[16];
    uint8_t type;  /* RAWSTOR_OBJ_OPERATION_MIGRATE and others */
    uint8_t state; /* RAWSTOR_OBJ_OPERATION_RUNNING and others */
    uint8_t width;
    uint16_t from_len;
    uint16_t to_len;
} RAWSTOR_PACKED;

struct RawstorFrameObjOperation {
    struct RawstorFrameHead head;
    struct RawstorFrameObjOperationPayload payload;
} RAWSTOR_PACKED;

/* PLAN_CREATE request: the chunk, the operation and the executor. */
struct RawstorFrameObjPlanCreatePayload {
    uint8_t id[16];
    uint8_t idempotency_key[16];
    uint8_t operation_id[16];
    uint8_t owner[16];
    uint64_t offset;
} RAWSTOR_PACKED;

struct RawstorFrameObjPlanCreate {
    struct RawstorFrameHead head;
    struct RawstorFrameObjPlanCreatePayload payload;
} RAWSTOR_PACKED;

/*
 * A chunk's plan: its owner with the generation of that ownership, and the
 * revisions of the membership record it starts from and of those of the change.
 */
struct RawstorFrameObjPlanPayload {
    uint8_t plan_id[16];
    uint8_t id[16];
    uint8_t operation_id[16];
    uint8_t owner[16];
    uint64_t offset;
    uint64_t generation;
    uint8_t source_revision[16];
    uint8_t add_revision[16];
    uint8_t joint_revision[16];
    uint8_t settled_revision[16];
    uint8_t abort_revision[16];
    uint8_t state; /* RAWSTOR_OBJ_PLAN_CREATED and others */
} RAWSTOR_PACKED;

/*
 * One copy still to be released, of those PLAN_RELEASES answers with: the plan
 * that left it, its chunk and the OST it is on. location_len bytes of the OST's
 * location follow, none for an OST the topology no longer has.
 */
struct RawstorFrameObjReleasePayload {
    uint8_t plan_id[16];
    uint8_t ost_id[16];
    uint64_t offset;
    uint16_t location_len;
} RAWSTOR_PACKED;

/* PLAN_RENEW response payload. */
struct RawstorFrameObjRenewedPayload {
    uint8_t operation_state; /* RAWSTOR_OBJ_OPERATION_RUNNING and others */
} RAWSTOR_PACKED;

/* Conversions copy between wire records and native structures. Fallible
 * conversions return zero on success or a positive errno value; the output
 * is unspecified on failure. They validate representation, not transitions.
 */
static inline void rawstor_frame_voter_set_encode(
    struct RawstorFrameVoterSet* out, const struct RawstorObjectVoterSet* in
) {
    memset(out, 0, sizeof(*out));
    memcpy(out->revision, in->revision, sizeof(out->revision));
    out->data = in->data;
    out->witnesses = in->witnesses;
    out->member = in->member;
}

static inline void rawstor_frame_voter_set_decode(
    const struct RawstorFrameVoterSet* in, struct RawstorObjectVoterSet* out
) {
    memset(out, 0, sizeof(*out));
    memcpy(out->revision, in->revision, sizeof(out->revision));
    out->data = in->data;
    out->witnesses = in->witnesses;
    out->member = in->member;
}

static inline int rawstor_frame_config_encode(
    struct RawstorFrameConfig* out, const struct RawstorObjectConfig* in
) {
    memset(out, 0, sizeof(*out));
    out->epoch = in->epoch;
    memcpy(out->sync_history, in->sync_history, sizeof(out->sync_history));
    out->resync_owner = in->resync_owner;
    if ((unsigned int)in->role > RAWSTOR_OBJECT_MEMBER_HEALING ||
        !rawstor_object_membership_valid(in)) {
        return EINVAL;
    }
    out->role = (uint8_t)in->role;
    out->phase = (uint8_t)in->phase;
    memcpy(out->revision, in->revision, sizeof(out->revision));
    memcpy(out->plan_id, in->plan_id, sizeof(out->plan_id));
    out->plan_gen = in->plan_gen;
    rawstor_frame_voter_set_encode(&out->source, &in->source);
    rawstor_frame_voter_set_encode(&out->target, &in->target);
    return 0;
}

static inline int rawstor_frame_config_decode(
    const struct RawstorFrameConfig* in, struct RawstorObjectConfig* out
) {
    memset(out, 0, sizeof(*out));
    out->epoch = in->epoch;
    memcpy(out->sync_history, in->sync_history, sizeof(out->sync_history));
    out->resync_owner = in->resync_owner;
    if ((unsigned int)in->role > RAWSTOR_OBJECT_MEMBER_HEALING ||
        in->phase > RAWSTOR_OBJECT_PHASE_JOINT) {
        return EINVAL;
    }
    out->role = (enum RawstorObjectMemberRole)in->role;
    out->phase = (enum RawstorObjectMembershipPhase)in->phase;
    memcpy(out->revision, in->revision, sizeof(out->revision));
    memcpy(out->plan_id, in->plan_id, sizeof(out->plan_id));
    out->plan_gen = in->plan_gen;
    rawstor_frame_voter_set_decode(&in->source, &out->source);
    rawstor_frame_voter_set_decode(&in->target, &out->target);
    if (!rawstor_object_membership_valid(out)) {
        return EINVAL;
    }
    return 0;
}

static inline int rawstor_frame_meta_encode(
    struct RawstorFrameMetaPayload* out, const struct RawstorObjectMeta* in
) {
    if (in->config.role > RAWSTOR_OBJECT_MEMBER_HEALING ||
        (in->member_role != RAWSTOR_MEMBER_DATA &&
         in->member_role != RAWSTOR_MEMBER_WITNESS) ||
        in->spec.width == 0 || in->spec.width > UINT8_MAX ||
        in->spec.failure_domain > UINT8_MAX ||
        (in->spec.chunk_size != 0 &&
         (in->spec.chunk_size & (in->spec.chunk_size - 1)) != 0)) {
        return EINVAL;
    }
    memset(out, 0, sizeof(*out));
    memcpy(out->account_id, in->account_id, sizeof(out->account_id));
    out->size = in->spec.size;
    out->width = (uint8_t)in->spec.width;
    out->chunk_shift =
        in->spec.chunk_size == 0 ? 0 : __builtin_ctzll(in->spec.chunk_size);
    out->member_role = (uint8_t)in->member_role;
    out->writers = in->writers;
    out->state = in->state;
    out->promised = in->promised;
    out->accepted = in->accepted;
    out->stripe_width = in->spec.stripe_width;
    out->failure_domain = (uint8_t)in->spec.failure_domain;
    out->version_size = in->version_size;
    return rawstor_frame_config_encode(&out->config, &in->config);
}

static inline int rawstor_frame_meta_decode(
    const struct RawstorFrameMetaPayload* in, struct RawstorObjectMeta* out
) {
    if (in->config.role > RAWSTOR_OBJECT_MEMBER_HEALING ||
        in->state > RAWSTOR_OBJECT_SYNC_STATE_LOST) {
        return EPROTO;
    }
    memset(out, 0, sizeof(*out));
    out->member_role = (enum RawstorMemberRole)in->member_role;
    out->state = (enum RawstorObjectSyncStateValue)in->state;
    if ((out->member_role != RAWSTOR_MEMBER_DATA &&
         out->member_role != RAWSTOR_MEMBER_WITNESS) ||
        in->chunk_shift >= 64 || in->width == 0) {
        return EPROTO;
    }
    memcpy(out->account_id, in->account_id, sizeof(out->account_id));
    out->writers = in->writers;
    out->spec.size = in->size;
    out->spec.width = in->width;
    out->spec.chunk_size =
        in->chunk_shift == 0 ? 0 : UINT64_C(1) << in->chunk_shift;
    out->promised = in->promised;
    out->accepted = in->accepted;
    out->spec.stripe_width = in->stripe_width;
    out->spec.failure_domain = in->failure_domain;
    out->version_size = in->version_size;
    return rawstor_frame_config_decode(&in->config, &out->config);
}

/* Allocation conversion includes spec and member role. The encoder preserves
 * object_id and chunk_offset, which the caller supplies separately. */
static inline int rawstor_frame_allocate_encode(
    struct RawstorFrameAllocatePayload* out, const struct RawstorObjectSpec* in,
    enum RawstorMemberRole role
) {
    if (in->width == 0 || in->width > UINT8_MAX ||
        (role != RAWSTOR_MEMBER_DATA && role != RAWSTOR_MEMBER_WITNESS) ||
        (in->chunk_size != 0 && (in->chunk_size & (in->chunk_size - 1)) != 0) ||
        in->failure_domain > UINT8_MAX) {
        return EINVAL;
    }
    out->size = in->size;
    out->width = (uint8_t)in->width;
    out->chunk_shift =
        in->chunk_size == 0 ? 0 : __builtin_ctzll(in->chunk_size);
    out->stripe_width = in->stripe_width;
    out->failure_domain = (uint8_t)in->failure_domain;
    out->member_role = (uint8_t)role;
    return 0;
}
static inline int rawstor_frame_allocate_decode(
    const struct RawstorFrameAllocatePayload* in, struct RawstorObjectSpec* out,
    enum RawstorMemberRole* role
) {
    if (in->chunk_shift >= 64) {
        return EPROTO;
    }
    if (in->width == 0 || (in->member_role != RAWSTOR_MEMBER_DATA &&
                           in->member_role != RAWSTOR_MEMBER_WITNESS)) {
        return EINVAL;
    }
    memset(out, 0, sizeof(*out));
    out->size = in->size;
    out->width = in->width;
    out->chunk_size = in->chunk_shift == 0 ? 0 : UINT64_C(1) << in->chunk_shift;
    out->stripe_width = in->stripe_width;
    out->failure_domain = in->failure_domain;
    *role = (enum RawstorMemberRole)in->member_role;
    return 0;
}

/* Every wire struct's exact size, checked at compile time. */
#ifdef __cplusplus
#define RAWSTOR_PROTOCOL_ASSERT_SIZE(type, size)                               \
    static_assert(sizeof(struct type) == (size), #type " wire size")
#else
#define RAWSTOR_PROTOCOL_ASSERT_SIZE(type, size)                               \
    _Static_assert(sizeof(struct type) == (size), #type " wire size")
#endif

RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameHead, 8);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameBasicPayload, 48);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameSetObjectPayload, 64);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameHandshakePayload, 8);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameListPayload, 40);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameListEntry, 48);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameVersionEntry, 16);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameListLocationsPayload, 20);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameLocationPage, 16);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameLocationEntry, 2);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstRegisterPayload, 64);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstRegisteredPayload, 16);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameIOPayload, 29);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameEcIOPayload, 56);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameEcIO, 64);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameEcControlPayload, 24);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameEcControl, 32);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameEcUndoHeader, 24);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameEcUndoEntry, 24);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameRdmaConnectPayload, 40);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorObjectBallot, 16);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameVoterSet, 24);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameConfig, 152);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameSyncProposePayload, 208);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameAllocatePayload, 60);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameResponseBody, 12);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameMetaPayload, 233);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameSyncReplyPayload, 234);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstBallotsPayload, 16);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstBallots, 24);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstBallotEntry, 240);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstVotePayload, 266);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameOstVote, 274);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjPolicy, 11);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjCreatePayload, 68);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjOpPayload, 56);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjTransferredPayload, 16);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjDescriptorPayload, 48);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjChunkEntry, 34);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjChunkSlot, 21);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameResolveMembershipPayload, 40);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjCommitVersionPayload, 52);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjVersionMemberPayload, 40);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjOperationPayload, 111);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjPlanCreatePayload, 72);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjPlanPayload, 161);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjRenewedPayload, 1);
RAWSTOR_PROTOCOL_ASSERT_SIZE(RawstorFrameObjReleasePayload, 42);

#ifdef __cplusplus
}
#endif

#endif // RAWSTOR_PROTOCOL_H
