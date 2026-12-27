#ifndef RAWSTOR_TARGET_HPP
#define RAWSTOR_TARGET_HPP

#include <optional>

#include "backend.hpp"

#include <rawstor/target.h>

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace rawstor {

// What a change of an object's chunks has done: a migration, or a change of the
// number of mirrors.
struct MigrateResult {
    uint64_t moved = 0;
    // The chunks with no slot on the location the object leaves.
    uint64_t skipped = 0;
    // The offsets of the chunks that could not be changed.
    std::vector<uint64_t> failed;
    // The chunks a cancellation left as they were: the ones not started and
    // the ones whose plan it gave up.
    uint64_t left = 0;
    // Of a drain: the objects the location still holds after the run.
    uint64_t held = 0;
};

// A target URI's own trailing path identity, in one of three shapes:
// - Physical, with a bound version: `/<uuid>/<offset>/<version_id>`
//   -- offset always an explicit segment (even "0"), the convention
//   every internal builder in this codebase uses (mds_backend.cpp's
//   chunk_slot_target(), Target's own
//   synthetic constructor) whenever it addresses one chunk of a larger
//   object, since a chunk's own offset is a real, meaningful value
//   there.
// - Physical, live: `/<uuid>/<offset>` -- same convention, no bound
//   version at all; the common case for one chunk of a larger mds://
//   object that has never been versioned.
// - Logical: `/<uuid>[/<version_id>]` -- no offset segment at all,
//   implied 0. This is the shape a caller types by hand to name a plain
//   (non-mds://-chunk) target's own bound version -- there is no
//   chunk-offset concept to name at that level, so spelling one out
//   just to satisfy a parsing rule would be pure noise. A bare
//   `/<uuid>`, with no offset and no version at all, is this same
//   shape without the version segment.
//
// All three are really the same grammar read from the *end* (a target's
// own location can itself carry an arbitrary path, e.g. file:///a/b, so
// the identity can't be found any other way): find the trailing run of
// UUID-shaped segments. A target binds at most one version, so the run
// is at most two segments long (id, version_id) -- or one, when an
// offset segment separates the id from the version; anything longer is
// EINVAL. If a valid hexadecimal offset segment, and another UUID (the
// id) right before that, precede the run, it's the physical-with-version
// shape: offset comes from that hexadecimal segment, the id from the
// UUID before it, and the run is the version_id. If the run isn't
// preceded that way but is still non-empty, it's the logical shape
// instead: its first segment is the id and its second, if any, the
// version_id (a lone trailing UUID, the common case, is simply a bare id
// with no version at all). A location path that itself ends in a
// UUID-shaped directory is therefore ambiguous and not supported. If the
// *last* segment isn't UUID-shaped at all (the run is empty), it must be
// a hexadecimal offset with a UUID id right before it -- the
// physical-live shape, no version anywhere in the path. See
// parse_target_path()'s own comment in target.cpp for the exact
// algorithm. `segments` is how many trailing path segments this
// identity actually consumed -- callers that need the URI with the
// identity stripped back off (to recover the plain Location it was
// built under) call URI::parent() this many times, not just once.
struct TargetPath {
    RawstdUUID id;
    uint64_t offset;
    RawstdUUID version_id;
    unsigned int segments;
    bool explicit_offset;
};

// Parses a target's own trailing path identity (see TargetPath's own
// doc comment above) out of `path` -- a URI's own path (URI::path().str())
// or, for a caller with no real URI to hand (a bare cursor string, e.g.
// decode_token() in location.cpp), the identity's own path segments with
// no scheme/host in front of them at all: the grammar only ever looks at
// the path, so both are parsed identically. Throws EINVAL if the path's
// last segment (past any version/offset segments) isn't a valid UUID,
// or an offset segment isn't a valid hexadecimal number.
TargetPath parse_target_path(const std::string& path);

// Every location's own mirror consistency state for the chunk at `id`/
// `offset` (of its `version_id` version, when non-nil), queried
// concurrently -- a location that doesn't answer gets a
// zero-filled (UNREACHABLE) entry instead of failing the call (target.cpp's
// own comment).
rawstd::Task<std::vector<RawstorObjectMeta>> resolve_meta(
    rawio::Queue& queue, std::vector<rawstd::URI> locations, RawstdUUID id,
    uint64_t offset, RawstdUUID version_id
);

class Location;
// Only named here as std::unique_ptr<Object>'s pointee (open()'s return
// type) -- Object itself needs Target's full definition (open() calls
// SingleChunkObject's or MultiChunkObject's own private constructor,
// each a friend), so this stays a forward declaration to avoid a header
// cycle; target.cpp includes "object.hpp" for the definition.
class Object;

// A Target addresses one specific object, parsed from its own string
// form (see docs/concepts.md): always a single, plain
// `,`-separated URI list, one or more mirrored slots of a single chunk
// for the ordinary, user-facing case. mds::Backend's own internal
// multi-chunk target (built from its own WireLayout, never something a
// caller types by hand) is the exact same flat, comma-only list -- every
// chunk's own mirrors, one after another, with no second separator
// marking where one chunk's own uris end and the next chunk's begin.
// Stored exactly that way too (`_uris` below) -- a chunk's own uris
// (URIs sharing one offset path segment, see parse_target_path()'s own
// comment in target.cpp) are a derived view, not the primary
// representation: the ordinary, single-chunk case (every user-facing
// target) is the common one, and only create()/open() ever need every
// chunk's own view at once (each one derives it locally,
// chunk_uris_by_offset() in target.cpp), so nothing is gained by keeping
// every other method reaching through one extra level of nesting just
// for their own, always-first-and-only chunk. Deliberately lightweight
// -- unlike Chunk, it never holds a Slot between calls; every method
// below opens a Slot per URI just for that one call and closes it again
// before returning.
// create()/remove() work across every chunk (see each one's own
// comment) -- spec() only ever operates on the target's own
// first chunk, and meta()/sync_prepare() each touch exactly one
// chunk, the one named by their own explicit `offset` parameter
// (chunk_uris_at_offset() in target.cpp) -- never "every chunk"; a
// caller wanting that loops over every offset itself. open() is the one
// exception that needs a Slot to survive past the call -- it builds a
// SingleChunkObject or MultiChunkObject (object.hpp), depending on how
// many chunks the target names, whose own Chunks it builds via
// Chunk::create() (by analogy with Chunk::create() itself), keeping one
// Slot per URI alive in each Chunk.
class Target final {
private:
    // The target string's own flat URI list, offset-sorted (see the
    // class's own doc comment) -- every chunk's own uris are a
    // contiguous run within it, but that split is never stored here
    // (chunk_uris_by_offset()/chunk_uris_at_offset() in target.cpp derive
    // it on demand instead).
    std::vector<rawstd::URI> _uris;
    // The MDS the members above were resolved through: none for any other
    // target.
    std::optional<rawstd::URI> _mds;
    rawstd::Task<std::vector<uint64_t>> _offsets(rawio::Queue& queue) const;
    // Every chunk addressed by its members' own URIs: an mds:// chunk is
    // resolved through the placement layout to its backends' URIs.
    rawstd::Task<std::vector<Target>>
    _physical_chunks(rawio::Queue& queue) const;

    // An opaque (mds://) target as the ordinary multi-chunk target of its
    // real members, off the placement layout -- one MDS round trip, after
    // which the MDS is no longer involved in the object's I/O.
    rawstd::Task<Target> _expand(rawio::Queue& queue) const;

    // The object's own identity -- the same for every URI in `_uris`,
    // across every chunk, not just within one (validated once, at
    // construction: the constructor's own comment, target.cpp). id/
    // version_id name *what* this target addresses -- a single value the
    // whole target agrees on, unlike location() (a chunk's own physical
    // placement, genuinely different chunk to chunk on a real
    // multi-chunk mds:// object) or a chunk's own offset (which tells it
    // apart from every other chunk of the same object, so has no
    // whole-target value at all -- object_id()/version_id()'s own doc
    // comments below say more).
    RawstdUUID _id;
    RawstdUUID _version_id;

    // The bare location of real member `member_index` of the chunk at
    // `offset`, as sync_prepare() below addresses it.
    rawstd::Task<rawstd::URI> _member_location(
        rawio::Queue& queue, uint64_t offset, size_t member_index
    ) const;

    // The members freeze()/thaw()/create_version() act on: the target's own
    // URIs, minus a trailing witness that is unreachable (it holds no data).
    rawstd::Task<std::vector<rawstd::URI>>
    _data_members(rawio::Queue& queue) const;

public:
    // `mds` is the MDS an mds:// target was resolved through, for the
    // members it resolved to: open() hands it to every Chunk.
    explicit Target(
        const std::vector<rawstd::URI>& uris,
        std::optional<rawstd::URI> mds = std::nullopt
    );

    // Every URI this target's own string names, in order.
    inline const std::vector<rawstd::URI>& uris() const noexcept {
        return _uris;
    }

    // The UUID every URI in `_uris` agrees on -- validated once, at
    // construction (the constructor's own comment, target.cpp), not
    // re-parsed on every call.
    const RawstdUUID& object_id() const;

    // The bound version, if any -- the trailing version path
    // segment every URI in `_uris` agrees on (TargetPath's own doc
    // comment above; chunk_slot_target()'s own convention in
    // mds_backend.cpp), or nil (live) if absent. Same validated-once,
    // stored shape as object_id() above.
    const RawstdUUID& version_id() const;

    // The account that owns the object (docs/accounts.md): the one the URIs
    // name as user information, the default account when they name none.
    // EINVAL if one names something that is not an account, or they name
    // different ones.
    RawstdUUID owner() const;

    // Every backend location this target's own URIs touch, across every
    // chunk, not just the first -- each URI's own identity path
    // segments stripped back off (Location::create()'s own inverse),
    // deduplicated (a real multi-chunk mds:// object's own chunks can
    // legitimately land on the same OST as each other, nothing about
    // placement rules that out, and Location itself rejects a duplicate
    // URI). Unlike object_id()/version_id() above, there's no single
    // value every chunk agrees on to just validate-and-store -- this is a
    // set union, computed fresh each call.
    Location location() const;

    // Creates every chunk, in order -- a single chunk (the plain,
    // single-chunk case, including a lone mds:// URI -- sp.chunk_size
    // there is just the volume's own future chunking policy, not a
    // statement that this call's own size needs splitting) gets `sp.size`
    // unmodified; a genuine multi-chunk target (mds::Backend's own
    // internal flat string) splits it, `sp.size` then being the whole
    // object's own total size and each chunk's own offset path segment
    // (parse_target_path()) saying where its own, possibly smaller (the
    // last chunk), share begins. On any chunk's failure, every URI
    // actually created so far (earlier chunks in full, plus whichever of
    // the failing chunk's own mirrors got that far) is rolled back before
    // the error is rethrown -- all-or-nothing across every chunk. This is only
    // ever for a plain target: throws EINVAL if `this` already names its own
    // bound version (version_id() above, non-nil) -- creating a version of an
    // existing object is create_version()'s own job below, never this
    // method's, so there is no dispatch on version_id() here at all.
    rawstd::Task<void>
    create(rawio::Queue& queue, const RawstorObjectSpec& sp) const;

    // The same, for `owner`, the account the object belongs to, rather than
    // the one the URIs of this target stand for (docs/accounts.md), and with
    // the membership each chunk's register is created with: one entry per
    // chunk, in offset order, of one configuration per member, of which only
    // the membership fields (revision, phase, plan guards and the
    // source/target summary) are taken. Empty for none. EINVAL if the counts
    // do not match. Taken by value: a task keeps them across its suspensions.
    rawstd::Task<void> create(
        rawio::Queue& queue, const RawstorObjectSpec& sp,
        const RawstdUUID& owner,
        std::vector<std::vector<RawstorObjectConfig>> memberships = {}
    ) const;

    // Records the first value of the register of every chunk of `this`,
    // already created, with `memberships` as for create() and the
    // generation `generation` (nonzero), on the members whose register
    // no proposer has started yet; a repeat with the same arguments writes
    // the same value. For chunks created outside create(), whose members
    // may meanwhile be opened by a writer: the register that writer started
    // is left as it is.
    rawstd::Task<void> initialize(
        rawio::Queue& queue,
        const std::vector<std::vector<RawstorObjectConfig>>& memberships,
        uint64_t generation
    ) const;

    // Creates a native CoW version of the live object as the version
    // `this` is bound to (version_id() above, a target string of the form
    // <id>/<version_id>) -- the only entry point for this (create() above
    // never does it). Throws EINVAL for an unbound target: picking or
    // splicing the version id is the caller's job
    // (rawstor_target_create_version()). Only the target's own URIs are
    // touched, and every one of them is still attempted even if an
    // earlier one fails, the first error encountered reported. ENOTSUP
    // on a backend without native CoW (file://, classic LVM). Not
    // generalized across every chunk of a multi-chunk string:
    // mds::Backend's own create_version() override already does that
    // itself, in descending logical-index order (docs/mds.md) --
    // chunk_uris_by_offset() (target.cpp) always walks a target string's
    // own chunks in ascending offset order, so this method has no way to
    // express that descending order even if it did fan out across every
    // chunk.
    // `frozen` says the caller already holds the write barrier of every
    // member (freeze() below, as mds::Backend does across all of an object's
    // chunks); otherwise this call takes and lifts it itself.
    rawstd::Task<void>
    create_version(rawio::Queue& queue, bool frozen = false) const;

    // Marks the bound version on every URI of the target as a registered one
    // of an object of `size` bytes (Backend::commit_version()).
    rawstd::Task<void> commit_version(rawio::Queue& queue, uint64_t size) const;

    // The write barrier of a consistent version (docs/mds.md, "Versions"):
    // on every DATA member of the target, stops new writes, waits for the
    // admitted ones and flushes, all-or-nothing. The version id this target
    // is bound to is the holder's token; `lease` bounds the freeze should
    // the holder die. thaw() lifts it on every member, every one attempted,
    // and throws ESTALE if any lease had already run out -- a version taken
    // under it is then not a consistent point. Throws EINVAL for an unbound
    // target.
    rawstd::Task<void>
    freeze(rawio::Queue& queue, std::chrono::milliseconds lease) const;
    rawstd::Task<void> thaw(rawio::Queue& queue) const;

    rawstd::Task<RawstorObjectSpec> spec(rawio::Queue& queue) const;
    // Metadata for the addressed chunk; enumerate whole objects with chunks().
    rawstd::Task<std::vector<RawstorObjectMeta>>
    meta(rawio::Queue& queue) const;
    // One target per chunk, in offset order. A chunk is not resolved to its
    // members: a whole mds:// object lists its chunk offsets and yields
    // mds://.../UUID/OFFSET, and a target that already names its chunks by
    // their own URIs (or one logical chunk) yields them unchanged.
    rawstd::Task<std::vector<Target>> chunks(rawio::Queue& queue) const;
    // One physical member URI per target, in chunk offset/member order.
    rawstd::Task<std::vector<Target>> slots(rawio::Queue& queue) const;
    // Every version this object has, oldest first
    // (version ids are UUID v7). Asks the backend, whichever version
    // `this` is bound to: the MDS for an mds:// target, otherwise every
    // copy of the object's first chunk, merged -- a version taken on any
    // copy is listed.
    rawstd::Task<std::vector<RawstdUUID>> versions(rawio::Queue& queue) const;
    // The two requests of the chunk's configuration register
    // (Backend::sync_prepare()/sync_accept()), sent to exactly one real
    // member of the chunk the URI addresses -- `member_index` into that
    // chunk's own real member list, the same order rawstor_target_meta()'s
    // own per-chunk result reports their state in (rawstor resolve's own
    // --winner). A caller wanting every member of the chunk reached calls
    // this once per member. Throws ENOENT if no chunk is addressed,
    // EINVAL if `member_index` names no real member of it (see
    // _member_location() in target.cpp for how an opaque, e.g. mds://,
    // target's real member list is resolved). The caller sets the receiving
    // member's role in `config.role`. The request is taken by value: it
    // outlives the caller's arguments, across the connect.
    rawstd::Task<bool> sync_prepare(
        rawio::Queue& queue, size_t member_index, RawstorObjectBallot ballot,
        RawstorObjectMeta& meta
    ) const;
    rawstd::Task<bool> sync_accept(
        rawio::Queue& queue, size_t member_index, RawstorObjectBallot ballot,
        RawstorObjectBallot next, RawstorObjectConfig config,
        RawstorObjectMeta& meta
    ) const;
    // Removes every URI of every chunk concurrently -- unlike create()
    // above, there's no rollback to speak of (removal has nothing to
    // undo), so every URI of every chunk is still attempted even if some
    // others fail (gather() never abandons a task still in flight); on
    // failure, gather() surfaces exactly one exception (not one per
    // failed URI). A bound version, if any, is already part of
    // each URI's own path (same convention as open() below) -- removes
    // that one version instead of the live object, nil meaning the live
    // version -- dispatched to Backend::remove()/remove_version() per
    // URI (remove_one(), target.cpp), but this method itself stays a
    // single entry point: the identity being removed is already whatever
    // the target string itself names.
    rawstd::Task<void> remove(rawio::Queue& queue) const;

    // Opens the object this target addresses (docs/concepts.md).
    // A single chunk becomes a SingleChunkObject -- the ordinary case.
    // More than one (mds::Backend's own internal multi-chunk string)
    // becomes a MultiChunkObject, opening only the last chunk eagerly to
    // learn chunk_size/the object's total size without inventing a new
    // non-URI syntax for them (see this method's own comment in
    // target.cpp) -- every other chunk, index 0 included, stays lazily
    // opened (MultiChunkObject::_chunk()). A version view, if any, is
    // already part of each URI (the trailing version path segment, same
    // convention as chunk_slot_target() in mds_backend.cpp) -- there's
    // no separate `version_id` parameter here.
    //
    // `flags` is RAWSTOR_READONLY or 0 (<rawstor/target.h>) -- a target
    // naming a bound version can only be opened with
    // RAWSTOR_READONLY (EINVAL otherwise), which is then threaded through
    // every layer down to the final open (Chunk::create(), Slot::open(),
    // Backend::set_object()/set_version()).
    rawstd::Task<std::unique_ptr<Object>>
    open(rawio::Queue& queue, int flags) const;

    // Grows the object to `new_size` -- ENOTSUP on every target except a
    // single mds:// one (mds::Backend::resize()); see Backend::resize()'s
    // own doc comment.
    rawstd::Task<void> resize(rawio::Queue& queue, uint64_t new_size) const;

    // Moves the slots of every chunk of an mds:// object off the location
    // `from` to `to` (nil: placed by the MDS), one plan per chunk
    // (docs/migration.md, "Migrating a disk"); EINVAL for any other target.
    // The operation is recorded in the MDS, so a command repeated after a
    // kill resumes what the first one left, once the lease of the first run
    // on the operation lapsed; while another run holds it, the call waits,
    // and fails with EBUSY after two minutes.
    //
    // `parallel` chunks are changed at a time, and a chunk is tried `attempts`
    // times before its plan is given up. `cancelled`, unless empty, is asked
    // between chunks and while a fill waits; once it says yes no chunk is
    // started, the plans under way before their commit are given up and the
    // ones past it are finished (docs/migration.md, "Stopping a run").
    // `progress`, unless empty, is called after each batch of chunks with the
    // number of chunks dealt with (changed, skipped, failed or left) and the
    // number of the object's chunks.
    // `dead` says that `from` is a location that is gone for good: it is never
    // asked, never a source and its copies are not released, and a chunk whose
    // other members are not a majority of its voters is left as it is and
    // reported (docs/migration.md, "Dead location").
    rawstd::Task<MigrateResult> migrate(
        rawio::Queue& queue, const std::string& from, const std::string& to,
        unsigned int parallel, unsigned int attempts,
        const std::function<bool()>& cancelled,
        const std::function<void(uint64_t done, uint64_t total)>& progress,
        bool dead = false
    ) const;

    // Gives every chunk of an mds:// object `width` data copies: grows the
    // chunks that have fewer and shrinks the ones that have more
    // (docs/migration.md, "Changing the number of mirrors"), skipping the ones
    // that have that many; EINVAL for any other target. A run that fails to
    // change a chunk, or is stopped, gives the operation up, so that the width
    // of the object stays what it was. The rest of the arguments are
    // migrate()'s.
    rawstd::Task<MigrateResult> mirrors(
        rawio::Queue& queue, unsigned int width, unsigned int parallel,
        unsigned int attempts, const std::function<bool()>& cancelled,
        const std::function<void(uint64_t done, uint64_t total)>& progress
    ) const;

    // Replaces the members the MDS has no address for: mirrors() to the width
    // the object has when the MDS starts the change.
    rawstd::Task<MigrateResult> heal(
        rawio::Queue& queue, unsigned int parallel, unsigned int attempts,
        const std::function<bool()>& cancelled
    ) const;

    // Makes `account` the owner of the object (docs/accounts.md): of every
    // member's own record and the MDS layout for an mds:// target. EINVAL for
    // the nil account. Repeating it after a failure finishes the job.
    rawstd::Task<void>
    transfer(rawio::Queue& queue, const RawstdUUID& account) const;
};

} // namespace rawstor

#endif // RAWSTOR_TARGET_HPP
