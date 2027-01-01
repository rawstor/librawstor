#ifndef RAWSTOR_BLK_BACKEND_HPP
#define RAWSTOR_BLK_BACKEND_HPP

#include <optional>

#include "backend.hpp"

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/target.h>

#include <cstddef>
#include <string>

namespace rawstor {
namespace blk {

// Base for backends whose data I/O uses a plain fd and rawio::Queue.
// Subclasses open objects through _open_object(), implement backend-specific
// list/create/remove/info operations, and store metadata through meta() and
// _write_meta(). Slot coordinates the copy's state and writer sessions;
// Logical size is stored in metadata, independently of physical capacity.
class Backend : public rawstor::Backend {
private:
    // Versioned native metadata includes the logical member size.
    static constexpr unsigned int META_FORMAT_VERSION = 1;

    rawstd::Task<void> _bind_object(
        const RawstdUUID& id, uint64_t offset, int flags,
        const RawstdUUID& version_id
    );

    // Writes dispatched to the io queue whose completion hasn't arrived
    // yet -- see pwrite()/pwritev()'s use of it against
    // rawstor_opts_write_throttle_limit() to decide whether a write is
    // dispatched now or suspended until a slot frees up.
    unsigned int _writes_in_flight;
    // Ticket dispenser: every _throttle_acquire() call, whether it ends up
    // suspending or not, takes the next one. A suspending call's target on
    // _release_barrier below is `ticket - limit + 1` -- since every
    // acquire (immediate or queued) takes a ticket from the same
    // sequence, and every release advances the same barrier regardless of
    // whether anyone is waiting on it, the two stay in lockstep: a ticket
    // taken while under the limit is never at risk of some later,
    // unrelated release prematurely satisfying it.
    unsigned int _next_ticket;
    // Bumped once per _throttle_release() call; a suspended
    // _throttle_acquire() wakes once this reaches its own ticket's target
    // (see _next_ticket above), in ticket order -- i.e. FIFO, same
    // guarantee the old explicit waiter queue gave.
    rawstd::Barrier _release_barrier;
    // Sum of the sizes of writes currently suspended in
    // _throttle_acquire() -- see its own use of it against
    // rawstor_opts_write_backlog_capacity() to reject a write outright
    // rather than let it suspend without bound.
    size_t _pending_writes_bytes;

    // Suspends the calling coroutine until a write-dispatch slot is free
    // (see rawstor_opts_write_throttle_limit()), or throws EBUSY
    // immediately, without suspending, if queuing behind the throttle
    // would push the backlog over rawstor_opts_write_backlog_capacity().
    // Every successful return must be matched by exactly one
    // _throttle_release() call, regardless of how the dispatched write
    // itself turns out.
    rawstd::Task<void> _throttle_acquire(size_t size);
    // Releases the slot acquired by a matching _throttle_acquire() --
    // advances _release_barrier, which wakes the oldest queued waiter (by
    // ticket order), if any.
    void _throttle_release() noexcept;

public:
    // A chunk's own logical size and placement identity (docs/mds.md,
    // chunk_meta), separate from mutable copy metadata: stamped at create,
    // immutable afterwards except for the owner (set_owner()), persisted
    // alongside the copy metadata by meta_encode()/meta_decode() below.
    // _write_meta() must read the existing record and carry this part through
    // unchanged rather than reset it, since it never receives this identity
    // itself; only a non-null `owner` replaces the recorded account. chunk_size
    // here is always the full byte value -- RawstorFrameAllocatePayload's own
    // chunk_shift is only a wire-transfer encoding (its own doc comment on
    // why), already converted back to bytes before reaching this local record.
    struct ChunkIdentity {
        RawstorMemberRole member_role;
        uint8_t width;
        uint64_t chunk_size;
        uint64_t size;
        // The object's placement policy, for --reconstruct to restore; 0 for
        // an object created without one.
        uint8_t failure_domain;
        uint64_t stripe_width;
        // The account that owns the object (docs/accounts.md); nil for none.
        RawstdUUID account;
        // In the record of a committed version, the logical size of the object
        // it is of (RAWSTOR_CMD_COMMIT_VERSION); 0 in every other record.
        uint64_t version_size = 0;
    };

protected:
    // Opens the live version of `id`/`offset` -- every concrete subclass
    // implements this. `flags` is RAWSTOR_READONLY or 0: READONLY opens
    // O_RDONLY instead of O_RDWR.
    virtual rawstd::Task<int>
    _open_object(const RawstdUUID& id, uint64_t offset, int flags) = 0;

    // Opens one previously-created version of `id`/`offset`
    // (`version_id`, never nil -- see create_version() below,
    // docs/mds.md "Versions"). Default: ENOTSUP, covering
    // file::Backend and lvm::Backend (no native CoW) without each
    // needing its own override; zfs::Backend overrides this with the
    // real thing.
    virtual rawstd::Task<int> _open_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    );

    // A blk-backed backend has no upfront connection step: the fd is
    // opened lazily, by _open_object()/_open_version() above, once
    // set_object()/set_version() knows which object id to open.
    rawstd::Task<void> _connect() override final;

    // Zeroes [offset, offset + size) of `target_fd` -- shared by
    // write_zeroes() below (target_fd = fd(), this instance's own open
    // object) and a subclass's own create-time zero-fill of a freshly
    // allocated object, before it's revealed under its real name (e.g.
    // lvm::Backend::create()), where target_fd is unrelated to this
    // instance's own fd()/set_fd() state. Tries FALLOC_FL_ZERO_RANGE
    // (unmap=false) or FALLOC_FL_PUNCH_HOLE (unmap=true) first --
    // typically hardware-accelerated (WRITE_ZEROES/discard) -- and logs
    // a warning before falling back to an explicit zero-fill write loop
    // if the backing store doesn't support fallocate() at all.
    rawstd::Task<void>
    _zero_fill(int target_fd, uint64_t offset, size_t size, bool unmap);

    // True if `path` currently names something (any type) in the
    // backing store; false only for ENOENT. Shared by lvm::Backend/
    // zfs::Backend's create()/remove() to make retrying either one
    // against the same id idempotent, instead of a shell-out command
    // rejecting an already-there/already-gone object with a generic,
    // retryable EIO.
    rawstd::Task<bool> _exists(const std::string& path);

    // Upper bound on meta_encode()'s own return value, comfortably
    // covering every field at its widest (a full 16 hex digits for each
    // uint64_t one). Protected (not private): file::Backend, the only
    // subclass that needs it, sizes its own fixed-length on-disk .meta
    // record to this constant instead of guessing; nothing outside the
    // class hierarchy needs it.
    static constexpr size_t META_MAX_SIZE = 1024;

    // The page of list_chunks() out of `found`, the groups after the resume
    // point in id order: up to `limit` of them, each with its owner read from
    // its own metadata, those of other accounts skipped before they count
    // against the limit (docs/accounts.md). Without an `account` every group is
    // kept, as it is by a backend without an account, and a listing of one `id`
    // is left as it is. `token` is the last id of a page that more groups
    // follow, nil otherwise.
    rawstd::Task<void> _page_owned(
        const RawstdUUID& id, const std::optional<RawstdUUID>& account,
        std::vector<ChunkGroup> found, unsigned int limit,
        std::vector<ChunkGroup>& chunks, RawstdUUID& token
    );

    // Durably writes the copy metadata, preserving its ChunkIdentity except
    // for the owner: a non-null `owner` replaces the recorded one.
    // Slot holds the copy's record lock while applying metadata requests.
    virtual rawstd::Task<void> _write_meta(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue state, const RawstorObjectConfig& config,
        const RawstorObjectBallot& promised,
        const RawstorObjectBallot& accepted, const RawstdUUID* owner = nullptr
    ) = 0;

    // Encodes/decodes the copy state and configuration plus a ChunkIdentity
    // (the latter stamped at create, its owner changed only by set_owner()) as
    // a compact colon-separated string of hex fields, a ballot as
    // "counter.proposer" and a voter set of the membership summary as
    // "revision.data.witnesses.member", e.g. "version=1:state=1:
    // epoch=1:h0=5:h1=0:h2=0:h3=0:h4=0:resync_owner=0:promised=0.0:
    // accepted=0.0:role=1:member_role=1:width=1:chunk_size=0:size=100000:
    // account=<uuid>:revision=<uuid>:phase=0:plan_id=<uuid>:plan_gen=0:
    // source=<uuid>.0.0.0:target=<uuid>.0.0.0" -- shared by every blk-backed
    // subclass's own native per-copy metadata storage: lvm::Backend's LVM tag,
    // zfs::Backend's ZFS user property, and file::Backend's own on-disk .meta
    // file (NUL-padded out to META_MAX_SIZE bytes -- see its own doc comment
    // for why). Only characters valid in all three are used (no comma, no
    // whitespace). meta_encode() throws EINVAL for a configuration whose
    // membership is not well formed (rawstor_object_membership_valid()).
    // A nonzero version_size is one field more, ":version_size=100000".
    // A nonzero resync_renewal adds ":resync_renewal=1" last; absent means 0.
    //
    // meta_decode() reverses meta_encode(), throwing EILSEQ if value is
    // not a well-formed encoding of the current META_FORMAT_VERSION
    // (including an empty string: the caller must not mistake "no value
    // was ever recorded" for a valid record, and a record from a
    // different format version, which this repo will never write again
    // once it's bumped).
public:
    static std::string meta_encode(
        RawstorObjectSyncStateValue state, const RawstorObjectConfig& config,
        const RawstorObjectBallot& promised,
        const RawstorObjectBallot& accepted, const ChunkIdentity& identity
    );
    static void meta_decode(
        const std::string& value, RawstorObjectSyncStateValue* state,
        RawstorObjectConfig* config, RawstorObjectBallot* promised,
        RawstorObjectBallot* accepted, ChunkIdentity* identity
    );

    // The record `value` of a version's copy, with `size` as its version_size.
    static std::string meta_commit(const std::string& value, uint64_t size);

public:
    Backend(Private p, rawio::Queue& queue, const rawstd::URI& location);

    rawstd::Task<void> close() override final;

    rawstd::Task<void> leave() override final;

    rawstd::Task<void> set_object(
        const RawstdUUID&, const RawstdUUID& id, uint64_t offset, int flags
    ) override final;

    rawstd::Task<void> set_version(
        const RawstdUUID& session_id, const RawstdUUID& object_id,
        uint64_t offset, const RawstdUUID& version_id
    ) override final;

    rawstd::Task<void> set_state(
        const RawstdUUID& id, uint64_t offset,
        RawstorObjectSyncStateValue expected, RawstorObjectSyncStateValue state
    ) override final;

    rawstd::Task<void> set_owner(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& owner
    ) override final;

    rawstd::Task<bool> sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, bool proposed,
        RawstorObjectMeta& meta
    ) override final;

    rawstd::Task<bool> sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, bool proposed,
        RawstorObjectMeta& meta
    ) override final;

    rawstd::Task<size_t> pread(
        void* buf, size_t size, uint64_t offset, uint64_t epoch
    ) override final;

    rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    ) override final;

    rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override final;

    rawstd::Task<size_t> resync_pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    ) override final;

    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    ) override final;

    rawstd::Task<size_t>
    discard(size_t size, uint64_t offset, uint64_t epoch) override final;

    rawstd::Task<size_t> write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override final;

    rawstd::Task<size_t> resync_write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    ) override final;

    rawstd::Task<void> flush(uint64_t epoch) override final;

    // For tests/ to verify write-throttling (see pwrite()/pwritev() and
    // _throttle_acquire()) without depending on real storage-completion
    // timing.
    inline unsigned int writes_in_flight() const noexcept {
        return _writes_in_flight;
    }

    // For tests/ to verify the write backlog cap (see _throttle_acquire()).
    inline size_t pending_writes_bytes() const noexcept {
        return _pending_writes_bytes;
    }
};

} // namespace blk
} // namespace rawstor

#endif // RAWSTOR_BLK_BACKEND_HPP
