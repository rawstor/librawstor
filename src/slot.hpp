#ifndef RAWSTOR_SLOT_HPP
#define RAWSTOR_SLOT_HPP

#include "backend.hpp"
#include "meta_cache.hpp"
#include "telemetry.hpp"

#include <rawstor/location.h>
#include <rawstor/rawstor.h>

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <type_traits>
#include <vector>

#include <cstddef>

namespace rawstor {

// An error retrying can never turn into success: the member answered and
// refused the request itself (no space, no rights, a malformed request, a
// missing object, ...), as opposed to being out of reach.
bool is_permanent_backend_error(int error);

class Slot final {
private:
    rawio::Queue& _queue;

    // Shared by all Slots serving the same location/id/offset, including
    // Slots used only for metadata, regardless of the backend implementation.
    struct CopyState;
    std::shared_ptr<CopyState>
    _copy_state(const RawstdUUID& id, uint64_t offset, bool gone = false) const;
    // The state of the copy that is there now, with its record lock held.
    rawstd::Task<std::shared_ptr<CopyState>>
    _lock_copy_state(const RawstdUUID& id, uint64_t offset);
    // Readers share the live fence without joining the writer sessions.
    std::shared_ptr<CopyState> _read_member;
    std::shared_ptr<CopyState> _member;
    std::atomic<bool> _wrote;
    bool _left;
    rawstd::Gate _dirty_gate;

    rawstd::Task<void> _mark_dirty();
    rawstd::Task<void> _depart(std::shared_ptr<Backend> be);
    rawstd::Task<void> _lose_backend(std::shared_ptr<Backend> be);

    // How long a session that wrote and ended without leave() waits for a
    // replacement of the same writer before its copy is LOST; zero marks
    // the copy LOST at once.
    std::chrono::milliseconds _departure_grace{0};
    // Ends the wait early when it returns true.
    std::function<bool()> _departure_hurry;
    // Set by _depart() when it leaves the copy to wait for a replacement:
    // the copy, and the flag a replacement raises when it takes over.
    std::shared_ptr<CopyState> _orphan_member;
    std::shared_ptr<std::atomic<bool>> _orphan_adopted;
    rawstd::Task<void> _expire_departure(
        std::shared_ptr<Backend> be, const RawstdUUID& id, uint64_t offset
    );

    class Admission;
    class Resync;

    rawstd::Task<void> _create_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    );
    rawstd::Task<void> _remove_version(
        const RawstdUUID& idempotency_key, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& version_id
    );
    rawstd::Task<bool> _sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, RawstorObjectMeta& meta
    );
    rawstd::Task<bool> _sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, RawstorObjectMeta& meta
    );

    // Set by open() (see its own doc comment) -- unset means this
    // Slot is only ever used for metadata (list/create/remove/
    // meta/info), which needs no SET_OBJECT step of its own.
    std::optional<RawstdUUID> _id;
    // A successful DATA open makes the durability barrier need no META lookup.
    bool _data_bound = false;
    // The chunk offset/version open() bound _id to -- 0/0 (whole object,
    // live) unless open() was called otherwise (docs/mds.md, "Chunk
    // identity"/"Versions"). Meaningless while _id is unset; carried
    // alongside it so a reconnected backend's own set_object()
    // (_reconnect()) rebinds to the same chunk/version, not
    // silently back to the whole object's own live one.
    uint64_t _offset;
    // The open flags (RAWSTOR_READONLY or 0) open() bound _id with --
    // carried alongside _id/_offset/_version_id for the same replay reason.
    int _flags;
    // Departure waits for the session's outstanding I/O before closing its
    // backend.
    bool _closing = false;
    size_t _operations = 0;
    rawstd::Barrier _drained;
    class OperationGuard;
    void _check_write() const;
    rawstd::Task<void> _flush_member(const RawstdUUID& id, uint64_t offset);
    RawstdUUID _version_id;
    // Set by open(); kept across _reconnect().
    RawstdUUID _session_id;

    std::shared_ptr<Backend> _backend;

    // The records of the store this Slot's backend is for, or null.
    // Shared with every other Slot of the process that writes that store
    // (rawstor-ost passes one to all of its own); see MetaCache for what
    // that requires. Read by meta(), erased around every change of a
    // record.
    std::shared_ptr<MetaCache> _meta_cache;

    // Set while _reconnect() is replacing _backend -- see its own doc
    // comment.
    bool _reconnecting;

    // How many times _reconnect() has replaced _backend.
    uint64_t _reconnects;

    // Set when a reconnect could not reach the server, until one succeeds.
    bool _unreachable = false;

    // How many times a reconnect has succeeded while _unreachable.
    uint64_t _recoveries = 0;

    // Set by abandon_retries(): _with_retry() stops at the next failure,
    // and the backoff waits under way (`_backoffs`) are cancelled.
    bool _abandon_retries = false;
    std::vector<rawio::Event*> _backoffs;

    // How many operations are between a failed attempt and their final
    // outcome (see retrying()).
    unsigned int _retrying = 0;

    // Every data-path/metadata method's terminal path -- success or final
    // failure -- runs through here exactly once; records the cross-retry
    // call-to-completion latency. Per-attempt telemetry, including the
    // top-N slowest-requests sample, lives in ost::BackendOp::_dispatch()
    // instead -- Slot is transport-agnostic and has nothing else to
    // report here.
    void _finish(rawstor::telemetry::TimePoint t_call);

    // Cancels the backoff waits under way.
    void _end_backoffs() noexcept;

    // Replaces `be` with a freshly connected backend (set_object()-ed
    // again if open() has run) in one attempt, then close()s `be`; a
    // failure propagates, and the caller's own retry loop (_with_retry(),
    // open()) decides whether and when to try again. A no-op if `be` is no
    // longer _backend (already replaced, or the Slot closed) or another
    // _reconnect() is already in flight.
    rawstd::Task<void> _reconnect(std::shared_ptr<Backend> be);

    // _backend, or throws once close() has dropped it.
    std::shared_ptr<Backend> _get_backend() const;

    // Shared retry-loop body for every data-path/metadata method: tries
    // `method` against _backend. Every failure
    // (a Backend throws a plain std::system_error for anything from a
    // malformed response to a dropped connection to a live backend's own
    // well-formed rejection -- Backend no longer classifies which) is
    // handled the same way: reconnect via _reconnect() and retry,
    // up to rawstor_opts_io_attempts() times total, unless it's a
    // rejection retrying can never fix (e.g. ENOENT -- see
    // is_permanent_backend_error() in slot.cpp), which fails
    // immediately without retrying at all. The one exception to
    // "reconnect before every retry" is a plain EBUSY: the backend itself
    // is fine, just backed up against the remote server's own write-
    // throttling, so reconnecting would only cost a round trip for no
    // benefit. Every retry also waits out an exponential backoff first --
    // see backoff_delay_ms() in slot.cpp and the
    // rawstor_opts_io_retry_backoff_*() knobs it reads. `T`/`Args...` are
    // deduced straight from `method`'s own pointer-to-member-function
    // type (e.g. &Backend::pread), so the wrapped operation's natural
    // result -- size_t for the four byte-count ops, nothing for flush --
    // flows straight through with no caller-supplied template argument
    // and no faked value for the void case. The trailing pack is wrapped
    // in std::type_identity_t to keep it a non-deduced context: some
    // wrapped methods (e.g. Backend::list_chunks()'s out-params) take
    // references, and without this, deducing Args a second time from
    // the call arguments themselves (plain by-value here) would conflict
    // with what `method`'s own type already fixed them to.
    // `answers`: errnos that are this request's reply, not a failure to retry.
    template <int... answers, typename Owner, typename T, typename... Args>
    rawstd::Task<T> _with_retry(
        const char* func_name, rawstd::TraceEvent& trace_event,
        rawstd::Task<T> (Owner::*method)(Args...),
        std::type_identity_t<Args>... args
    );

    // Slot is final -- unlike Backend::Private (which every
    // backend subclass's own constructor also needs to name), nothing
    // but create() itself ever needs this, so it stays private rather
    // than protected.
    struct Private {
        explicit Private() = default;
    };

public:
    // Creates and connects the Slot's one Backend against `location` --
    // the returned Slot is ready for the metadata methods (or open() to
    // additionally set_object() it for the data-path methods), but
    // nothing has been set_object()ed yet.
    //
    // `meta_cache` lets meta() answer from memory; pass it only if this
    // process owns the store and every Slot of it that changes a record
    // has the same cache (see MetaCache). Null reads the backend every
    // time.
    static rawstd::Task<std::unique_ptr<Slot>> create(
        rawio::Queue& queue, const rawstd::URI& location,
        std::shared_ptr<MetaCache> meta_cache = nullptr
    );

    Slot(
        Private, rawio::Queue& queue, std::shared_ptr<Backend> backend,
        std::shared_ptr<MetaCache> meta_cache
    );
    ~Slot();
    Slot(const Slot&) = delete;

    Slot& operator=(const Slot&) = delete;

    const rawstd::URI* location() const noexcept;

    // How many times the session to the backend has been replaced: a reader
    // that trusts the copy only as far as the session it read the copy's
    // state through checks that state again once this has changed.
    uint64_t reconnects() const noexcept { return _reconnects; }

    // Whether an operation on this Slot is retrying a failed attempt right
    // now: the session is most likely dead, and a new operation would only
    // spend a retry budget of its own finding that out.
    bool retrying() const noexcept { return _retrying > 0; }

    // While set, an operation that fails is not retried: it fails at once
    // with its own error, and one waiting out its backoff stops waiting.
    // A closing Chunk sets it so its background work on a dead member does
    // not hold close() for a whole retry budget (docs/mirroring.md, F3).
    void abandon_retries(bool abandon) noexcept;

    // The session this Slot serves (nil before open()): a Slot that
    // replaces this one opens under the same id, so the copy takes it
    // for the same writer and does not go LOST when this one ends.
    const RawstdUUID& session_id() const noexcept { return _session_id; }

    // Metadata operations, routed through the same backend and
    // retry-with-invalidate-backend machinery (_with_retry()) as the
    // data-path methods below -- same shape as the matching Backend
    // methods they wrap, since a connect()ed Slot is (like a
    // Backend) already bound to one location.
    rawstd::Task<void> list_chunks(
        RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
        RawstdUUID& token, std::optional<RawstdUUID> account = std::nullopt,
        RawstdUUID version_id = {}, std::string held_by = {}
    );

    rawstd::Task<void> list_locations(
        unsigned int limit, std::vector<std::string>& locations,
        RawstdUUID& token
    );

    rawstd::Task<OstRegistered>
    register_ost(const OstRegistration& registration);

    rawstd::Task<std::vector<OstRelease>>
    ost_releases(const RawstdUUID& ost_id, const RawstdUUID& plan_id, bool one);
    rawstd::Task<void>
    ost_released(const RawstdUUID& ost_id, const RawstdUUID& plan_id);

    rawstd::Task<std::vector<OstBallot>> ost_ballots(const RawstdUUID& ost_id);
    rawstd::Task<void> ost_vote(const RawstdUUID& ost_id, const OstVote& vote);

    // remove() of a copy that is owed as a release: `owed` is asked under the
    // copy's record lock, and the copy is kept if it answers false. Whether it
    // answered true and there is no copy now.
    rawstd::Task<bool> remove_owed(
        const RawstdUUID& id, uint64_t offset,
        std::function<rawstd::Task<bool>()> owed
    );

    // Records `owner` as the owner of the copy `id`/`offset`, under the copy's
    // record lock like every other rewrite of its metadata.
    rawstd::Task<void>
    set_owner(const RawstdUUID& id, uint64_t offset, const RawstdUUID& owner);

    rawstd::Task<void> create_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    );

    rawstd::Task<void> commit_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
        uint64_t size
    );

    rawstd::Task<void>
    resize(const RawstdUUID& id, uint64_t offset, uint64_t new_size);

    rawstd::Task<void> create(
        const RawstdUUID& id, uint64_t offset, const RawstorObjectSpec& sp,
        RawstorMemberRole member_role, const RawstdUUID& owner
    );

    rawstd::Task<void> remove(const RawstdUUID& id, uint64_t offset);

    // remove() bounded by a plan (Backend::release()), under the lock of the
    // copy's record. Cleanup with durable release debt can disable retries
    // so open sessions can advance before a later cleanup pass.
    rawstd::Task<void> release(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& plan_id,
        bool retry = true
    );

    rawstd::Task<std::vector<RawstdUUID>>
    list_versions(const RawstdUUID& id, uint64_t offset);

    // Witnesses have no snapshots; deleting one preserves the live record.
    rawstd::Task<void> remove_version(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
    );

    rawstd::Task<std::vector<RawstorObjectMeta>> meta(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id = {}
    );

    rawstd::Task<std::vector<rawstd::URI>>
    resolve_targets(const RawstdUUID& id, const RawstdUUID& version_id = {});

    rawstd::Task<mds::WireShape>
    resolve_shape(const RawstdUUID& id, const RawstdUUID& version_id = {});

    rawstd::Task<mds::WireChunkMembership> resolve_membership(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& revision
    );

    // The change of an object's members: see Backend::operation_start() and
    // the others below it. Only an mds:// slot answers.
    rawstd::Task<mds::Operation> operation_start_migrate(
        const RawstdUUID& id, const RawstdUUID& operation_id,
        const std::string& from, const std::string& to
    );

    rawstd::Task<mds::Operation> operation_start_mirrors(
        const RawstdUUID& id, const RawstdUUID& operation_id, uint8_t width
    );

    rawstd::Task<mds::Operation> operation_start_resize(
        const RawstdUUID& id, const RawstdUUID& operation_id, uint64_t size
    );

    rawstd::Task<mds::OperationState>
    operation_abort(const RawstdUUID& id, const RawstdUUID& operation_id);

    rawstd::Task<mds::OperationState>
    operation_finish(const RawstdUUID& id, const RawstdUUID& operation_id);

    rawstd::Task<mds::Plan> plan_create(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
        const RawstdUUID& owner
    );

    rawstd::Task<mds::PlanState>
    plan_publish(const RawstdUUID& plan_id, uint64_t generation);

    rawstd::Task<mds::PlanState>
    plan_close(const RawstdUUID& plan_id, uint64_t generation);

    rawstd::Task<mds::PlanState>
    plan_abort(const RawstdUUID& plan_id, uint64_t generation);

    rawstd::Task<mds::OperationState>
    plan_renew(const RawstdUUID& plan_id, uint64_t generation);

    rawstd::Task<std::vector<mds::WireRelease>>
    plan_releases(const RawstdUUID& id);

    rawstd::Task<void>
    plan_released(const RawstdUUID& plan_id, const RawstdUUID& ost_id);

    rawstd::Task<bool> sync_prepare(
        const RawstdUUID& id, uint64_t offset,
        const RawstorObjectBallot& ballot, RawstorObjectMeta& meta
    );

    rawstd::Task<bool> sync_accept(
        const RawstdUUID& id, uint64_t offset, uint8_t member_index,
        const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
        const RawstorObjectConfig& config, RawstorObjectMeta& meta
    );

    // The writer's clean departure from this member's session
    // (Backend::leave()), on the session as it is: a session already
    // gone has left uncleanly anyway.
    rawstd::Task<void> leave();

    rawstd::Task<RawstorLocationInfo> info();

    // set_object()s the backend create() connected -- must be called (at
    // most once) after create(), before any data-path method below. If
    // that fails, the backend is fixed up via _reconnect(), same
    // recovery as the data-path/metadata methods get from _with_retry().
    // Returns a separate meta() read against whichever backend the Slot
    // now has (set_object() itself doesn't return it, see its own doc
    // comment) -- spec.width on it is
    // this copy's own persisted identity, not the target-wide count.
    // meta()'s own first entry is this location's own answer (its own
    // doc comment: every backend but mds::Backend only ever has the one
    // to give anyway). `flags` (RAWSTOR_READONLY or 0) goes to
    // Backend::set_object() (a non-nil `version_id` binds via
    // set_version() instead, read-only by nature). Throws ENOTSUP if
    // that answer's own member_role is RAWSTOR_MEMBER_WITNESS -- a
    // witness holds no data and is never a valid target for real I/O
    // (docs/mds.md, "Witness"); its own .cpp doc comment on
    // why this is the one place that needs to check.
    //
    // `session_id` identifies the session this open serves: nil
    // makes open() generate one. It is kept across _reconnect(), and a
    // session that wrote and departs without leave() while another Slot of
    // the same copy holds the same id hands its writes over to that one
    // instead of leaving the copy LOST -- the replacement of a dropped
    // connection takes over the writes the dropped one may have left
    // unacknowledged, and replays them itself.
    rawstd::Task<RawstorObjectMeta> open(
        const RawstdUUID& session_id, const RawstdUUID& id, uint64_t offset,
        int flags, const RawstdUUID& version_id
    );

    // A server holding a session for a remote writer sets this: a dropped
    // connection is the usual way such a writer replaces a broken one, and
    // its replacement opens only after the server has seen the old
    // connection go. A session that wrote and ends without leave() keeps
    // its copy DIRTY for `grace`; a session of the same writer that opens
    // the copy in that time takes over the writes, and otherwise the copy
    // is LOST. The wait is part of close(); `hurry` returning true ends it
    // early, as when the server is shutting down.
    void set_departure_grace(
        std::chrono::milliseconds grace, std::function<bool()> hurry
    ) {
        _departure_grace = grace;
        _departure_hurry = std::move(hurry);
    }

    // Stops new data I/O and drains outstanding operations before departure.
    // Not called implicitly by ~Slot() (a coroutine can't run in a
    // destructor, and there's no other synchronous fallback here beyond
    // each Backend's own -- see Backend::close()'s doc comment) --
    // callers that want a graceful async teardown must co_await this
    // themselves.
    rawstd::Task<void> close();

    rawstd::Task<size_t>
    pread(void* buf, size_t size, uint64_t offset, uint64_t epoch);

    rawstd::Task<size_t> preadv(
        iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        uint64_t epoch
    );

    rawstd::Task<size_t> pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    );

    rawstd::Task<size_t> resync_pwrite(
        const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
    );

    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync, uint64_t epoch
    );

    rawstd::Task<size_t> discard(size_t size, uint64_t offset, uint64_t epoch);

    rawstd::Task<size_t> write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    );

    rawstd::Task<size_t> resync_write_zeroes(
        size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
    );

    rawstd::Task<void> flush(uint64_t epoch);

    // Flushes the stored copy of `id`/`offset` through a session of its own,
    // for a Slot that never opened it (the server side of FREEZE).
    rawstd::Task<void> flush_member(const RawstdUUID& id, uint64_t offset);

    // The write barrier of a consistent version (docs/mds.md, "Versions"):
    // stops new writes to the member, waits for the admitted ones and
    // flushes it. `token` names the holder (the version being taken), `lease`
    // bounds how long the member stays frozen if the holder never thaws it.
    // A backend that no other writer can reach (file, lvm, zfs used in
    // process) has nothing to stop: a no-op there. A witness holds no data:
    // also a no-op.
    rawstd::Task<void> freeze(
        const RawstdUUID& id, uint64_t offset, const RawstdUUID& token,
        std::chrono::milliseconds lease
    );

    // Lifts the barrier `token` holds. Throws ESTALE if it no longer holds
    // it -- its lease ran out, so a version taken under it is not a
    // consistent point and must be discarded.
    rawstd::Task<void>
    thaw(const RawstdUUID& id, uint64_t offset, const RawstdUUID& token);

    rawstd::Task<size_t> ec_write(
        const void* buf, size_t size, uint64_t offset, uint32_t epoch,
        uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync, bool zero_data = false,
        void* out_delta_buf = nullptr
    );

    rawstd::Task<size_t> ec_write_xor(
        const void* delta_buf, size_t size, uint64_t offset, uint32_t epoch,
        uint64_t seq, uint32_t write_set, uint64_t trimmed_seq,
        uint64_t boot_id, bool sync
    );

    rawstd::Task<EcUndoReport> ec_undo_query(uint32_t epoch);

    rawstd::Task<void>
    ec_rollback(uint32_t epoch, uint64_t seq, uint64_t trimmed_seq, bool sync);
};

} // namespace rawstor

#endif // RAWSTOR_SLOT_HPP
