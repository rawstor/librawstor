#ifndef RAWSTOR_CHUNK_HPP
#define RAWSTOR_CHUNK_HPP

#include <atomic>
#include <rawstor/object.h>
#include <rawstor/target.h>

#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <unordered_map>
#include <vector>

#include <cstddef>
#include <cstdint>

namespace rawstor {
namespace mds {
struct WireChunkMembership;
} // namespace mds

class RatePacer;
class Slot;
class MirrorConfig;

// IN_SYNC - the member carries every acknowledged write; serves I/O.
// LEAVING - the member is being excluded, but its exclusion is not
//           recorded on the survivors yet: it serves no I/O, and a write
//           that skipped it is acknowledged only once the exclusion is
//           recorded.
// STALE   - the member is excluded (unreachable, degraded or behind).
// SYNCING - an online resync onto the member is in progress: it receives
//           client writes but serves no reads yet.
enum class MemberState { IN_SYNC, LEAVING, STALE, SYNCING };

// Control state of one chunk: the sync set, DIRTY, every member's state
// and the online resync. Every writable Chunk this process opened on the
// same mirrored chunk (one per virtqueue of a multiqueue device) shares
// one; any other Chunk has one of its own.
class MirrorControl;

// Chunk mirrors a single logical chunk (1..N slots, one per replica) over
// its own Slot pool -- the sole building block Object routes I/O to. Not a
// RawstorObject itself: only Object is ever handed out as a top-level
// handle (see object.hpp); Chunk is built and consumed entirely inside
// Target::open()/Object, via the create() factory below.
class Chunk final {
private:
    struct ResyncTicket;

    // One slot per configured member, in target-list order, kept even while
    // unreachable (reachable == false) so the reconnect probe can bring it
    // back. Only this Chunk's session to the member: the member's state
    // lives in MirrorControl.
    struct Member {
        std::unique_ptr<rawstor::Slot> slot;
        rawstd::URI location;
        // The member's metadata as this Chunk's open read it.
        RawstorObjectMeta meta;
        bool reachable;
        // The reconnect probe has already logged its attempt to bring this
        // member back; reset once it is reachable again, so each outage
        // is reported once rather than on every probe tick.
        bool probe_announced;
        bool witness;
        bool recreated;
        // The session to the member had been replaced this many times when
        // its copy's state was last read for a read (Slot::reconnects()),
        // and whether that state allowed reading from it.
        uint64_t reconnects_seen = 0;
        bool read_trusted = true;
        uint64_t recoveries_seen = 0;
    };

    rawio::Queue& _queue;
    RawstdUUID _id;
    // The chunk offset this Chunk was open()ed at -- 0 for a plain,
    // non-volume object or a volume's own chunk 0 (docs/mds.md, "Chunk
    // identity"). Carried alongside _id so a reconnected member's own
    // set_object() (Slot::_reconnect()) and the reconnect probe's
    // own re-open() (_probe_tick()) rebind to the same chunk, not
    // silently chunk 0's.
    uint64_t _offset;

    // The spec derived at create() time (see its own comment) -- kept
    // around for any future caller that needs it. The live member count
    // is _members.size() below, not _spec.width (this object's own
    // configured policy width): an opener may legitimately name fewer
    // locations than that -- rawstor-ost opens only its own copy, an
    // mds:// location stands for the whole object.
    RawstorObjectSpec _spec;
    // The account the object belongs to, as its copies record it: a copy
    // recreated later belongs to it too.
    RawstdUUID _owner;
    std::vector<Member> _members;

    // The MDS the chunk was opened through, to ask for the record of a
    // membership revision; none for a chunk not opened through an mds://
    // target.
    std::optional<rawstd::URI> _mds;
    // The member location that is never connected to (create()).
    std::optional<rawstd::URI> _excluded;
    // The settled membership the MDS had published for the chunk when it
    // was opened, as one record per member (empty when there is none): the
    // set it names and whether that member is a voter of it.
    std::vector<RawstorObjectConfig> _record_configs;

    // Opened RAWSTOR_READONLY (create()'s `flags`): nothing that would
    // write is ever done -- no DIRTY barrier, no read-repair, no reconnect
    // probe/resync -- every write fails with EROFS instead.
    bool _readonly;

    // Opened RAWSTOR_FORCE | RAWSTOR_READONLY: the open does not require
    // the write quorum. RAWSTOR_FORCE without READONLY is not honoured.
    bool _skip_quorum;

    // Opened on a version, which stays where it is.
    bool _version;

    struct RegisterTransport;
    // A change of the user data in two steps, between user_data_prepare()
    // and user_data_accept(), with the transition lock held.
    struct UserDataTxn;
    std::shared_ptr<UserDataTxn> _user_data_txn;
    void _adopt_locked(const MirrorConfig& v);
    // With the transition lock held: records that the member this Chunk
    // brought back, if its resync ended without the rejoin, is excluded; the
    // heal of one still in the set is given up (_release_heal()).
    // Before close() ends the copy this Chunk owns, waits for it to be over,
    // for mirror_resync_close_wait at the most.
    rawstd::Task<void> _resync_drain();
    rawstd::Task<void> _resync_release();
    rawstd::Task<void> _release_heal(size_t idx);
    rawstd::Task<void> _exclude_syncing(size_t idx, bool own);
    // Renews the register under which the resync `generation` runs.
    rawstd::Task<bool> _resync_renew(uint64_t generation);
    // Does so on a timer of its own, until the resync ends.
    rawstd::DetachedTask _resync_lease(uint64_t generation);
    // Excludes the member of a resync another writer runs once it has shown
    // no sign of life for the lease.
    rawstd::DetachedTask _resync_watch();
    rawstd::Task<void> _adopt();
    // Whether the MDS has published another membership of the chunk, which
    // supersedes this one, so it is opened anew.
    rawstd::Task<bool> _moved_away();
    // For a register that could not be reached: pauses acknowledgements,
    // unless the chunk moved away. Throws EIO.
    rawstd::Task<void> _lose_quorum();
    rawstd::Gate _frozen_gate;
    // Throws EIO, and pauses acknowledgements, unless the members this
    // Chunk writes to are the ones `v` names.
    void _expect_membership(const MirrorConfig& v);
    // The membership `revision` of the chunk as `mds` records it, asked
    // through a connection of its own that lasts for the call.
    static rawstd::Task<mds::WireChunkMembership> _resolve_membership(
        rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
        uint64_t offset, const RawstdUUID& revision
    );
    // The record of the member at `index` that counts for the membership
    // `config` names: the published record when it names that very set
    // (records are immutable, so it tells the voters whatever a copy
    // holds), else the member's own, null when it is not reachable.
    const RawstorObjectConfig*
    _voter_config(size_t index, const RawstorObjectConfig& config) const;
    rawstd::Task<bool> _user_data_change(
        const uint8_t* expected, const uint8_t* desired, uint8_t* current,
        uint64_t* epoch
    );
    rawstd::Task<void> _decide(
        MirrorConfig& value, const std::vector<bool>& accepting,
        std::vector<size_t>& failed
    );

    std::shared_ptr<MirrorControl> _control;

    // Tracks whether a metadata barrier (dirty gate or degrade) of this
    // Chunk is in flight -- co_await _meta_gate.settle() parks a coroutine
    // that depends on the recorded state (returning immediately if nothing
    // is running) and resumes it once the barrier settles. Coalesces this
    // Chunk's own waiters, so only one of them at a time takes the
    // transition lock (_lock()).
    rawstd::Gate _meta_gate;

    // Expires on destruction. Detached background work (read-repair,
    // resync, the reconnect probe, the degrade barriers they may trigger)
    // checks it before touching the object.
    std::shared_ptr<void> _alive;

    // Set once close() (or a destructor without close()) starts: no new
    // background work begins, and running work stops at its next resume.
    bool _closing;

    // Detached background coroutines that issue I/O on the members' Slots
    // (resync steps, read-repair, detached degrades), each counted by a
    // BackgroundGuard for its whole life. close() waits for zero before
    // closing the Slots: an operation still in flight on a Slot would
    // otherwise complete into it after it is freed. _background_barrier
    // advances every time the count drops to zero.
    size_t _background;
    rawstd::Barrier _background_barrier;
    class BackgroundGuard;

    // Sets _closing and aborts a running resync: no new background work
    // starts, and the running work stops at its next resume.
    void _abort_background() noexcept;
    // _abort_background(), then waits for _background to reach zero.
    rawstd::Task<void> _stop_background();

    // Mirrored writes of this Chunk currently in flight -- resync attach
    // bookkeeping (_resync_untracked below), separate from
    // _writes's own flush-barrier accounting.
    size_t _writes_in_flight;

    // The resync (MirrorResync) this Chunk duplicates its writes for, by
    // generation, and its member; 0 when none. _resync_attach_epoch is bumped
    // on every attach and each write remembers the epoch it started under:
    // _resync_untracked counts the writes still in flight that started
    // before the latest attach (not duplicated onto the member, so the
    // sweep waits for them).
    uint64_t _resync_attached;
    size_t _resync_idx;
    uint64_t _resync_attach_epoch;
    size_t _resync_untracked;
    // The shared resync sequence as the write path and the watcher last
    // saw it.
    uint64_t _resync_seen;
    uint64_t _watch_seen;

    // Periodic reconnect probe for unreachable members
    // (mirror_probe_interval), driven by _queue.timeout_multishot() in
    // _probe_watch() -- a no-op for a single-target object.
    // _probe_pending guards against a second _probe_tick() firing while a
    // reconnect attempt it started is still in flight.
    bool _probe_pending;
    bool _recover_pending = false;

    // The member this Chunk started the resync of, or -1: the register
    // names this process its owner until the rejoin or a release.
    size_t _owned_syncing;

    // The resync another writer runs, as _lease_watch() last saw it: the
    // member, the ballot the register was last accepted under and when that
    // changed. A running resync renews itself within the lease.
    size_t _lease_member;
    RawstorObjectBallot _lease_ballot;
    std::chrono::steady_clock::time_point _lease_at;
    bool _lease_pending;
    bool _lost_pending;

    uint64_t _epoch() const;

    void _check_range(uint64_t offset, size_t size) const {
        if (offset > _spec.size || size > _spec.size - offset) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }

    // Each pwrite()/pwritev()/write_zeroes() call takes a ticket at entry
    // (WriteTicket below) and finishes it once it ends, success or failure
    // -- after a successful write marked itself _unflushed, since finishing
    // the ticket is what wakes the flush() waiting for it.
    rawstd::OrderedBarrier _writes;
    // Set once a pwrite()/pwritev() call *succeeds*, cleared once flush()
    // actually dispatches a durability op that covers it -- lets flush()
    // (and close(), which calls it) skip that dispatch entirely when
    // nothing written since the last flush needs it: a never-written or
    // already-flushed object, or one whose only writes so far all failed
    // (nothing to flush() failed writes -- there's no data to make
    // durable), shouldn't pay for a round trip that would be a pure no-op.
    // Named apart from the mirror-consistency _dirty above -- this one
    // tracks local flush-barrier state, not the persisted DIRTY/CLEAN/
    // SYNCING protocol state.
    bool _unflushed;
    // A write through this open failed without its failed members being
    // excluded (none succeeded): what it left on them is unknown, so
    // close() does not leave them cleanly.
    bool _write_failed;

    // The ticket of one write in _writes, finished by its destructor,
    // however the write ends.
    class WriteTicket;

    // Member `idx`'s state; read without any lock. MirrorControl manages
    // state transitions under its mutex.
    MemberState _state(size_t idx) const noexcept;
    size_t _in_sync_count() const noexcept;
    // The in-sync members, by position.
    std::vector<bool> _in_sync_members() const;
    bool _any_leaving() const noexcept;

    // The transition lock: serializes control transitions (open, the
    // dirty/degrade/rejoin barriers, the clean mark at close) across every
    // Chunk sharing _control, whichever thread or queue each runs on.
    // Never blocks the queue.
    rawstd::Task<void> _lock();
    void _unlock() noexcept;

    // `m`'s own chunk, as a target URI (location/id/offset), for logs.
    std::string _member_str(const Member& m) const;

    // Whether the members marked in `votes`, by position, are no quorum of the
    // voters of the chunk's membership: a majority of the voters, and of the
    // new ones too while the change is joint.
    bool _below_write_quorum(const std::vector<bool>& votes) const;

    // The members that count for the writes taken now: the in-sync ones, and
    // a member that is leaving, which takes no data and stands for the
    // previous voters it is one of. It counts as last reached by the open or
    // a register round: a write does not ask it. The joint value it is one
    // of was decided before the first write, and every later decision asks
    // the member itself.
    std::vector<bool> _quorum_members() const;

    // `request` as the copy at `index` records it: the membership of the
    // value with this copy's own `member` bits.
    void _own_membership(RawstorObjectConfig& request, size_t index) const;

    // Takes the voters from the members' records again, for the membership
    // the chunk is at.
    void _refresh_voters();

    // Whether the copies of `sync_id` are a majority at a higher epoch than
    // every other candidate (lineages that do not join up in the history).
    bool _leads_by_majority(
        const std::vector<MemberState>& state, uint64_t sync_id
    ) const noexcept;

    // Metadata comparison at open (docs/mirroring.md, "Comparison rules"):
    // excludes SYNCING/stale members, picks the newest sync_id, refuses a
    // split brain -- demoting members as needed, and deriving the chunk's
    // sync-set identity (MirrorControl's epoch/size/
    // sync_history) from whichever end up IN_SYNC. Called by the
    // constructor below for the first open of a mirrors >= 2 chunk (mirrors
    // == 1 skips it -- see the constructor's own comment) -- a throw here
    // (quorum lost, split brain, no trusted member left) aborts
    // construction: whichever Slots _members already holds by then are
    // simply dropped, not gracefully co_await-closed (a constructor
    // can't co_await) -- each one's own destructor still tears down its
    // sockets/registrations safely on its own, the same safety net
    // Backend's own destructor already is for a Slot torn down this way
    // instead of via close().
    // A version never changes once taken, so its copies are not compared:
    // whatever membership their records were taken under, each of them serves.
    void _initialize_version();

    void _reconcile_sync_set();

    // Returns once DIRTY is durably recorded on the in-sync members; the
    // first write (or read-repair) of a mirrored object passes through
    // here before anything is acknowledged.
    // Heals the in-sync members a vanished writer may have left different
    // from the reference copy (case F5), one at a time.
    void _heal_maybe_start();
    rawstd::Task<void> _heal_finish(uint64_t generation);

    rawstd::Task<void> _with_dirty();
    rawstd::Task<void> _run_dirty_barrier();

    // Excludes members from the mirror set (docs/mirroring.md, case F1/F6)
    // and returns once every exclusion pending for the chunk is recorded.
    rawstd::Task<void> _degrade(std::vector<size_t> idxs);

    // Called with the transition lock held: records `state` on every
    // in-sync member, with a new epoch and sync_id when `bump` (a
    // membership change: every LEAVING member and every exclusion still
    // unrecorded go with it). Members that fail the update are excluded.
    // Throws EIO with no in-sync member left, or once fewer than a write
    // quorum survive (`joining` counts a member about to rejoin), freezing
    // writes.
    rawstd::Task<void>
    _record(bool bump, size_t joining, bool* joined = nullptr);

    // Mirrored write fan-out shared by pwrite()/pwritev()/discard()/
    // write_zeroes()/flush(): `issue` is co_await-ed against every
    // in-sync member concurrently; the result is acknowledged only after it
    // completed on every one of them, or after the failed ones were
    // durably excluded (_degrade()) and it completed on all survivors.
    // `offset`/`size` (0/0 for flush(), which has no chunk semantics)
    // drive the online-resync interaction below: a write overlapping the
    // chunk the sweeper is copying right now parks until the copy
    // completes (the copy would otherwise overwrite the fresher client
    // data), and one that reaches the SYNCING member's chunk clears its
    // needs-copy bit.
    struct FanOutWriteState;
    rawstd::Task<size_t> _fan_out_write(
        uint64_t offset, size_t size,
        std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue
    );
    rawstd::Task<size_t> _fan_out_write_once(
        uint64_t offset, size_t size,
        std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue, bool& stale
    );
    rawstd::Task<void> _fan_out_write_follower_one(
        size_t idx, size_t expected_size,
        std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue,
        std::shared_ptr<FanOutWriteState> st
    );
    rawstd::Task<void> _fan_out_write_one(
        size_t idx, std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue,
        std::shared_ptr<FanOutWriteState> st
    );
    rawstd::Task<void> _fan_out_write_syncing_one(
        size_t idx, size_t expected_size,
        std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue,
        std::shared_ptr<FanOutWriteState> st
    );

    // Online resync of one member (docs/mirroring.md, online resync), run
    // for every Chunk sharing _control at once (MirrorResync): one Chunk
    // owns it, every other one duplicates its writes onto the SYNCING
    // member too.
    //
    // _resync_enter()/_resync_leave() bracket every mirrored write while a
    // resync runs: enter parks while the write overlaps the region being
    // copied, then tracks it and picks the member to duplicate onto;
    // leave untracks it and clears fully rewritten regions. A failed
    // duplicate aborts the resync, or, once the resync is committing,
    // makes leave return true: the member is then degraded like any
    // in-sync member that failed the write.
    rawstd::Task<void>
    _resync_enter(uint64_t offset, size_t size, ResyncTicket& ticket);
    bool _resync_leave(
        const ResyncTicket& ticket, uint64_t offset, size_t size, bool written,
        bool written_ok
    ) noexcept;
    // With the MirrorControl mutex held: once the resync this Chunk is attached
    // to has ended, detaches it -- marking the member unreachable if the
    // resync was aborted, so the probe brings it back.
    void _resync_follow_locked() noexcept;
    // Undoes what _fan_out_write() counted for one write in flight --
    // _writes_in_flight and its resync ticket -- however the fan-out ends.
    // Returns _resync_leave()'s answer for a tracked write.
    bool _write_settle(
        const ResyncTicket& ticket, uint64_t offset, size_t size,
        const FanOutWriteState& st
    ) noexcept;
    // Starts a resync of the first STALE, reachable member, owned by this
    // Chunk, unless one is running already; a no-op otherwise (single
    // target, no such member, empty object).
    rawstd::DetachedTask _resync_maybe_start(bool heal = false);
    // Attaches this Chunk to the running resync `generation`: the first
    // with the MirrorControl mutex held and a session to the member already
    // there, the second connecting to it first.
    void _resync_attach_locked(uint64_t generation);
    rawstd::Task<void> _resync_attach(uint64_t generation, size_t idx);
    // Every writable mirrored Chunk's watcher: attaches it to a resync
    // another Chunk starts, and follows one that ends.
    rawstd::DetachedTask _lease_watch();
    // Finds a copy another writer's vanishing left LOST while this one goes
    // on, and has it resynced like a failed one, one at a time.
    rawstd::DetachedTask _lost_watch();
    // The owner: waits for every writer to attach, sweeps, then finishes
    // (_resync_finish(): the rejoin barrier, the member's record, and the
    // commit that lets it serve reads).
    rawstd::DetachedTask _resync_run(uint64_t generation);
    // The two sides of the race a paused sweeper runs (acquire() against the
    // end of the resync `generation`). `pace_done` is set under the control's
    // mutex when the pause is over, which ends the waiting side even when its
    // cancellation comes too late to reach it.
    rawstd::Task<bool> _resync_wait_gone(uint64_t generation, bool& pace_done);
    rawstd::Task<bool>
    _resync_paced(std::shared_ptr<rawstor::RatePacer> pacer, bool& pace_done);
    rawstd::Task<void> _resync_finish(uint64_t generation);
    // Ends the resync `generation` if it is still running and not
    // committing: the member turns STALE, and every waiter on it wakes up.
    void _resync_abort(uint64_t generation, const char* reason) noexcept;
    void _resync_abort_locked(uint64_t generation, const char* reason) noexcept;

    // Launches _probe_watch() as a detached loop, for as long as the
    // object is alive (a no-op for a single-target object). _probe_watch()
    // ticks every mirror_probe_interval via _queue.timeout_multishot() and
    // calls _probe_tick() on every wakeup; _probe_tick() reconnects the
    // first STALE, unreachable member found and kicks off its resync on
    // success.
    void _probe_setup();
    rawstd::DetachedTask _probe_watch(std::weak_ptr<void> alive);
    rawstd::DetachedTask _probe_tick();

    // Called on every probe tick: brings a chunk frozen below its write
    // quorum back once its members answer again.
    rawstd::DetachedTask _recover();
    // The recovery up to which this Chunk has connected the members counted
    // in-sync that it had no Slot for.
    uint64_t _connected_recoveries = 0;
    // Connects the members counted in-sync that this Chunk has no Slot for.
    rawstd::Task<void> _connect_missing();
    // Reads member `idx`'s record through the session it has, if that one
    // still answers.
    rawstd::Task<void>
    _recover_ask(size_t idx, RawstorObjectMeta& meta, char& answered);

    // Gives `member` a freshly connected Slot. The one it had (an
    // unreachable member keeps its broken one) may still carry operations
    // another coroutine issued on it, so it is not destroyed here but
    // closed by _retire_slot(), which lets those finish first.
    void _install_slot(Member& member, std::unique_ptr<Slot> slot);
    rawstd::DetachedTask _retire_slot(std::unique_ptr<Slot> slot);

    // Read failover across in-sync members, in target-list order; a payload
    // error (EPROTO) triggers a detached read-repair of the region
    // through the dirty gate once another member served the data, a
    // transport error durably excludes the member if the object is DIRTY.
    // `issue`/`copy_to` are pread()/preadv()'s own doing -- see their own
    // call sites -- so this function itself never needs to know whether
    // it's serving a flat buffer or an iovec array.
    // Whether reading from the in-sync member `idx` may be trusted: once the
    // session to it has been replaced while the chunk is DIRTY, its copy may
    // belong to a server that restarted and lost writes it acknowledged,
    // which its LOST state tells (Slot::open()). A copy found LOST is not
    // read while another member can be, until the writers' heal excludes and
    // resyncs it.
    rawstd::Task<void> _read_trusted(size_t idx, char& trusted, int& error);
    rawstd::Task<void> _read_select(
        const std::vector<size_t>& group, std::vector<size_t>& good,
        std::vector<size_t>& suspect, std::vector<size_t>& unanswered,
        int& error
    );
    rawstd::Task<size_t> _read(
        uint64_t offset, std::function<rawstd::Task<size_t>(Slot&)> issue,
        std::function<void(std::vector<char>&, size_t)> copy_to
    );
    // _read() retried on ESTALE: a configuration change under a running
    // reader is not an error of the application. Each attempt takes one
    // epoch before it selects the replicas and hands it to `issue`; another
    // writer's configuration is taken over between attempts.
    rawstd::Task<size_t> _read_fenced(
        uint64_t offset,
        std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue,
        std::function<void(std::vector<char>&, size_t)> copy_to
    );
    rawstd::DetachedTask _read_repair(
        size_t idx, uint64_t offset, std::vector<char> data, uint64_t epoch,
        std::weak_ptr<void> alive
    );
    rawstd::DetachedTask
    _degrade_detached(std::vector<size_t> idxs, std::weak_ptr<void> alive);

    // Adapts Slot::flush() (Task<void>) to _fan_out_write()'s own
    // Task<size_t> issue signature -- a named coroutine, not a lambda one:
    // an immediately-invoked lambda coroutine would dangle its own
    // closure, which must outlive every suspension of its coroutine.
    rawstd::Task<void> _await_hold();
    rawstd::Task<size_t> _flush_one(Slot& slot, uint64_t epoch);

    // Chunk is final -- unlike Backend::Private (which every backend
    // subclass's own constructor also needs to name), only create()
    // below (Chunk's own factory, the sole place that actually builds a
    // Chunk) ever needs this, so it stays private rather than protected.
    struct Private {
        explicit Private() = default;
    };

public:
    // A chunk of an `mds` object whose members' registers name another
    // membership than the `published` one is opened on the members of that
    // membership instead, as the MDS records it; `followed` counts how many
    // times that happened already.
    //
    // Connects every reachable backend in `locations` (all mirrors of the
    // one chunk `id`/`offset` names -- bare addresses, with no identity
    // of their own: the caller already knows `id`/`offset`/`version_id`, so
    // there's nothing left for a location to carry that isn't already a
    // parameter here) into a Slot (Slot::create()), SET_OBJECT+meta()-s
    // every connected member, then builds the Chunk itself -- deciding
    // whether the result is actually trustworthy enough to serve from is
    // the constructor's own job from there: width == 1 trusts its one
    // member outright; width >= 2 runs _reconcile_sync_set() (which may
    // refuse the open -- see its own comment on why that's safe to let
    // unwind through here). Conflicting specs require a majority that agrees
    // on both spec and configuration; its spec is passed to the constructor.
    // Only once construction succeeds does it start the object's
    // own background maintenance (the reconnect probe, an online resync
    // if one is already due). `flags` is RAWSTOR_READONLY or 0
    // (<rawstor/target.h>): READONLY drops all background maintenance and
    // makes every write fail with EROFS; only READONLY together with FORCE
    // drops the quorum requirement (any one reachable member is enough).
    // `offset` is 0 for a plain, non-volume object or a volume's own chunk 0;
    // `version_id` is nil for the live version, or a version id previously
    // registered via Target::create_version() (docs/mds.md, "Versions") -- only
    // ever opened with READONLY (Target::open()'s own check). The I/O range
    // is the physical chunk size reported by its members. The member at
    // `excluded`, a location that is gone, is never connected to: it stays a
    // member, unreachable.
    // The locations of the data copies of the chunk that hold every write
    // acknowledged so far, as a read-only open of `locations` finds them: the
    // ones a version is taken on. A copy left out of the sync set or one
    // being healed is not among them. Errors as that open's own.
    static rawstd::Task<std::vector<rawstd::URI>> current_copies(
        rawio::Queue& queue, const std::vector<rawstd::URI>& locations,
        const RawstdUUID& id, uint64_t offset,
        std::optional<rawstd::URI> mds = std::nullopt,
        const RawstdUUID& published = {}
    );

    // A chunk opened with `replaces` takes the place of a superseded one: it
    // follows the members' registers, a forced open too.
    static rawstd::Task<std::unique_ptr<Chunk>> create(
        rawio::Queue& queue, const std::vector<rawstd::URI>& locations,
        const RawstdUUID& id, uint64_t offset, int flags,
        const RawstdUUID& version_id,
        std::optional<rawstd::URI> mds = std::nullopt,
        const RawstdUUID& published = {}, unsigned int followed = 0,
        std::optional<rawstd::URI> excluded = std::nullopt,
        bool replaces = false
    );

    Chunk(
        Private, rawio::Queue& queue, const RawstdUUID& id, uint64_t offset,
        bool readonly, bool force, bool version, RawstorObjectSpec spec,
        const RawstdUUID& owner, std::vector<Member> members,
        std::shared_ptr<MirrorControl> control, std::optional<rawstd::URI> mds,
        std::vector<RawstorObjectConfig> record_configs
    );
    Chunk(const Chunk&) = delete;
    Chunk(Chunk&&) = delete;
    ~Chunk();
    Chunk& operator=(const Chunk&) = delete;
    Chunk& operator=(Chunk&&) = delete;

    // The first reachable member's META spec, taken at create() time (see
    // create()'s own comment). Target::open() reads chunk_size off the
    // last chunk -- or size, for an unchunked object -- to learn the
    // object's total size without a separate wire round trip.
    inline const RawstorObjectSpec& spec() const noexcept { return _spec; }

    inline const RawstdUUID& id() const noexcept { return _id; }
    inline uint64_t offset() const noexcept { return _offset; }
    inline const std::optional<rawstd::URI>& mds() const noexcept {
        return _mds;
    }

    // The next flush() reaches the members even if nothing was written
    // through this Chunk: what it covers was written through another one. A
    // READONLY Chunk has nothing to flush.
    inline void owe_flush() noexcept { _unflushed = !_readonly; }

    // The locations of the members, in their order.
    const std::vector<rawstd::URI>& locations() const noexcept;

    // Set once the chunk's membership is no longer the one this Chunk was
    // opened on: it takes no write, and the chunk is to be opened anew.
    // Opens the live chunk anew, to replace this superseded one, with the
    // access this one was opened with.
    rawstd::Task<std::unique_ptr<Chunk>> reopen() const;
    bool superseded() const noexcept;

    // Whether the member at `location` is reachable and in sync: what a
    // change of members waits for once a resync has been started onto the
    // member it added. False for a location this chunk has no member at.
    bool member_in_sync(const rawstd::URI& location) const noexcept;

    bool member_reachable(const rawstd::URI& location) const noexcept;

    // How many resyncs of the chunk have been given up in this process; only
    // the difference between two calls means anything.
    unsigned int resync_failures() const noexcept;

    rawstd::Task<size_t> pread(void* buf, size_t size, uint64_t offset);

    rawstd::Task<size_t>
    preadv(iovec* iov, unsigned int niov, size_t size, uint64_t offset);

    rawstd::Task<size_t>
    pwrite(const void* buf, size_t size, uint64_t offset, bool sync);
    rawstd::Task<size_t> discard(size_t size, uint64_t offset);
    rawstd::Task<size_t>
    write_zeroes(size_t size, uint64_t offset, bool unmap, bool sync);
    rawstd::Task<size_t> pwritev(
        const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
        bool sync
    );

    // Waits for every pwrite()/pwritev() issued before this call to
    // complete (see _writes above), then flushes every in-sync
    // member -- without the wait, a flush() racing an in-flight write
    // could report success before that write's data is actually durable.
    rawstd::Task<void> flush();

    // The application's bytes in the chunk's configuration register
    // (RawstorObjectConfig::user_data, RAWSTOR_OBJECT_USER_DATA_SIZE long)
    // and the epoch they were decided at. Both go through the register: the
    // answer is the value a majority of the members decided, so another
    // writer's latest change is seen. EROFS for a read-only open.
    //
    // user_data_cas() sets `desired` if the register holds `expected` and
    // returns true -- also when it holds `desired` already; otherwise nothing
    // changes and it returns false. Either way `current` receives the value
    // the register holds after the call. Setting a value other than the one
    // held moves the epoch. A true return makes this process the holder of
    // `desired`: once the register holds another value, every write of this
    // process fails with ESTALE until it holds one again.
    rawstd::Task<void> user_data(uint8_t* data, uint64_t* epoch);
    rawstd::Task<bool> user_data_cas(
        const uint8_t* expected, const uint8_t* desired, uint8_t* current,
        uint64_t* epoch
    );

    // The same change in steps, for one decided over the chunks of an object:
    // the caller takes the lock of every chunk (user_data_lock(), the chunks
    // in ascending order), prepares them all, derives the value to set from
    // what the first chunk holds, accepts it on all of them, and releases the
    // locks (user_data_unlock(), always, once per user_data_lock()). The
    // accept goes under the ballots of the prepare, so a proposer that
    // prepares the register in between makes it refuse (false) and nothing is
    // decided on it: the caller starts over from user_data_prepare().
    // user_data_prepare() answers with the value the register held, which is
    // decided only once user_data_accept() returns true: with `desired` null
    // that value is confirmed as it is, and otherwise `desired` is set and
    // this process holds it, as after user_data_cas().
    rawstd::Task<void> user_data_lock();
    rawstd::Task<void> user_data_prepare(uint8_t* current);
    rawstd::Task<bool>
    user_data_accept(const uint8_t* desired, uint8_t* current, uint64_t* epoch);
    rawstd::Task<void> user_data_unlock();

    // Whether this process set `value` on the chunks of this object at all of
    // `offsets` and has not found it replaced since: what a confirmation of
    // `value` relies on.
    bool user_data_held(
        const uint8_t* value, const std::vector<uint64_t>& offsets
    ) const;
    // A swap over all chunks of an object is about to set `desired`
    // (user_data_begin()), has set it on all of them (user_data_commit(), with
    // the offset of each and the epoch it took it at), and is over
    // (user_data_end(), once for each begin). All three are the object's, asked
    // of any one of its chunks; `replaced` tells that it gave up having
    // possibly set the value on some.
    void user_data_begin(const uint8_t* desired);
    void user_data_commit(
        const std::vector<std::pair<uint64_t, uint64_t>>& at,
        const uint8_t* desired
    );
    void user_data_end(const uint8_t* desired, bool replaced);

    // flush()es (see above); for a mirrored object that is DIRTY, also
    // durably marks the in-sync members CLEAN with the current epoch/sync_id
    // before co_awaiting every Slot's close() concurrently -- a
    // clean close, so the next open() doesn't pay for a spurious dirty
    // gate. Clears _members so ~Chunk() (which still runs once the
    // caller deletes this Chunk after the returned Task completes) has
    // nothing left to close -- the async counterpart to ~Chunk()'s own
    // run()-pumped connection cleanup.
    // A replacement takes responsibility for flushing prior writes.
    rawstd::Task<void> close(bool clean = true, bool replaced = false);

    // For tests/ to verify flush()'s wait for in-flight writes (see
    // _writes above) without depending on real
    // storage-completion timing.
    inline unsigned int writes_in_flight() const noexcept {
        return _writes.pending();
    }
};

} // namespace rawstor

#endif // RAWSTOR_CHUNK_HPP
