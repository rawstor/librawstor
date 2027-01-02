#include "chunk.hpp"
#include <rawstor/object.h>

#include "backend.hpp"
#include "config.h"
#include "file_backend.hpp"
#include "location.hpp"
#include "mds_backend.hpp"
#include "opts.h"
#include "ost_backend.hpp"
#include "rate_pacer.hpp"
#include "slot.hpp"
#include "target.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/stream.hpp>

#include <rawstd/caspaxos.hpp>
#include <rawstd/fsm.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/zero.h>

#include <rawthread/condition.hpp>
#include <rawthread/lock.hpp>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <exception>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>

#include <fcntl.h>
#include <poll.h>
#include <unistd.h>

#include <cerrno>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include <unordered_map>

namespace {

// An optional witness occupies the last location beyond the data width.
bool has_witness(const RawstorObjectSpec& spec, size_t members) noexcept {
    return members == spec.width + 1;
}

bool same_set(
    const RawstorObjectVoterSet& a, const RawstorObjectVoterSet& b
) noexcept {
    return memcmp(a.revision, b.revision, sizeof(a.revision)) == 0 &&
           a.data == b.data && a.witnesses == b.witnesses;
}

/*
 * The members whose answers count towards a decision of a chunk, by the voter
 * sets of the membership its register records: a majority of the voters of
 * `source` and, in a joint change, of `target` as well. A set's size is the
 * quorum denominator and includes the voters this writer cannot reach, so the
 * members it does not know to vote never count. A plain target has no sets:
 * every member votes.
 */
class Voters {
private:
    std::vector<bool> _source;
    std::vector<bool> _target;
    size_t _source_size;
    size_t _target_size;
    // The sets these are the voters of; empty for a plain target.
    RawstorObjectVoterSet _source_set{};
    RawstorObjectVoterSet _target_set{};

    static bool majority(
        const std::vector<bool>& voters, size_t size,
        const std::vector<bool>& present
    ) noexcept {
        size_t count = 0;
        for (size_t i = 0; i < voters.size() && i < present.size(); ++i) {
            count += voters[i] && present[i];
        }
        return count * 2 > size;
    }

public:
    explicit Voters(size_t members) :
        _source(members, true),
        _target(),
        _source_size(members),
        _target_size(0) {}

    // `target_size` is 0 unless the change is joint.
    Voters(
        std::vector<bool> source, size_t source_size, std::vector<bool> target,
        size_t target_size, const RawstorObjectVoterSet& source_set,
        const RawstorObjectVoterSet& target_set
    ) :
        _source(std::move(source)),
        _target(std::move(target)),
        _source_size(source_size),
        _target_size(target_size),
        _source_set(source_set),
        _target_set(target_set) {
        _source_set.member = 0;
        _target_set.member = 0;
    }

    // Whether the member at `index` voted in the source (target) set `set`,
    // as far as is known: false for another set. A member belongs to a named
    // set or not for good, so what was learned of it stays.
    bool source_voter(const RawstorObjectVoterSet& set, size_t index) const {
        return same_set(_source_set, set) && index < _source.size() &&
               _source[index];
    }
    bool target_voter(const RawstorObjectVoterSet& set, size_t index) const {
        return same_set(_target_set, set) && index < _target.size() &&
               _target[index];
    }

    // These voters, and the ones `earlier` knew of the same sets.
    Voters merged(const Voters& earlier) const {
        Voters ret = *this;
        if (same_set(_source_set, earlier._source_set) &&
            _source.size() == earlier._source.size()) {
            for (size_t i = 0; i < _source.size(); ++i) {
                ret._source[i] = _source[i] || earlier._source[i];
            }
        }
        if (same_set(_target_set, earlier._target_set) &&
            _target.size() == earlier._target.size()) {
            for (size_t i = 0; i < _target.size(); ++i) {
                ret._target[i] = _target[i] || earlier._target[i];
            }
        }
        return ret;
    }

    // Whether the member at `index` counts towards a decision.
    bool votes(size_t index) const noexcept {
        return (index < _source.size() && _source[index]) ||
               (index < _target.size() && _target[index]);
    }

    // Whether the members marked in `present`, by position, decide.
    bool decided(const std::vector<bool>& present) const noexcept {
        return majority(_source, _source_size, present) &&
               (_target_size == 0 || majority(_target, _target_size, present));
    }
};

// The voters of the membership `config` names, among `members` positions:
// `own(i)` is the record of the member at i, null when it is not known. A
// member votes when its own record names the same set and says it belongs.
template <typename Own>
Voters voters_of(size_t members, const RawstorObjectConfig& config, Own own) {
    if (rawstor_object_uuid_nil(config.revision)) {
        return Voters(members);
    }
    const bool joint = config.phase == RAWSTOR_OBJECT_PHASE_JOINT;
    std::vector<bool> source(members, false);
    std::vector<bool> target(members, false);
    for (size_t i = 0; i < members; ++i) {
        const RawstorObjectConfig* c = own(i);
        if (!c) {
            continue;
        }
        source[i] = c->source.member == 1 && same_set(c->source, config.source);
        target[i] = joint && c->target.member == 1 &&
                    same_set(c->target, config.target);
    }
    return Voters(
        std::move(source),
        static_cast<size_t>(config.source.data) + config.source.witnesses,
        std::move(target),
        joint
            ? static_cast<size_t>(config.target.data) + config.target.witnesses
            : 0,
        config.source, config.target
    );
}

// Whether two copies have the shape of one chunk. The width a copy of a
// `managed` chunk records is what it was allocated under: the width of the
// chunk is what its membership says.
bool same_spec(
    const RawstorObjectSpec& a, const RawstorObjectSpec& b, bool managed
) noexcept {
    return a.size == b.size && (managed || a.width == b.width) &&
           a.chunk_size == b.chunk_size;
}

bool member_has_config(
    const RawstorObjectConfig& member, const RawstorObjectConfig& config
) noexcept {
    return member.epoch == config.epoch &&
           member.resync_owner == config.resync_owner &&
           memcmp(
               member.sync_history, config.sync_history,
               sizeof(config.sync_history)
           ) == 0 &&
           rawstor_object_same_membership(&member, &config, 0);
}

bool member_has_config(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return member_has_config(member.config, config);
}

// Carries the membership of `from` into `to`: a health change keeps the
// revision, the phase, the plan guards and the summary it was decided under.
void copy_membership(
    RawstorObjectConfig& to, const RawstorObjectConfig& from
) noexcept {
    memcpy(to.revision, from.revision, sizeof(to.revision));
    to.phase = from.phase;
    memcpy(to.plan_id, from.plan_id, sizeof(to.plan_id));
    to.plan_gen = from.plan_gen;
    to.source = from.source;
    to.target = from.target;
}

// Whether this writer can count quorums for the membership `config` names in
// a chunk of `members` slots: none at all (a plain target), or voter sets that
// fit the slots. A copy that is in neither set is not refused: it is never
// counted.
bool membership_supported(
    const RawstorObjectConfig& config, size_t members
) noexcept {
    if (rawstor_object_uuid_nil(config.revision)) {
        return true;
    }
    if (!rawstor_object_membership_valid(&config) ||
        static_cast<size_t>(config.source.data) + config.source.witnesses >
            members) {
        return false;
    }
    return config.phase != RAWSTOR_OBJECT_PHASE_JOINT ||
           static_cast<size_t>(config.target.data) + config.target.witnesses <=
               members;
}

bool member_matches_config(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return member_has_config(member, config) &&
           (member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC ||
            member.config.role == RAWSTOR_OBJECT_MEMBER_HEALING ||
            (member.config.epoch == 0 &&
             member.config.role == RAWSTOR_OBJECT_MEMBER_UNKNOWN));
}

// A member in-sync under an earlier configuration of the same sync set: it
// missed the later one, which changed roles but not the set. A member is
// excluded with a new sync_id before any write is acknowledged without it,
// so this one holds every acknowledged write. A data copy keeps its own role
// only while the later configuration is known to be undecided (see
// undecided_config()): a decided one may exclude it. A witness holds no data
// and keeps it either way: the data copies may have decided a round it never
// got (RegisterTransport::data_first), and its vote still counts.
bool member_behind_in_sync(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return config.sync_history[0] != 0 && member.config.epoch < config.epoch &&
           memcmp(
               member.config.sync_history, config.sync_history,
               sizeof(config.sync_history)
           ) == 0 &&
           member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
}

// A member whose own record names it in-sync on the sync set of `config` at an
// epoch no older than it: it took a round of that set which the value read does
// not carry. A member is excluded with a new sync_id before any write is
// acknowledged without it, so this one holds every acknowledged write.
bool member_ahead_in_sync(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return config.sync_history[0] != 0 && member.config.epoch >= config.epoch &&
           memcmp(
               member.config.sync_history, config.sync_history,
               sizeof(config.sync_history)
           ) == 0 &&
           member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
}

// A member whose own record names it in-sync on a set that starts from the one
// of `config` (`next`) or from the one `config` itself starts from (a sibling
// of it), when the value read is undecided: another writer started a set from
// the same one, and neither was decided. Its record alone does not tell that
// it was in the set they start from -- one being resynced may take its rejoin
// by itself -- so the caller asks whether it was. A set that follows `config`
// has an epoch no older than it.
bool member_on_next_set(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return config.sync_history[0] != 0 && member.config.epoch >= config.epoch &&
           memcmp(
               &member.config.sync_history[1], config.sync_history,
               (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
           ) == 0 &&
           member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
}

bool member_on_sibling_set(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return config.sync_history[1] != 0 &&
           member.config.sync_history[0] != config.sync_history[0] &&
           memcmp(
               &member.config.sync_history[1], &config.sync_history[1],
               (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
           ) == 0 &&
           member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
}

// A member whose own record names it in-sync on the set `config` starts from,
// when the value read is undecided: the set of `config` was started and no
// more copies took it. The caller asks whether this process holds the copy
// for that set.
bool member_on_previous_set(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return config.sync_history[1] != 0 &&
           member.config.sync_history[0] == config.sync_history[1] &&
           memcmp(
               &member.config.sync_history[1], &config.sync_history[2],
               (RAWSTOR_OBJECT_SYNC_HISTORY - 2) * sizeof(uint64_t)
           ) == 0 &&
           member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
}

// A copy that took `config` or the configuration just before it, in sync or
// healing on the same sync set. One that was left out earlier records an older
// epoch, though its sync id may still be the same.
bool member_of_sync_set(
    const RawstorObjectMeta& member, const RawstorObjectConfig& config
) noexcept {
    return config.sync_history[0] != 0 && member.config.epoch <= config.epoch &&
           member.config.epoch + 1 >= config.epoch &&
           memcmp(
               member.config.sync_history, config.sync_history,
               sizeof(config.sync_history)
           ) == 0 &&
           (member.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC ||
            member.config.role == RAWSTOR_OBJECT_MEMBER_HEALING);
}

// Whether the `holders` recording a configuration show it was never
// decided: even with every member not heard from, those that accepted it are no
// quorum of the voters. A writer can die after its first accept. A member out
// of reach may have taken it.
bool undecided_config(
    const Voters& voters, const std::vector<bool>& holders,
    const std::vector<bool>& heard
) noexcept {
    std::vector<bool> maybe = holders;
    for (size_t i = 0; i < maybe.size(); ++i) {
        maybe[i] = maybe[i] || !heard[i];
    }
    return !voters.decided(maybe);
}

// Matching geometry alone does not authorize a record: when shapes conflict,
// the same majority must agree on configuration and membership eligibility.
// Consistent shapes still use the ordinary generation reconciliation rules.
const RawstorObjectMeta* select_member_spec(
    const std::vector<RawstorObjectMeta>& metas,
    const std::vector<bool>& available, bool managed
) {
    const RawstorObjectMeta* first = nullptr;
    bool conflict = false;
    for (size_t i = 0; i < metas.size(); ++i) {
        if (!available[i]) {
            continue;
        }
        if (!first) {
            first = &metas[i];
        }
        conflict |= !same_spec(first->spec, metas[i].spec, managed);
    }
    for (size_t i = 0; i < metas.size(); ++i) {
        if (!available[i]) {
            continue;
        }
        std::vector<bool> votes(metas.size(), false);
        for (size_t j = 0; j < metas.size(); ++j) {
            votes[j] = available[j] &&
                       same_spec(metas[j].spec, metas[i].spec, managed) &&
                       member_matches_config(metas[j], metas[i].config);
        }
        const Voters voters =
            voters_of(metas.size(), metas[i].config, [&](size_t j) {
                return available[j] ? &metas[j].config : nullptr;
            });
        if (voters.decided(votes)) {
            return &metas[i];
        }
    }
    if (!conflict) {
        return first;
    }
    RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
}

void validate_not_empty(const std::vector<rawstd::URI>& uris) {
    if (!uris.empty()) {
        return;
    }

    rawstd_error("Empty uri list\n");
    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
}

void validate_different_uris(const std::vector<rawstd::URI>& uris) {
    if (uris.empty()) {
        return;
    }

    std::set<rawstd::URI> seen;
    for (const auto& uri : uris) {
        if (seen.find(uri) != seen.end()) {
            rawstd_error("Different uris expected\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        seen.insert(uri);
    }
}

// Member positions on the wire use one byte, limiting the chunk to
// RAWSTOR_OBJECT_MAX_WIDTH members.
void validate_width(const std::vector<rawstd::URI>& uris) {
    if (uris.size() <= RAWSTOR_OBJECT_MAX_WIDTH) {
        return;
    }

    rawstd_error(
        "Too many uris: %zu, at most %d\n", uris.size(),
        RAWSTOR_OBJECT_MAX_WIDTH
    );
    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
}

// What an open takes from a membership record of the MDS, slot by slot.
std::vector<rawstd::URI>
member_locations(const rawstor::mds::WireChunkMembership& record) {
    std::vector<rawstd::URI> ret;
    ret.reserve(record.slots.size());
    for (const rawstor::mds::WireSlot& slot : record.slots) {
        ret.push_back(rawstor::mds::slot_location(slot));
    }
    return ret;
}

size_t data_slots(const rawstor::mds::WireChunkMembership& record) {
    return std::count_if(
        record.slots.begin(), record.slots.end(),
        [](const rawstor::mds::WireSlot& slot) {
            return slot.member_role != RAWSTOR_MEMBER_WITNESS;
        }
    );
}

// Set for a member that only the previous voters of a joint membership hold:
// it answers the register and takes no data.
std::vector<bool>
leaving_slots(const rawstor::mds::WireChunkMembership& record) {
    std::vector<bool> ret;
    ret.reserve(record.slots.size());
    for (const rawstor::mds::WireSlot& slot : record.slots) {
        ret.push_back(
            record.membership.phase == RAWSTOR_OBJECT_PHASE_JOINT &&
            slot.prev_voter && !slot.voter
        );
    }
    return ret;
}

// The config each member of a settled record holds: the voters, and whether
// that member is one.
std::vector<RawstorObjectConfig>
settled_configs(const rawstor::mds::WireChunkMembership& record) {
    RawstorObjectConfig config{};
    memcpy(
        config.revision, &record.membership.revision, sizeof(config.revision)
    );
    config.phase = record.membership.phase;
    memcpy(config.plan_id, &record.membership.plan_id, sizeof(config.plan_id));
    memcpy(
        config.source.revision, config.revision, sizeof(config.source.revision)
    );
    for (const rawstor::mds::WireSlot& slot : record.slots) {
        if (slot.voter) {
            if (slot.member_role == RAWSTOR_MEMBER_WITNESS) {
                ++config.source.witnesses;
            } else {
                ++config.source.data;
            }
        }
    }
    std::vector<RawstorObjectConfig> ret(record.slots.size(), config);
    for (size_t i = 0; i < ret.size(); ++i) {
        ret[i].source.member = record.slots[i].voter ? 1 : 0;
    }
    return ret;
}

bool same_uris(
    const std::vector<rawstd::URI>& a, const std::vector<rawstd::URI>& b
) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].canonical() != b[i].canonical()) {
            return false;
        }
    }
    return true;
}

// A nonzero random sync-set id; zero is reserved for legacy copies.
uint64_t random_sync_id() {
    static thread_local std::mt19937_64 rng{std::random_device{}()};
    // [1, max]: never zero, matching getrandom()'s own retry-until-nonzero
    // this replaces -- see slot.cpp's backoff_delay_ms() for the same
    // std::random_device-seeded std::mt19937 pattern, used there for retry
    // jitter.
    std::uniform_int_distribution<uint64_t> dist(
        1, std::numeric_limits<uint64_t>::max()
    );
    return dist(rng);
}

// Whether `sync_id` is an ancestor of the config's current sync set.
bool in_history(const RawstorObjectConfig& config, uint64_t sync_id) {
    for (size_t i = 1; i < RAWSTOR_OBJECT_SYNC_HISTORY; ++i) {
        if (config.sync_history[i] == sync_id) {
            return true;
        }
    }
    return false;
}

// Starts a new sync set: its fresh id becomes entry 0 and the former ones age
// by one place, the oldest falling off.
void begin_sync_set(RawstorObjectConfig& config) {
    memmove(
        &config.sync_history[1], &config.sync_history[0],
        (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
    );
    config.sync_history[0] = random_sync_id();
}

// Online resync copy granularity (docs/mirroring.md).
const size_t RESYNC_CHUNK = 1ull << 20;

// Synchronously pumps `t` to completion by driving `q` -- used by
// ~Chunk() to co_await each Slot's close() from a plain (non-
// coroutine) destructor. Deliberately a local duplicate of slot.cpp/
// target.cpp/location.cpp's own `run()`, rather than a shared dependency,
// since it's four lines and chunk.cpp has no other reason to know about
// those files' internals.
template <typename T>
T run(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    return t.get();
}

// Closes a Slot nobody waits for: what ~Chunk() does from a completion.
rawstd::DetachedTask close_detached(std::unique_ptr<rawstor::Slot> slot) {
    try {
        co_await slot->close();
    } catch (const std::exception& e) {
        rawstd_error("Chunk::~Chunk(): %s\n", e.what());
    }
}

} // namespace

namespace rawstor {

// A client's complete membership plan. Each member receives its own role.
class MirrorConfig final {
public:
    RawstorObjectConfig config{};
    std::vector<RawstorObjectMemberRole> roles;
};

// Shared resync bookkeeping. MirrorControl's mutex guards every operation.
class MirrorResync final {
public:
    enum class Sweep { BUSY, COPY, DONE };
    enum class WriteResult { OK, ABORT, DEGRADE };

private:
    // The sweep starts only after every writer attaches and its earlier
    // writes settle. Once committing, a failed duplicate causes exclusion
    // after the rejoin instead of aborting the resync.
    enum class Phase { JOINING, SWEEP, COMMITTING };
    static constexpr auto _phase_transitions = rawstd::fsm_transitions<Phase>({
        {Phase::JOINING, Phase::SWEEP},
        {Phase::SWEEP, Phase::COMMITTING},
    });
    const uint64_t _generation;
    const Chunk* const _owner;
    const size_t _member;
    const uint64_t _size;
    const size_t _chunk;
    std::vector<bool> _bits;
    size_t _remaining;
    size_t _cursor = 0;
    ssize_t _copying = -1;
    std::unordered_map<size_t, size_t> _inflight;
    std::set<const Chunk*> _attached;
    std::set<const Chunk*> _pending;
    rawstd::Fsm<Phase> _phase{Phase::JOINING, _phase_transitions};
    bool _announced = false;
    // A heal whose completion is being recorded. close() waits for it rather
    // than ending it: the record may reach the members before this Chunk
    // learns of it, and a departure with the heal unfinished leaves them
    // LOST. Whatever else ends a resync ends it still.
    bool _finishing = false;
    // A heal copies onto a member that stays in the set and takes every
    // write as usual; it is never SYNCING and its abort excludes nobody.
    const bool _heal;

    void _copied(size_t region) noexcept {
        if (_bits[region]) {
            _bits[region] = false;
            --_remaining;
        }
    }

public:
    MirrorResync(
        uint64_t generation, const Chunk* owner, size_t member, uint64_t size,
        size_t chunk, bool heal = false
    ) :
        _generation(generation),
        _owner(owner),
        _member(member),
        _size(size),
        _chunk(chunk),
        _bits((size + chunk - 1) / chunk, true),
        _remaining(_bits.size()),
        _heal(heal) {}

    uint64_t generation() const noexcept { return _generation; }
    size_t member() const noexcept { return _member; }
    bool owned_by(const Chunk* chunk) const noexcept { return _owner == chunk; }
    bool announced() const noexcept { return _announced; }
    bool heal() const noexcept { return _heal; }
    // Regions of region_size() bytes still to copy.
    size_t remaining() const noexcept { return _remaining; }
    size_t region_size() const noexcept { return _chunk; }
    bool committing() const noexcept { return _phase.is(Phase::COMMITTING); }
    bool finishing() const noexcept { return _finishing; }
    bool attached(const Chunk* chunk) const noexcept {
        return _attached.count(chunk) != 0;
    }

    void announce() noexcept { _announced = true; }
    void begin_finish() noexcept {
        assert(_heal);
        _finishing = true;
    }
    void attach(const Chunk* chunk, bool writes_pending) {
        _attached.insert(chunk);
        if (writes_pending) {
            _pending.insert(chunk);
        }
    }
    void detach(const Chunk* chunk) noexcept {
        _attached.erase(chunk);
        _pending.erase(chunk);
    }
    void settle_before_attach(const Chunk* chunk) noexcept {
        _pending.erase(chunk);
    }

    bool begin_sweep(const std::set<const Chunk*>& chunks) {
        for (const Chunk* chunk : chunks) {
            if (!attached(chunk)) {
                return false;
            }
        }
        if (!_pending.empty()) {
            return false;
        }
        _phase.set(Phase::SWEEP);
        return true;
    }

    bool enter_write(uint64_t offset, size_t size) {
        if (size > 0 && _copying >= 0) {
            uint64_t lo = static_cast<uint64_t>(_copying) * _chunk;
            if (offset < lo + _chunk && offset + size > lo) {
                return false;
            }
        }
        if (size > 0) {
            size_t first = offset / _chunk;
            size_t last = (offset + size - 1) / _chunk;
            for (size_t k = first; k <= last; ++k) {
                ++_inflight[k];
            }
        }
        return true;
    }

    WriteResult finish_write(
        uint64_t offset, size_t size, bool written, bool written_ok
    ) noexcept {
        if (size > 0) {
            size_t first = offset / _chunk;
            size_t last = (offset + size - 1) / _chunk;
            for (size_t k = first; k <= last; ++k) {
                auto it = _inflight.find(k);
                if (it != _inflight.end() && --it->second == 0) {
                    _inflight.erase(it);
                }
            }
            if (written && written_ok) {
                for (size_t k = first; k <= last && k < _bits.size(); ++k) {
                    uint64_t lo = static_cast<uint64_t>(k) * _chunk;
                    uint64_t hi = std::min<uint64_t>(lo + _chunk, _size);
                    if (offset <= lo && offset + size >= hi) {
                        _copied(k);
                    }
                }
            }
        }
        if (written && !written_ok) {
            return committing() ? WriteResult::DEGRADE : WriteResult::ABORT;
        }
        return WriteResult::OK;
    }

    Sweep claim_region(size_t& region) noexcept {
        assert(_phase.is(Phase::SWEEP) && _copying < 0);
        if (_remaining == 0) {
            return Sweep::DONE;
        }
        for (size_t scan = 0; scan < _bits.size(); ++scan) {
            size_t k = (_cursor + scan) % _bits.size();
            if (_bits[k] && _inflight.count(k) == 0) {
                _copying = static_cast<ssize_t>(k);
                region = k;
                return Sweep::COPY;
            }
        }
        return Sweep::BUSY;
    }
    void cancel_copy() noexcept { _copying = -1; }
    void complete_copy(size_t region) noexcept {
        assert(_copying == static_cast<ssize_t>(region));
        _copied(region);
        _cursor = region + 1 < _bits.size() ? region + 1 : 0;
        cancel_copy();
    }
    void begin_commit() {
        assert(_phase.is(Phase::SWEEP) && _remaining == 0);
        _phase.set(Phase::COMMITTING);
    }
};

} // namespace rawstor

namespace {

// The bytes the copies close() is waiting for have left to send under the
// resync rate, over the process, as the rate is.
class ResyncBudget final {
private:
    static std::mutex _mutex;
    static uint64_t _taken;
    uint64_t _bytes = 0;

    void _release_locked() noexcept {
        _taken -= _bytes;
        _bytes = 0;
    }

public:
    ResyncBudget() = default;
    ResyncBudget(const ResyncBudget&) = delete;
    ResyncBudget& operator=(const ResyncBudget&) = delete;
    ~ResyncBudget() {
        std::lock_guard<std::mutex> lock(_mutex);
        _release_locked();
    }

    // Takes `regions` to copy, if they can be sent along with what is taken
    // already: `room` is what the rate sends in the time left. The first
    // region goes at once, every other one is paid for.
    bool take(size_t regions, size_t region_size, double room) noexcept {
        std::lock_guard<std::mutex> lock(_mutex);
        _release_locked();
        const uint64_t bytes = static_cast<uint64_t>(regions) * region_size;
        const uint64_t all = _taken + bytes;
        if (all > region_size &&
            static_cast<double>(all - region_size) > room) {
            return false;
        }
        _bytes = bytes;
        _taken = all;
        return true;
    }

    // Gives back what has been copied since: `regions` are still to copy.
    void shrink(size_t regions, size_t region_size) noexcept {
        std::lock_guard<std::mutex> lock(_mutex);
        const uint64_t bytes = static_cast<uint64_t>(regions) * region_size;
        if (bytes < _bytes) {
            _taken -= _bytes - bytes;
            _bytes = bytes;
        }
    }
};

std::mutex ResyncBudget::_mutex;
uint64_t ResyncBudget::_taken = 0;

} // namespace

namespace {

// The transitions of a member's rawstor::MemberState (docs/mirroring.md, the
// member state diagram).
constexpr auto member_transitions =
    rawstd::fsm_transitions<rawstor::MemberState>({
        {rawstor::MemberState::IN_SYNC, rawstor::MemberState::LEAVING},
        {rawstor::MemberState::LEAVING, rawstor::MemberState::LEAVING},
        {rawstor::MemberState::LEAVING, rawstor::MemberState::STALE},
        {rawstor::MemberState::STALE, rawstor::MemberState::SYNCING},
        {rawstor::MemberState::SYNCING, rawstor::MemberState::LEAVING},
        {rawstor::MemberState::SYNCING, rawstor::MemberState::STALE},
        {rawstor::MemberState::SYNCING, rawstor::MemberState::IN_SYNC},
    });

} // namespace

namespace rawstor {

// Shared configuration and resync lifecycle. Atomic queries serve the I/O
// path; operations ending in _locked require mutex() to be held. Metadata
// transitions additionally hold the asynchronous transition lock.
class MirrorControl final {
private:
    std::mutex _mutex;
    rawthread::Lock _transition;
    const std::vector<rawstd::URI> _locations;
    size_t _users = 0;
    std::set<const Chunk*> _chunks;
    bool _valid = false;
    std::atomic<bool> _dirty{false};
    std::atomic<bool> _frozen{false};
    // How many times the members were compared anew after a lost quorum: a
    // write in flight across one is not acknowledged.
    std::atomic<uint64_t> _recoveries{0};
    std::atomic<bool> _superseded{false};
    std::vector<std::unique_ptr<rawstd::Fsm<MemberState>>> _states;
    uint64_t _size = 0;
    MirrorConfig _configuration{};
    size_t _unrecorded_stale = 0;
    // Members whose copy a vanished writer may have left different from
    // the reference copy: healed from it, in the set all along. Reads are
    // served from the reference first until they are.
    std::vector<bool> _unhealed;
    std::atomic<size_t> _reference{static_cast<size_t>(-1)};
    // Members a joint membership is taking out of the chunk.
    std::vector<bool> _leaving;
    std::unique_ptr<MirrorResync> _resync;
    uint64_t _resync_generation = 0;
    uint64_t _resync_committed = 0;
    std::atomic<uint64_t> _resync_seq{0};
    std::atomic<unsigned int> _resync_failures{0};
    rawthread::Condition _resync_waiters;
    rawthread::Condition _watch_waiters;
    // The chunk's configuration register: every transition of a Chunk of
    // this process is a change through it, one at a time under the
    // transition lock.
    const uint64_t _proposer_id;
    rawstd::caspaxos::Proposer<MirrorConfig> _proposer;
    // The voters of the membership the chunk is at, read without the control
    // mutex by the write path.
    mutable std::mutex _voters_mutex;
    std::shared_ptr<const Voters> _voters;
    void _fill_roles(MirrorConfig& configuration) const {
        configuration.roles.resize(_states.size());
        for (size_t i = 0; i < _states.size(); ++i) {
            switch (state(i)) {
            case MemberState::IN_SYNC:
                configuration.roles[i] =
                    _configuration.roles[i] == RAWSTOR_OBJECT_MEMBER_HEALING
                        ? RAWSTOR_OBJECT_MEMBER_HEALING
                        : RAWSTOR_OBJECT_MEMBER_IN_SYNC;
                break;
            case MemberState::SYNCING:
                configuration.roles[i] = RAWSTOR_OBJECT_MEMBER_SYNCING;
                break;
            case MemberState::LEAVING:
            case MemberState::STALE:
                configuration.roles[i] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
                break;
            }
        }
    }
    bool _below_quorum() const {
        std::vector<bool> survivors(_states.size(), false);
        for (size_t i = 0; i < _states.size(); ++i) {
            survivors[i] = state(i) == MemberState::IN_SYNC || _leaving[i];
        }
        return !voters()->decided(survivors);
    }
    void _resync_changed() noexcept {
        _resync_seq.fetch_add(1, std::memory_order_acq_rel);
        wake_resync();
        wake_watchers();
    }

public:
    explicit MirrorControl(const std::vector<rawstd::URI>& locations) :
        _locations(locations),
        _unhealed(locations.size(), false),
        _leaving(locations.size(), false),
        _proposer_id(random_sync_id()),
        _proposer(_proposer_id, locations.size()),
        _voters(std::make_shared<const Voters>(locations.size())) {
        _proposer.set_quorum([this](const std::vector<bool>& acked) {
            return voters()->decided(acked);
        });
        for (size_t i = 0; i < locations.size(); ++i) {
            _states.push_back(
                std::make_unique<rawstd::Fsm<MemberState>>(
                    MemberState::STALE, member_transitions
                )
            );
        }
    }

    std::mutex& mutex() noexcept { return _mutex; }
    std::shared_ptr<const Voters> voters() const {
        std::lock_guard<std::mutex> guard(_voters_mutex);
        return _voters;
    }
    void set_voters(const Voters& voters) {
        std::lock_guard<std::mutex> guard(_voters_mutex);
        _voters = std::make_shared<const Voters>(voters.merged(*_voters));
    }
    // Takes the voters from the members' records again, for the membership
    // the chunk is at. The membership is read and the voters published with
    // the mutex held, as an adoption does, so a refresh cannot put an older
    // membership back over a newer one.
    template <class Own>
    void refresh_voters(size_t members, Own own) {
        std::lock_guard<std::mutex> guard(_mutex);
        set_voters(voters_of(members, _configuration.config, [&](size_t i) {
            return own(i, _configuration.config);
        }));
    }
    rawstd::caspaxos::Proposer<MirrorConfig>& proposer() noexcept {
        return _proposer;
    }
    void set_leaving_locked(const std::vector<bool>& leaving) {
        _leaving = leaving;
    }
    bool leaving_locked(size_t member) const noexcept {
        return _leaving[member];
    }
    bool leaving(size_t member) {
        std::lock_guard<std::mutex> guard(_mutex);
        return _leaving[member];
    }
    // Whether this process holds `member` for in-sync on the sync set
    // `sync_id`.
    bool in_set(size_t member, uint64_t sync_id) {
        std::lock_guard<std::mutex> lock(_mutex);
        return state(member) == MemberState::IN_SYNC &&
               _configuration.config.sync_history[0] == sync_id;
    }
    bool healing_locked(size_t member) const noexcept {
        return _configuration.roles[member] == RAWSTOR_OBJECT_MEMBER_HEALING;
    }
    // A quorum vote does not make an unhealed copy ready for a membership
    // change.
    bool member_in_sync_locked(size_t member) const noexcept {
        return state(member) == MemberState::IN_SYNC && !_unhealed[member] &&
               !healing_locked(member);
    }
    bool healing(size_t member) {
        std::lock_guard<std::mutex> guard(_mutex);
        return healing_locked(member);
    }
    uint64_t proposer_id() const noexcept { return _proposer_id; }
    // What `resync_owner` names while a resync or a heal runs: this writer
    // (the high 48 bits) and the run (the low 16, the number of the resync
    // started last). A member that records a configuration naming it
    // syncing under another owner than before is at the start of a new
    // run, whoever ran the one before.
    static constexpr uint64_t owner_run_mask = 0xffff;
    uint64_t resync_owner_locked() const noexcept {
        return (_proposer_id & ~owner_run_mask) |
               (_resync_generation & owner_run_mask);
    }
    // Whether `owner` names a run of this writer.
    bool owns(uint64_t owner) const noexcept {
        return owner != 0 &&
               (owner & ~owner_run_mask) == (_proposer_id & ~owner_run_mask);
    }
    rawstd::Task<void> lock_transition(rawio::Queue& queue) {
        co_await _transition.lock(queue);
    }
    void unlock_transition() noexcept { _transition.unlock(); }
    template <typename Predicate>
    auto wait_resync(rawio::Queue& queue, Predicate&& predicate) {
        return _resync_waiters.wait(
            queue, _mutex, std::forward<Predicate>(predicate)
        );
    }
    template <typename Predicate>
    auto wait_watch(rawio::Queue& queue, Predicate&& predicate) {
        return _watch_waiters.wait(
            queue, _mutex, std::forward<Predicate>(predicate)
        );
    }
    void wake_resync() noexcept { _resync_waiters.notify_all(); }
    void wake_watchers() noexcept { _watch_waiters.notify_all(); }

    const std::vector<rawstd::URI>& locations() const noexcept {
        return _locations;
    }
    void retain() {
        std::lock_guard<std::mutex> lock(_mutex);
        ++_users;
    }
    void release() noexcept {
        std::lock_guard<std::mutex> lock(_mutex);
        if (--_users == 0) {
            _valid = false;
        }
    }
    bool initialized() const noexcept { return _valid; }
    bool dirty() const noexcept {
        return _dirty.load(std::memory_order_acquire);
    }
    bool frozen() const noexcept {
        return _frozen.load(std::memory_order_acquire) || superseded();
    }
    // Set for good once the register holds a membership these Chunks were not
    // opened on: they take no write from then on, and the chunk is opened
    // anew, with a control of its own.
    void set_superseded() noexcept {
        _superseded.store(true, std::memory_order_release);
    }
    bool superseded() const noexcept {
        return _superseded.load(std::memory_order_acquire);
    }
    uint64_t recoveries() const noexcept {
        return _recoveries.load(std::memory_order_acquire);
    }
    bool resyncing() {
        std::lock_guard<std::mutex> lock(_mutex);
        return _resync != nullptr;
    }
    // Called once initialize_locked() has taken the members' records anew:
    // writes stay frozen while a resync still has to restore the quorum.
    // The counter moves first: a write that sees the chunk unfrozen sees it.
    void complete_recovery_locked() noexcept {
        _recoveries.fetch_add(1, std::memory_order_acq_rel);
        _frozen.store(_below_quorum(), std::memory_order_release);
        _resync_changed();
    }
    RawstdUUID revision() {
        std::lock_guard<std::mutex> lock(_mutex);
        RawstdUUID ret;
        memcpy(&ret, _configuration.config.revision, sizeof(ret));
        return ret;
    }
    MemberState state(size_t member) const noexcept {
        return _states[member]->state();
    }
    void initialize_single(const RawstorObjectMeta& meta) {
        std::lock_guard<std::mutex> lock(_mutex);
        _states[0]->reset(MemberState::IN_SYNC);
        _size = meta.spec.size;
        _configuration.config = meta.config;
        _configuration.roles = {RAWSTOR_OBJECT_MEMBER_IN_SYNC};
        _valid = true;
        _proposer.observe({meta.promised.counter, meta.promised.proposer});
        _proposer.observe({meta.accepted.counter, meta.accepted.proposer});
    }
    void initialize_locked(
        const std::vector<MemberState>& states, uint64_t size,
        const MirrorConfig& configuration, size_t unrecorded_stale
    ) {
        _dirty.store(false);
        for (size_t i = 0; i < states.size(); ++i) {
            _states[i]->reset(states[i]);
        }
        _size = size;
        _configuration = configuration;
        _unrecorded_stale = unrecorded_stale;
        _valid = true;
    }
    void
    set_unhealed_locked(const std::vector<size_t>& members, size_t reference) {
        _unhealed.assign(_states.size(), false);
        for (size_t member : members) {
            _unhealed[member] = true;
        }
        _reference.store(
            members.empty() ? static_cast<size_t>(-1) : reference,
            std::memory_order_release
        );
    }
    // The copy the healing members are made equal to, or -1 when nothing
    // is left to heal.
    size_t reference() const noexcept {
        return _reference.load(std::memory_order_acquire);
    }
    // The first member still to heal that is in the set, or `none`.
    // Members that left the set are not healed: their rejoin copies them.
    // Nothing is healed once the reference has left the set.
    size_t next_unhealed_locked(size_t none) noexcept {
        size_t ref = reference();
        if (ref != static_cast<size_t>(-1) &&
            state(ref) != MemberState::IN_SYNC) {
            _unhealed.assign(_states.size(), false);
        }
        for (size_t i = 0; i < _unhealed.size(); ++i) {
            if (_unhealed[i] && state(i) != MemberState::IN_SYNC) {
                _unhealed[i] = false;
            }
            if (_unhealed[i]) {
                return i;
            }
        }
        _reference.store(static_cast<size_t>(-1), std::memory_order_release);
        return none;
    }
    bool unhealed() {
        std::lock_guard<std::mutex> lock(_mutex);
        return next_unhealed_locked(_unhealed.size()) != _unhealed.size();
    }
    void begin_exclusion_locked(size_t member) {
        _states[member]->set(MemberState::LEAVING);
    }
    void exclude_locked(size_t member, bool unrecorded = false) {
        _states[member]->set(MemberState::STALE);
        if (unrecorded) {
            ++_unrecorded_stale;
        }
    }
    bool needs_new_identity_locked() const noexcept {
        if (_configuration.config.sync_history[0] == 0 ||
            _unrecorded_stale > 0) {
            return true;
        }
        for (size_t i = 0; i < _states.size(); ++i) {
            if (state(i) == MemberState::LEAVING) {
                return true;
            }
        }
        return false;
    }
    bool exclusions_recorded() const noexcept { return _unrecorded_stale == 0; }
    void complete_dirty_barrier_locked() noexcept {
        _dirty.store(true, std::memory_order_release);
    }
    void freeze_locked() noexcept {
        _frozen.store(true, std::memory_order_release);
    }
    uint64_t size_locked() const noexcept { return _size; }
    uint64_t epoch() {
        std::lock_guard<std::mutex> lock(_mutex);
        return _configuration.config.epoch;
    }
    uint64_t epoch_locked() const noexcept {
        return _configuration.config.epoch;
    }
    MirrorConfig configuration_locked(
        bool bump = false, bool joining = false, bool renew = false
    ) const {
        MirrorConfig configuration{};
        _fill_roles(configuration);
        configuration.config.epoch = _configuration.config.epoch;
        memcpy(
            configuration.config.sync_history,
            _configuration.config.sync_history,
            sizeof(configuration.config.sync_history)
        );
        copy_membership(configuration.config, _configuration.config);
        if (bump) {
            ++configuration.config.epoch;
            begin_sync_set(configuration.config);
        }
        if (joining && _resync &&
            _resync->member() < configuration.roles.size()) {
            configuration.roles[_resync->member()] =
                RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        }
        // The owner is named while a resync or a heal runs, and only then.
        // A writer that runs neither keeps the one the register names for
        // as long as a member is syncing: it must not take another writer's
        // resync for its own, nor for nobody's.
        configuration.config.resync_owner = 0;
        if (!joining && _resync) {
            configuration.config.resync_owner = resync_owner_locked();
        } else if (!joining) {
            for (size_t i = 0; i < configuration.roles.size(); ++i) {
                if (configuration.roles[i] == RAWSTOR_OBJECT_MEMBER_SYNCING ||
                    configuration.roles[i] == RAWSTOR_OBJECT_MEMBER_HEALING) {
                    configuration.config.resync_owner =
                        _configuration.config.resync_owner;
                    break;
                }
            }
        }
        if (configuration.config.resync_owner != 0 &&
            configuration.config.resync_owner ==
                _configuration.config.resync_owner) {
            configuration.config.resync_renewal =
                _configuration.config.resync_renewal;
        }
        if (renew && _resync && !joining) {
            if (configuration.config.resync_renewal == UINT32_MAX) {
                RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
            }
            ++configuration.config.resync_renewal;
        }
        return configuration;
    }
    // Whether the roles in `configuration` are the ones the register last
    // decided.
    bool
    decided_roles_locked(const MirrorConfig& configuration) const noexcept {
        return configuration.roles == _configuration.roles;
    }
    void record_transition_locked(
        const MirrorConfig& configuration, const std::vector<size_t>& leaving,
        bool bump
    ) {
        for (size_t member : leaving) {
            exclude_locked(member);
        }
        if (bump) {
            _unrecorded_stale = 0;
        }
        _configuration = configuration;
    }
    void register_chunk_locked(const Chunk* chunk) { _chunks.insert(chunk); }
    void unregister_chunk_locked(const Chunk* chunk) noexcept {
        _chunks.erase(chunk);
        if (_resync && !_resync->owned_by(chunk)) {
            _resync->detach(chunk);
        }
        wake_resync();
        wake_watchers();
    }
    MirrorResync* resync_locked() noexcept { return _resync.get(); }
    uint64_t resync_sequence() const noexcept {
        return _resync_seq.load(std::memory_order_acquire);
    }
    bool resync_committed_locked(uint64_t generation) const noexcept {
        return _resync_committed == generation;
    }
    bool can_start_resync_locked() const noexcept {
        return !_resync && _size != 0;
    }
    MirrorConfig
    start_resync_locked(const Chunk* owner, size_t member, uint64_t copy_size) {
        assert(
            can_start_resync_locked() && state(member) == MemberState::STALE
        );
        _resync = std::make_unique<MirrorResync>(
            ++_resync_generation, owner, member, copy_size, RESYNC_CHUNK
        );
        // A change of roles moves the epoch: every writer learns of the
        // resync at its next write and duplicates its writes onto the
        // member. The sync set stays the one the in-sync members hold.
        MirrorConfig configuration = configuration_locked();
        ++configuration.config.epoch;
        if (member < configuration.roles.size()) {
            configuration.roles[member] = RAWSTOR_OBJECT_MEMBER_SYNCING;
        }
        return configuration;
    }
    MirrorConfig start_heal_locked(const Chunk* owner, size_t member) {
        assert(
            can_start_resync_locked() && state(member) == MemberState::IN_SYNC
        );
        _resync = std::make_unique<MirrorResync>(
            ++_resync_generation, owner, member, _size, RESYNC_CHUNK, true
        );
        MirrorConfig configuration = configuration_locked();
        ++configuration.config.epoch;
        configuration.roles[member] = RAWSTOR_OBJECT_MEMBER_HEALING;
        return configuration;
    }
    void finish_heal_locked() noexcept {
        assert(_resync && _resync->heal());
        _unhealed[_resync->member()] = false;
        _resync_committed = _resync->generation();
        _resync.reset();
        _resync_changed();
    }
    void discard_unannounced_resync_locked() noexcept {
        assert(_resync && !_resync->announced());
        _resync.reset();
        _resync_changed();
    }
    // A decided configuration the members of the set already hold: writes
    // carry its epoch from now on.
    // Takes over a configuration another writer decided: every member moves
    // to the state its role in `v` stands for. A member this process cannot
    // use (`usable` false) is not taken for in-sync; the next transition
    // excludes it. Returns the members it turned STALE.
    std::vector<size_t> adopt_decided_locked(
        const MirrorConfig& v, const std::vector<bool>& usable
    ) {
        std::vector<size_t> excluded;
        if (v.roles.size() != _states.size()) {
            if (!v.roles.empty()) {
                rawstd_warning(
                    "Mirror register names %zu members, this chunk has %zu: "
                    "its configuration is not taken over\n",
                    v.roles.size(), _states.size()
                );
            }
            return excluded;
        }
        for (size_t i = 0; i < _states.size(); ++i) {
            auto to = [&](MemberState s) {
                if (state(i) != s) {
                    _states[i]->set(s);
                }
            };
            switch (v.roles[i]) {
            case RAWSTOR_OBJECT_MEMBER_SYNCING:
                if (state(i) == MemberState::IN_SYNC) {
                    to(MemberState::LEAVING);
                }
                if (state(i) == MemberState::LEAVING) {
                    to(MemberState::STALE);
                }
                to(MemberState::SYNCING);
                break;
            case RAWSTOR_OBJECT_MEMBER_HEALING:
            case RAWSTOR_OBJECT_MEMBER_IN_SYNC:
                // A member this process is excluding stays so, whatever the
                // decision says: its writes failed here, none may be
                // acknowledged without it in the set, and the exclusion
                // dropped the session to it (`usable` is false). The next
                // transition records the exclusion.
                if (usable[i] && (state(i) == MemberState::STALE ||
                                  state(i) == MemberState::SYNCING)) {
                    if (state(i) == MemberState::STALE) {
                        to(MemberState::SYNCING);
                    }
                    to(MemberState::IN_SYNC);
                }
                break;
            default:
                if (state(i) == MemberState::IN_SYNC) {
                    to(MemberState::LEAVING);
                }
                if (state(i) == MemberState::LEAVING ||
                    state(i) == MemberState::SYNCING) {
                    to(MemberState::STALE);
                    excluded.push_back(i);
                }
                break;
            }
        }
        adopt_locked(v);
        if (v.config.resync_owner != 0 && !owns(v.config.resync_owner)) {
            _unhealed.assign(_states.size(), false);
            _reference.store(
                static_cast<size_t>(-1), std::memory_order_release
            );
        }
        if (!needs_new_identity_locked()) {
            complete_dirty_barrier_locked();
        }
        return excluded;
    }
    void adopt_locked(const MirrorConfig& configuration) {
        _configuration = configuration;
    }
    void announce_resync_locked(const MirrorConfig& configuration) {
        size_t member = _resync->member();
        _resync->announce();
        adopt_locked(configuration);
        // Already SYNCING when a decision naming it so was taken over
        // meanwhile.
        if (!_resync->heal() && state(member) != MemberState::SYNCING) {
            _states[member]->set(MemberState::SYNCING);
        }
        // The decision recorded the set the way the dirty barrier would.
        if (!needs_new_identity_locked()) {
            complete_dirty_barrier_locked();
        }
        _resync_changed();
    }
    bool begin_sweep_locked() { return _resync->begin_sweep(_chunks); }
    void begin_resync_commit_locked() { _resync->begin_commit(); }
    void finish_resync_locked(bool failed) {
        assert(_resync && _resync->committing());
        size_t member = _resync->member();
        if (failed) {
            ++_resync_failures;
            begin_exclusion_locked(member);
        } else {
            _states[member]->set(MemberState::IN_SYNC);
            if (_frozen.load(std::memory_order_acquire) && !_below_quorum()) {
                rawstd_info(
                    "Mirror write quorum restored: unfreezing writes\n"
                );
                _frozen.store(false, std::memory_order_release);
            }
        }
        _resync_committed = _resync->generation();
        _resync.reset();
        _resync_changed();
    }
    bool abort_resync_locked(uint64_t generation) {
        if (!_resync || _resync->generation() != generation ||
            _resync->committing()) {
            return false;
        }
        // A decision taken over may have named the member in sync or stale
        // already: it stays as that decision has it.
        if (_resync->announced() && !_resync->heal() &&
            (state(_resync->member()) == MemberState::SYNCING ||
             state(_resync->member()) == MemberState::LEAVING)) {
            exclude_locked(_resync->member());
        }
        _resync.reset();
        ++_resync_failures;
        _resync_changed();
        return true;
    }
    // How many resyncs of the chunk have been given up, by any Chunk.
    unsigned int resync_failures() const noexcept { return _resync_failures; }
};

} // namespace rawstor

namespace {

// A conflicting list is inspected on a private control. Only a validated
// successor can replace the control observed before that inspection.
std::shared_ptr<rawstor::MirrorControl> shared_control(
    const RawstdUUID& id, uint64_t offset,
    const std::vector<rawstd::URI>& locations,
    const std::shared_ptr<rawstor::MirrorControl>& expected = {},
    const std::shared_ptr<rawstor::MirrorControl>& successor = {}
) {
    using Key = std::pair<std::string, uint64_t>;
    static std::mutex registry_mu;
    static std::map<Key, std::weak_ptr<rawstor::MirrorControl>> registry;

    std::lock_guard<std::mutex> guard(registry_mu);
    for (auto it = registry.begin(); it != registry.end();) {
        it = it->second.expired() ? registry.erase(it) : std::next(it);
    }
    Key key{
        std::string(reinterpret_cast<const char*>(id.bytes), sizeof(id.bytes)),
        offset
    };
    std::weak_ptr<rawstor::MirrorControl>& slot = registry[key];
    std::shared_ptr<rawstor::MirrorControl> ret = slot.lock();
    if (successor) {
        if (ret != expected) {
            return ret;
        }
        // An intermediate record can still be resolved long after the
        // installed writer has reached the settled membership.
        std::lock_guard<std::mutex> lock(ret->mutex());
        if (!ret->initialized() || successor->epoch() <= ret->epoch_locked()) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        ret->set_superseded();
        ret = successor;
    } else if (!ret || ret->superseded()) {
        ret = std::make_shared<rawstor::MirrorControl>(locations);
    }
    slot = ret;
    return ret;
}

struct RecoveryLeaseObservation {
    size_t member;
    uint64_t owner;
    uint32_t renewal;
    RawstorObjectBallot ballot;
    std::chrono::steady_clock::time_point changed;
    std::chrono::steady_clock::time_point seen;
};

// Keep only timing evidence across short writable opens, never sessions or
// queues. Evicting an observation conservatively restarts the lease wait.
RecoveryLeaseObservation observe_recovery(
    const RawstdUUID& account, const RawstdUUID& id, uint64_t offset,
    const std::vector<rawstd::URI>& locations, size_t member,
    const RawstorObjectConfig& config, RawstorObjectBallot ballot,
    bool authoritative = false
) {
    using Key =
        std::tuple<std::string, uint64_t, std::vector<std::string>, uint64_t>;
    static std::mutex mutex;
    static std::map<Key, RecoveryLeaseObservation> observations;
    constexpr size_t limit = 512;
    const auto now = std::chrono::steady_clock::now();
    RecoveryLeaseObservation sample{
        member, config.resync_owner, config.resync_renewal, ballot, now, now
    };
    try {
        std::string identity(
            reinterpret_cast<const char*>(account.bytes), sizeof(account.bytes)
        );
        identity.append(
            reinterpret_cast<const char*>(id.bytes), sizeof(id.bytes)
        );
        std::vector<std::string> addresses;
        addresses.reserve(locations.size());
        for (const auto& location : locations) {
            addresses.push_back(location.str());
        }
        Key key{
            std::move(identity), offset, std::move(addresses),
            config.sync_history[0]
        };
        std::lock_guard<std::mutex> guard(mutex);
        auto it = observations.find(key);
        if (it == observations.end()) {
            if (observations.size() >= limit) {
                auto oldest = std::min_element(
                    observations.begin(), observations.end(),
                    [](const auto& a, const auto& b) {
                        return a.second.seen < b.second.seen;
                    }
                );
                observations.erase(oldest);
            }
            observations.emplace(std::move(key), sample);
            return sample;
        }
        auto& recorded = it->second;
        const auto accepted = std::pair(ballot.counter, ballot.proposer);
        const auto previous =
            std::pair(recorded.ballot.counter, recorded.ballot.proposer);
        if (authoritative || member != recorded.member ||
            (sample.owner != recorded.owner && accepted > previous) ||
            (sample.owner == recorded.owner &&
             sample.renewal > recorded.renewal)) {
            recorded = sample;
        } else if (sample.owner == recorded.owner && accepted > previous) {
            recorded.ballot = ballot;
        }
        recorded.seen = now;
        return recorded;
    } catch (const std::bad_alloc&) {
        return sample;
    }
}

} // namespace

namespace rawstor {

bool Chunk::member_in_sync(const rawstd::URI& location) const noexcept {
    for (size_t i = 0; i < _members.size(); ++i) {
        if (_members[i].location.str() == location.str()) {
            std::lock_guard<std::mutex> guard(_control->mutex());
            return _members[i].reachable && _control->member_in_sync_locked(i);
        }
    }
    return false;
}

bool Chunk::member_reachable(const rawstd::URI& location) const noexcept {
    for (size_t i = 0; i < _members.size(); ++i) {
        if (_members[i].location.str() == location.str()) {
            return _members[i].reachable;
        }
    }
    return false;
}

MemberState Chunk::_state(size_t idx) const noexcept {
    return _control->state(idx);
}

rawstd::Task<void> Chunk::_lock() {
    co_await _control->lock_transition(_queue);
}

void Chunk::_unlock() noexcept {
    _control->unlock_transition();
}

// The heavy async work -- standing up a Slot per URI, meta()-ing each --
// still lives in create() below, the one place that actually constructs
// a Chunk (by analogy with Slot(Private, queue)): a constructor can't
// co_await, so none of that can live here. Deciding whether the result
// is trustworthy enough to open from (_reconcile_sync_set(), or the
// mirrors == 1 shortcut) CAN safely live here instead, now that
// `spec`/`members` already reflect a completed connect+open round --
// same as _reconcile_sync_set()'s own doc comment on why a refusal here
// is safe to let unwind through a throwing constructor.
Chunk::Chunk(
    Private, rawio::Queue& queue, const RawstdUUID& id, uint64_t offset,
    bool readonly, bool force, bool version, RawstorObjectSpec spec,
    const RawstdUUID& owner, std::vector<Member> members,
    std::shared_ptr<MirrorControl> control, std::optional<rawstd::URI> mds,
    std::vector<RawstorObjectConfig> record_configs
) :
    _queue(queue),
    _id(id),
    _offset(offset),
    _spec(spec),
    _owner(owner),
    _members(std::move(members)),
    _mds(std::move(mds)),
    _record_configs(std::move(record_configs)),
    _readonly(readonly),
    _skip_quorum(readonly && force),
    _version(version),
    _control(std::move(control)),
    _alive(std::make_shared<char>()),
    _closing(false),
    _background(0),
    _writes_in_flight(0),
    _resync_attached(0),
    _resync_idx(0),
    _resync_attach_epoch(0),
    _resync_untracked(0),
    _resync_seen(0),
    _watch_seen(0),
    _probe_pending(false),
    _owned_syncing(static_cast<size_t>(-1)),
    _lease_pending(false),
    _lost_pending(false),
    _unflushed(false),
    _write_failed(false) {
    // Once another Chunk of this process has read the sync set, the
    // members' own records may be mid-transition: it is not read again.
    // create() holds the transition lock, so nothing changes it meanwhile.
    if (!_control->initialized()) {
        if (version) {
            _initialize_version();
        } else if (_members.size() == 1) {
            // A membership this writer cannot count quorums for is not
            // served, except to a forced read-only open, which needs no
            // quorum.
            if (!_skip_quorum &&
                !membership_supported(_members.front().meta.config, 1)) {
                rawstd_error("Unsupported chunk membership\n");
                RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
            }
            _control->initialize_single(_members.front().meta);
        } else {
            _reconcile_sync_set();
        }
    }
}

// Counts one detached background coroutine in Chunk::_background for its
// whole life (see its own doc comment). Declared first in the coroutine,
// so it is destroyed last: once the count drops, nothing in the frame
// touches the Chunk anymore. close() and ~Chunk() wait for zero, so the
// Chunk outlives every guard.
class Chunk::BackgroundGuard {
private:
    Chunk& _chunk;

public:
    explicit BackgroundGuard(Chunk& chunk) noexcept : _chunk(chunk) {
        ++_chunk._background;
    }
    BackgroundGuard(const BackgroundGuard&) = delete;
    BackgroundGuard(BackgroundGuard&&) = delete;
    BackgroundGuard& operator=(const BackgroundGuard&) = delete;
    BackgroundGuard& operator=(BackgroundGuard&&) = delete;

    ~BackgroundGuard() {
        if (--_chunk._background == 0) {
            // Advanced on a local: the waiter it resumes (close()) may run
            // to completion inline and free the Chunk, member barrier
            // included, before advance() is done with its waiter list.
            rawstd::Barrier barrier = std::move(_chunk._background_barrier);
            barrier.advance();
        }
    }
};

/*
 * Lets the copy of a resync or a heal this Chunk owns reach its commit before
 * close() ends it: nothing of an interrupted copy is carried over, so a writer
 * whose sessions are shorter than the copy would never bring the member back.
 * Gives up once mirror_resync_close_wait is over, or as soon as the rest of
 * the copy does not fit what is left of it.
 */
rawstd::Task<void> Chunk::_resync_drain() {
    if (!_control || _members.size() == 1) {
        co_return;
    }
    MirrorControl& c = *_control;

    using Clock = std::chrono::steady_clock;
    const Clock::time_point deadline =
        Clock::now() +
        std::chrono::milliseconds(rawstor_opts_mirror_resync_close_wait());
    const uint64_t rate = rawstor_opts_copy_rate();
    // A shorter measure says little about the speed of the copy.
    constexpr auto measure = std::chrono::milliseconds(200);
    constexpr unsigned int step_ms = 10;

    // The copy being watched, what it had left when first seen, and when.
    uint64_t generation = 0;
    size_t first_remaining = 0;
    Clock::time_point since;
    ResyncBudget budget;

    for (;;) {
        const Clock::time_point now = Clock::now();
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            MirrorResync* r = c.resync_locked();
            // A commit is waited for by _stop_background().
            if (r == nullptr || !r->owned_by(this) || r->committing() ||
                r->finishing() || c.frozen() || now >= deadline) {
                co_return;
            }
            const size_t remaining = r->remaining();
            const std::chrono::duration<double> left = deadline - now;
            if (r->generation() != generation) {
                generation = r->generation();
                first_remaining = remaining;
                since = now;
                // Under a rate the copies share it: each takes its bytes out
                // of what the rate can send in time, or is ended at once and
                // leaves the rate to those that fit.
                if (rate > 0 &&
                    !budget.take(
                        remaining, r->region_size(), left.count() * rate
                    )) {
                    co_return;
                }
            }
            budget.shrink(remaining, r->region_size());
            // Without one, the speed seen says how long the rest takes.
            // Client writes clear regions too, which only makes the copy
            // look faster and the wait end at the deadline.
            const std::chrono::duration<double> elapsed = now - since;
            if (rate == 0 && elapsed >= measure &&
                remaining < first_remaining &&
                elapsed.count() * remaining / (first_remaining - remaining) >
                    left.count()) {
                co_return;
            }
        }
        try {
            co_await _queue.timeout(step_ms * 1000u);
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Mirror resync: waiting for it stopped: %s\n", e.what()
            );
            co_return;
        }
    }
}

void Chunk::_abort_background() noexcept {
    _closing = true;

    if (!_control) {
        return;
    }

    // A resync this Chunk owns ends with it, unless it is committing
    // already or is a heal being finished (close() then waits for it): the
    // interrupted copy
    // stays SYNCING on the member, untrusted until a later resync
    // (docs/mirroring.md, case F8). One it only takes part in goes on
    // without it.
    std::lock_guard<std::mutex> lock(_control->mutex());
    _control->unregister_chunk_locked(this);
    MirrorResync* r = _control->resync_locked();
    if (r != nullptr) {
        if (r->owned_by(this) && !r->finishing()) {
            _resync_abort_locked(r->generation(), "object closing");
        }
    }
    _control->wake_resync();
    _control->wake_watchers();
}

rawstd::Task<void> Chunk::_stop_background() {
    // A resync this Chunk is committing, or a heal it is finishing, is waited
    // for, retries included
    // (_abort_background()). Any other background work is abandoned, so
    // its operations are not retried either: on dead members each would
    // otherwise hold close() for a whole retry budget (docs/mirroring.md,
    // F3).
    bool committing = false;
    if (_control) {
        std::lock_guard<std::mutex> lock(_control->mutex());
        MirrorResync* r = _control->resync_locked();
        committing = r != nullptr && r->owned_by(this) &&
                     (r->committing() || r->finishing());
    }
    _abort_background();

    if (!committing) {
        for (Member& member : _members) {
            if (member.slot) {
                member.slot->abandon_retries(true);
            }
        }
    }
    while (_background > 0) {
        co_await _background_barrier.at_least(_background_barrier.value() + 1);
    }
    // What close() still does on the members is retried as usual.
    for (Member& member : _members) {
        if (member.slot) {
            member.slot->abandon_retries(false);
        }
    }
}

Chunk::~Chunk() {
    // A Chunk destroyed without close() still must not free the Slots
    // under background I/O in flight on them. Drained by pumping the queue
    // directly rather than through a suspended Task: wait_timeout() throws
    // ETIME after a quiet interval, and a Task destroyed by that throw
    // would stay registered as a waiter on _background_barrier.
    _abort_background();
    while (_background > 0) {
        try {
            _queue.wait_timeout(rawstor_opts_tcp_user_timeout());
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                rawstd_error("Chunk::~Chunk(): %s\n", e.what());
            }
        } catch (const std::exception& e) {
            rawstd_error("Chunk::~Chunk(): %s\n", e.what());
        }
    }

    // Torn down without close(): the members stay DIRTY (the safe
    // direction), and the next open reads them afresh once no other Chunk
    // of this process is left on them.
    if (_control) {
        _control->release();
    }

    for (auto& m : _members) {
        // An unreachable member's slot has no Slot to close (see
        // Member's own doc comment) -- unlike before online resync, where
        // every slot in _members was, by construction, a reachable one.
        if (!m.slot) {
            continue;
        }
        try {
            // A Chunk dropped by a coroutine is inside a completion, maybe
            // of the very connection the Slot closes: no waiting there.
            if (_queue.dispatching()) {
                close_detached(std::move(m.slot));
                continue;
            }
            run(_queue, m.slot->close());
        } catch (const std::exception& e) {
            rawstd_error("Chunk::~Chunk(): %s\n", e.what());
        }
    }
}

} // namespace rawstor

namespace {

rawstd::Task<RawstorObjectMeta>
inspect_member(rawstor::Slot& slot, const RawstdUUID& id, uint64_t offset) {
    auto metas = co_await slot.meta(id, offset, RawstdUUID{});
    for (const auto& meta : metas) {
        if (meta.state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            co_return meta;
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
}

rawstd::Task<RawstorObjectMeta> open_member(
    rawstor::Slot& slot, const RawstdUUID& id, uint64_t offset, int flags,
    const RawstdUUID& version_id, bool data_io,
    const RawstdUUID& session_id = {}
) {
    auto meta =
        data_io ? co_await slot.open(session_id, id, offset, flags, version_id)
                : co_await inspect_member(slot, id, offset);
    if (meta.member_role !=
        (data_io ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS)) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
    }
    co_return meta;
}

// Slot::create() for a member, ENOTCONN without a connection for the location
// the open excludes.
rawstd::Task<std::unique_ptr<rawstor::Slot>> connect_slot(
    rawio::Queue& queue, rawstd::URI location,
    std::optional<rawstd::URI> excluded
) {
    if (excluded && excluded->str() == location.str()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
    co_return co_await rawstor::Slot::create(queue, location);
}

// Opens `slot` on a member that answered through no session, leaving it null
// if the member is out of reach.
rawstd::Task<void> connect_member(
    rawio::Queue& queue, const rawstd::URI& location, const RawstdUUID& id,
    uint64_t offset, bool data_io, const RawstdUUID& session, char answered,
    RawstorObjectMeta& meta, std::unique_ptr<rawstor::Slot>& slot,
    const std::optional<rawstd::URI>& excluded
) {
    if (answered) {
        co_return;
    }
    try {
        std::unique_ptr<rawstor::Slot> opened =
            co_await connect_slot(queue, location, excluded);
        meta = co_await open_member(
            *opened, id, offset, 0, RawstdUUID{}, data_io, session
        );
        slot = std::move(opened);
    } catch (const std::system_error&) {
        // The comparison goes without it.
    } catch (const std::exception& e) {
        rawstd_warning("%s\n", e.what());
    }
}

// Recreate a missing member only with a majority of matching existing
// records. The blank replacement cannot vote until it completes its rejoin.
// Surviving metadata provides the logical size for either member type.
// Read-only opens and bound versions never allocate replacements.
rawstd::Task<void> recreate_missing(
    rawio::Queue& queue, const std::vector<rawstd::URI>& locations,
    const RawstdUUID& id, uint64_t offset, int flags,
    const RawstdUUID& version_id,
    std::vector<std::unique_ptr<rawstor::Slot>>& slots,
    std::vector<RawstorObjectMeta>& metas, std::vector<bool>& opened,
    const std::vector<bool>& missing, size_t data_members, bool managed
) {
    if ((flags & RAWSTOR_READONLY) != 0 || !rawstd_uuid_is_nil(&version_id)) {
        co_return;
    }

    const auto* survivor = select_member_spec(metas, opened, managed);
    if (!survivor ||
        std::find(missing.begin(), missing.end(), true) == missing.end()) {
        co_return;
    }
    std::vector<bool> votes(metas.size(), false);
    for (size_t i = 0; i < metas.size(); ++i) {
        votes[i] = opened[i] &&
                   same_spec(metas[i].spec, survivor->spec, managed) &&
                   member_matches_config(metas[i], survivor->config);
    }
    const Voters voters =
        voters_of(metas.size(), survivor->config, [&](size_t i) {
            return opened[i] ? &metas[i].config : nullptr;
        });
    if (!voters.decided(votes)) {
        rawstd_error(
            "Missing member not recreated: surviving records lack quorum\n"
        );
        co_return;
    }
    RawstorObjectSpec sp = survivor->spec;
    if (managed) {
        sp.width = data_members;
    }

    for (size_t i = 0; i < locations.size(); ++i) {
        if (!missing[i]) {
            continue;
        }
        rawstd_warning(
            "Mirror member copy missing, recreating it: %s\n",
            locations[i].str().c_str()
        );

        // co_await isn't allowed inside a catch block, so the failure is
        // only recorded here; closing the connection happens just below,
        // outside the handler.
        std::unique_ptr<rawstor::Slot> slot;
        RawstorObjectMeta meta{};
        bool failed = false;
        try {
            slot = co_await rawstor::Slot::create(queue, locations[i]);
            const bool data = i < data_members;
            RawstdUUID survivor_owner;
            memcpy(
                survivor_owner.bytes, survivor->account_id,
                sizeof(survivor_owner.bytes)
            );
            co_await slot->create(
                id, offset, sp,
                data ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS,
                survivor_owner
            );
            meta = co_await open_member(
                *slot, id, offset, flags, version_id, data
            );
        } catch (const std::system_error& e) {
            rawstd_warning("Mirror member recreate failed: %s\n", e.what());
            failed = true;
        }

        if (!failed) {
            slots[i] = std::move(slot);
            metas[i] = meta;
            opened[i] = true;
            continue;
        }
        if (slot) {
            try {
                co_await slot->close();
            } catch (const std::exception& e) {
                rawstd_warning("Chunk::create(): %s\n", e.what());
            }
        }
    }
}

// The META of the members connected in `slots`; of a member that gives none,
// or that there is none of, what it was.
rawstd::Task<void> inspect_members(
    std::vector<std::unique_ptr<rawstor::Slot>>& slots, const RawstdUUID& id,
    uint64_t offset, std::vector<RawstorObjectMeta>& metas
) {
    std::vector<std::optional<rawstd::Task<RawstorObjectMeta>>> inspections(
        slots.size()
    );
    for (size_t i = 0; i < slots.size(); ++i) {
        if (slots[i]) {
            inspections[i] = inspect_member(*slots[i], id, offset);
        }
    }
    for (size_t i = 0; i < inspections.size(); ++i) {
        if (!inspections[i]) {
            continue;
        }
        try {
            metas[i] = co_await *inspections[i];
        } catch (const std::system_error& error) {
            if (error.code().value() == ENOTRECOVERABLE) {
                throw;
            }
        }
    }
}

// The newest value the members' registers have accepted that names a
// membership: of the highest epoch, and of the highest ballot within it. Null
// when none names one.
const RawstorObjectMeta*
newest_membership(const std::vector<RawstorObjectMeta>& metas) noexcept {
    const RawstorObjectMeta* ret = nullptr;
    for (const RawstorObjectMeta& meta : metas) {
        if (rawstor_object_uuid_nil(meta.config.revision)) {
            continue;
        }
        if (!ret || meta.config.epoch > ret->config.epoch ||
            (meta.config.epoch == ret->config.epoch &&
             std::pair(meta.accepted.counter, meta.accepted.proposer) >
                 std::pair(ret->accepted.counter, ret->accepted.proposer))) {
            ret = &meta;
        }
    }
    return ret;
}

} // namespace

namespace rawstor {

rawstd::Task<std::unique_ptr<Chunk>> Chunk::create(
    rawio::Queue& queue, const std::vector<rawstd::URI>& locations,
    const RawstdUUID& id, uint64_t offset, int flags,
    const RawstdUUID& version_id, std::optional<rawstd::URI> mds,
    const RawstdUUID& published, unsigned int followed,
    std::optional<rawstd::URI> excluded, const Chunk* replaces
) {
    if ((flags & ~(RAWSTOR_READONLY | RAWSTOR_FORCE)) != 0 ||
        (!rawstd_uuid_is_nil(&version_id) && (flags & RAWSTOR_READONLY) == 0)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    // Object opens chunks directly, so
    // the location list is validated here. Identity needs no check: it
    // arrives as the explicit `id`/`offset`/`version_id` parameters.
    validate_not_empty(locations);
    validate_width(locations);
    validate_different_uris(locations);
    // A writable, live, mirrored open shares the chunk's control with
    // every other one of this process; any other open has one of its own.
    // The transition lock is held across the whole open, so it never reads
    // the members' records halfway through another Chunk's transition.
    // One copy of an `mds` object is shared too: its membership may move on.
    bool shared = (flags & RAWSTOR_READONLY) == 0 &&
                  rawstd_uuid_is_nil(&version_id) &&
                  (locations.size() > 1 || mds);
    // Whether the members' registers may name another membership to open:
    // the live chunk of an `mds` object, opened to be trusted or to replace
    // one. A forced open otherwise reads the members as they are.
    const bool forced = (flags & (RAWSTOR_FORCE | RAWSTOR_READONLY)) ==
                        (RAWSTOR_FORCE | RAWSTOR_READONLY);
    const bool follows =
        mds && rawstd_uuid_is_nil(&version_id) && (!forced || replaces);
    std::shared_ptr<MirrorControl> control;
    std::shared_ptr<MirrorControl> other;
    if (shared) {
        control = shared_control(id, offset, locations);
        if (!same_uris(control->locations(), locations)) {
            other = std::move(control);
        }
    }
    if (!control) {
        control = std::make_shared<MirrorControl>(locations);
    }
    co_await control->lock_transition(queue);
    control->retain();
    struct OpenGuard {
        std::shared_ptr<MirrorControl> control;
        bool opened = false;
        ~OpenGuard() {
            if (!control) {
                return;
            }
            if (!opened) {
                control->release();
            }
            control->unlock_transition();
        }
    } open_guard{control};

    // Every location's Slot goes out concurrently instead of one at a
    // time -- just Slot::create(), kept in a plain local vector parallel
    // to `locations`; the Member list is built from it only once every
    // connect/open below has settled. SET_OBJECT (Slot::open()) is a
    // separate, later step, once quorum/spec/meta/split-brain analysis has
    // actually decided this member is being kept, rather than telling a
    // backend it's now serving this object only to immediately close it
    // again over a quorum or split-brain rejection.
    std::vector<rawstd::Task<std::unique_ptr<Slot>>> connect_tasks;
    connect_tasks.reserve(locations.size());
    for (const auto& location : locations) {
        connect_tasks.push_back(connect_slot(queue, location, excluded));
    }

    // A connect failure Slot::create() itself classifies as
    // ordinary connectivity trouble (std::system_error, per its own
    // contract) is tolerated: only recorded (the first one, in `eptr`)
    // and logged, not raised immediately -- with more than one location,
    // an individual member's failure is fine as long as a strict
    // majority ends up reachable (docs/mirroring.md, case F4), and with
    // exactly one location this still aborts below regardless, since
    // that single failure alone already leaves `reachable == 0`.
    // Anything else is unexpected (not a normal connectivity failure)
    // and aborts outright, even if every other member succeeded --
    // `fatal` marks that. Either way, co_await isn't allowed inside a
    // catch block, so a failure is only recorded here; closing the
    // connections that DID succeed happens just below, outside the
    // handler, same shape as Target::create()'s own rollback.
    std::exception_ptr eptr;
    bool fatal = false;
    std::vector<std::unique_ptr<Slot>> slots(locations.size());
    size_t reachable = 0;
    for (size_t i = 0; i < connect_tasks.size(); ++i) {
        try {
            slots[i] = co_await connect_tasks[i];
            ++reachable;
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Mirror member unreachable: %s: %s\n",
                locations[i].str().c_str(), strerror(e.code().value())
            );
            if (!eptr) {
                eptr = std::current_exception();
            }
        } catch (...) {
            fatal = true;
            if (!eptr) {
                eptr = std::current_exception();
            }
        }
    }

    // A writer may have lost every connection to its old members. It
    // can still look up the published membership below.
    const bool bootstrap = follows && rawstd_uuid_is_nil(&published);
    if (fatal || (reachable == 0 && !bootstrap)) {
        for (auto& slot : slots) {
            if (!slot) {
                continue;
            }
            try {
                co_await slot->close();
            } catch (const std::exception& e) {
                rawstd_warning("Chunk::create(): %s\n", e.what());
            }
        }
        std::rethrow_exception(eptr);
    }

    // The combined open (SET_OBJECT + this copy's own meta, see
    // Slot::open()'s own comment) is the one operation guaranteed
    // to actually touch the real store for every backend kind -- a
    // blk-backed one's own _open_object() is otherwise lazy
    // (see blk::Backend::_connect()'s own comment), so nothing before
    // this genuinely proves a connected member's object actually exists.
    // Concurrent across every connected member; a failure here demotes
    // that one member to unreachable (same F1/F4 tolerance as a connect
    // failure above), not a whole-create() failure by itself.
    std::vector<RawstorObjectMeta> metas(locations.size());
    // A valid witness layout has at least three members. Single-copy and
    // two-copy opens of a chunk that cannot have moved keep their existing
    // member handshake.
    if (follows || locations.size() > 2) {
        co_await inspect_members(slots, id, offset, metas);
    }

    // The membership the newest value names, when it is not the settled one
    // the chunk was opened with.
    std::optional<mds::WireChunkMembership> membership;
    bool matches_published = false;
    bool need_published = false;
    for (unsigned int attempt = 0; follows && attempt < 2; ++attempt) {
        const RawstorObjectMeta* newest = newest_membership(metas);
        if (!newest) {
            need_published = bootstrap;
            break;
        }
        RawstdUUID current{};
        memcpy(&current, newest->config.revision, sizeof(current));
        if (newest->config.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
            rawstd_uuid_cmp(&current, &published) == 0) {
            matches_published = true;
            break;
        }
        try {
            membership =
                co_await _resolve_membership(queue, *mds, id, offset, current);
            break;
        } catch (const std::system_error& e) {
            if (e.code().value() != ESTALE) {
                throw;
            }
        }
        // The settled decision may have reached the members since the
        // first inspection. If the revision is still retired, ask the MDS
        // for the published members.
        if (attempt == 0) {
            co_await inspect_members(slots, id, offset, metas);
        } else {
            need_published = true;
        }
    }
    if (need_published) {
        membership =
            co_await _resolve_membership(queue, *mds, id, offset, RawstdUUID{});
    }

    std::vector<rawstd::URI> followed_locations;
    if (membership) {
        followed_locations = member_locations(*membership);
    }
    if (membership && !same_uris(followed_locations, locations)) {
        for (auto& slot : slots) {
            if (slot) {
                co_await slot->close();
            }
        }
        control->release();
        control->unlock_transition();
        open_guard.control.reset();
        // Gone before the members to follow are opened: the process holds a
        // chunk on one location list only.
        control.reset();
        // Every membership followed is newer than the one before it; this
        // only ends a chunk that changes faster than it can be opened.
        if (followed >= 4) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        co_return co_await create(
            queue, followed_locations, id, offset, flags, version_id,
            std::move(mds),
            membership->membership.phase == RAWSTOR_OBJECT_PHASE_SETTLED
                ? membership->membership.revision
                : published,
            followed + 1, std::move(excluded), replaces
        );
    }
    if (!reachable) {
        std::rethrow_exception(eptr);
    }
    // A fresh MDS open can start directly on the settled successor, and the
    // executor of a change on the members the registers name, which the MDS
    // confirms. A conflicting physical target has no such evidence.
    if (other && !followed && !matches_published && !membership) {
        rawstd_error(
            "Chunk already open for writing in this process on other "
            "locations\n"
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    std::vector<bool> inspected(metas.size());
    for (size_t i = 0; i < metas.size(); ++i) {
        inspected[i] = metas[i].state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE;
    }
    const bool managed = mds.has_value();
    const auto* answer = select_member_spec(metas, inspected, managed);
    // How many of the members hold data: what the membership says, or the
    // width of a chunk whose members name none.
    size_t data_members = locations.size();
    const RawstorObjectMeta* newest = newest_membership(metas);
    if (membership) {
        data_members = data_slots(*membership);
    } else if (managed && !rawstd_uuid_is_nil(&version_id)) {
        // A version of a managed chunk has data copies only, whatever the
        // live chunk its members' records describe.
    } else if (managed && newest &&
               memcmp(newest->config.revision, &published, sizeof(published)) ==
                   0 &&
               static_cast<size_t>(newest->config.source.data) +
                       newest->config.source.witnesses ==
                   locations.size()) {
        data_members = newest->config.source.data;
    } else if (answer && has_witness(answer->spec, locations.size())) {
        if (answer->spec.width % 2 != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        data_members = answer->spec.width;
    }
    for (size_t i = 0; i < metas.size(); ++i) {
        if (metas[i].state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            continue;
        }
        const auto expected =
            i >= data_members ? RAWSTOR_MEMBER_WITNESS : RAWSTOR_MEMBER_DATA;
        if (metas[i].member_role != expected) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
        }
    }
    std::vector<std::optional<rawstd::Task<RawstorObjectMeta>>> open_tasks(
        slots.size()
    );
    for (size_t i = 0; i < slots.size(); ++i) {
        if (!slots[i]) {
            continue;
        }
        if (i < data_members || rawstd_uuid_is_nil(&version_id)) {
            RawstdUUID session{};
            if (replaces && i < data_members) {
                for (const Member& member : replaces->_members) {
                    if (member.slot && !member.witness &&
                        member.location.canonical() ==
                            locations[i].canonical()) {
                        // A retained copy belongs to the same writer. Its
                        // replacement session takes over any pending writes
                        // when the superseded session departs without LEAVE.
                        session = member.slot->session_id();
                        break;
                    }
                }
            }
            open_tasks[i] = open_member(
                *slots[i], id, offset, flags, version_id, i < data_members,
                session
            );
        }
    }

    std::vector<bool> opened(locations.size(), false);
    // Whether a member's own open failed because its copy is missing
    // (ENOENT -- docs/mirroring.md, case F10) rather than for any other
    // reason: only such a member can be recreated below, and only if
    // every member failed this way is the chunk reported missing
    // (ENOENT) rather than unreachable (ENOTCONN).
    std::vector<bool> missing(locations.size(), false);
    for (size_t i = 0; i < open_tasks.size(); ++i) {
        if (!open_tasks[i]) {
            continue;
        }

        // co_await isn't allowed inside a catch block, so the failure is
        // only recorded here; closing the connection happens just below,
        // outside the handler.
        bool unavailable = false;
        try {
            metas[i] = co_await *open_tasks[i];
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Mirror member unavailable: %s: %s\n",
                locations[i].str().c_str(), strerror(e.code().value())
            );
            unavailable = true;
            missing[i] = e.code().value() == ENOENT;
        }

        if (!unavailable) {
            opened[i] = true;
            continue;
        }

        try {
            co_await slots[i]->close();
        } catch (const std::exception& e2) {
            rawstd_warning("Chunk::create(): %s\n", e2.what());
        }
        slots[i].reset();
    }

    std::vector<bool> leaving =
        membership ? leaving_slots(*membership)
                   : std::vector<bool>(locations.size(), false);
    // A member on its way out is not made anew.
    std::vector<bool> recreate = missing;
    for (size_t i = 0; i < recreate.size(); ++i) {
        recreate[i] = recreate[i] && !leaving[i];
    }
    co_await recreate_missing(
        queue, locations, id, offset, flags, version_id, slots, metas, opened,
        recreate, data_members, managed
    );

    const auto* agreed = select_member_spec(metas, opened, managed);

    // Members are assembled only now, with connect/open all already
    // settled -- one slot per location (the only member identity this
    // codebase knows today; see Backend::meta()'s own doc comment
    // (backend.hpp) on why that isn't necessarily the whole story
    // forever). Slot indices must stay stable from here on (the
    // reconnect probe addresses members by index): no reallocation
    // after handing it to Chunk below. The agreed metadata supplies the
    // canonical spec. A member with a different spec remains outside the
    // set and must report the canonical shape before its probe can rejoin.
    std::vector<Member> members;
    members.reserve(locations.size());
    reachable = 0;
    RawstorObjectSpec spec = agreed ? agreed->spec : RawstorObjectSpec{};
    if (agreed && managed) {
        spec.width = data_members;
    }
    for (size_t i = 0; i < locations.size(); ++i) {
        members.push_back(
            Member{
                std::move(slots[i]), locations[i], metas[i],
                opened[i] && agreed &&
                    same_spec(metas[i].spec, agreed->spec, managed),
                false, i >= data_members, missing[i] && opened[i]
            }
        );
        if (members.back().reachable && i < data_members) {
            ++reachable;
        }
    }

    // reachable == 0 (not just below quorum) is the one precondition
    // Chunk's own constructor can't check itself: a member with no
    // Slot at all is meaningless to it even for the trivial single-
    // member case (there's nothing there to trust), unlike a real
    // quorum shortfall, which _reconcile_sync_set() already checks on
    // its own -- see it, and the constructor's own comment, for why a
    // refusal there is safe to let unwind through it rather than
    // checked redundantly here first.
    if (reachable == 0) {
        // Every member reachable but holding no copy at all is a missing
        // chunk, not an unreachable one -- e.g. rawstor-ost's own local
        // open of a copy it doesn't have, which a client above it can
        // then recreate like any other F10 member.
        bool all_missing = true;
        for (size_t i = 0; i < locations.size(); ++i) {
            if (!missing[i]) {
                all_missing = false;
                break;
            }
        }
        RAWSTD_THROW_SYSTEM_ERROR(all_missing ? ENOENT : ENOTCONN);
    }

    // A member is reachable only with an agreed record, so there is one here.
    RawstdUUID owner;
    memcpy(owner.bytes, agreed->account_id, sizeof(owner.bytes));

    // A published revision names a settled membership over exactly these
    // members, every one of them a voter: the voters of a register that holds
    // none come from it.
    std::vector<RawstorObjectConfig> record;
    if (membership) {
        if (membership->membership.phase == RAWSTOR_OBJECT_PHASE_SETTLED) {
            record = settled_configs(*membership);
        }
    } else if (mds && !rawstd_uuid_is_nil(&published)) {
        RawstorObjectConfig config{};
        memcpy(config.revision, &published, sizeof(config.revision));
        config.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
        memcpy(
            config.source.revision, &published, sizeof(config.source.revision)
        );
        config.source.data = static_cast<uint8_t>(data_members);
        config.source.witnesses =
            static_cast<uint8_t>(locations.size() - data_members);
        config.source.member = 1;
        if (rawstor_object_membership_valid(&config) &&
            membership_supported(config, locations.size())) {
            record.assign(locations.size(), config);
        }
    }

    // Everything Chunk needs to exist is gathered -- deciding whether
    // it's actually trustworthy enough to open from (the single-member
    // shortcut, or _reconcile_sync_set()'s own quorum/split-brain/no-
    // trusted-member analysis) is the constructor's own job from here.
    // An open that was given no record says nothing about the members another
    // Chunk of this process knows to be leaving.
    if (membership) {
        std::lock_guard<std::mutex> guard(control->mutex());
        control->set_leaving_locked(leaving);
    }
    std::unique_ptr<Chunk> chunk = std::make_unique<Chunk>(
        Private(), queue, id, offset, (flags & RAWSTOR_READONLY) != 0,
        (flags & RAWSTOR_FORCE) != 0, !rawstd_uuid_is_nil(&version_id),
        std::move(spec), owner, std::move(members), control, std::move(mds),
        std::move(record)
    );
    chunk->_excluded = excluded;
    open_guard.opened = true;

    if (other &&
        shared_control(id, offset, locations, other, control) != control) {
        // Another queue installed a control while the slots were opening.
        // Recheck the registers against that control before serving I/O.
        control->unlock_transition();
        open_guard.control.reset();
        co_await chunk->close(false);
        if (followed >= 4) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        co_return co_await create(
            queue, locations, id, offset, flags, version_id, chunk->_mds,
            published, followed + 1, chunk->_excluded, replaces
        );
    }

    if (!chunk->_readonly && chunk->_members.size() > 1) {
        co_await chunk->_observe_open_recovery();
    }

    // Start background work only once the control has been accepted.
    if (!chunk->_readonly) {
        if (chunk->_members.size() > 1) {
            chunk->_resync_watch();
        }
        chunk->_probe_setup();
        chunk->_resync_maybe_start();
        chunk->_heal_maybe_start();
    }

    // Members this open could not reach but another Chunk of the process
    // still counts in-sync: excluded before anything is written through
    // this Chunk.
    std::vector<size_t> lost;
    if (shared) {
        for (size_t i = 0; i < chunk->_members.size(); ++i) {
            if (!chunk->_members[i].reachable &&
                chunk->_state(i) == MemberState::IN_SYNC) {
                lost.push_back(i);
            }
        }

        // A Chunk opening while a resync runs duplicates its writes onto
        // the member from its first one, or the resync cannot go on. One
        // not announced yet is left to this Chunk's watcher.
        std::lock_guard<std::mutex> guard(control->mutex());
        control->register_chunk_locked(chunk.get());
        MirrorResync* r = control->resync_locked();
        if (r != nullptr && r->announced() && !r->attached(chunk.get())) {
            Member& m = chunk->_members[r->member()];
            if (m.slot && m.reachable) {
                chunk->_resync_attach_locked(r->generation());
            } else {
                chunk->_resync_abort_locked(
                    r->generation(), "a writer cannot reach the member"
                );
            }
        }
        chunk->_resync_seen = control->resync_sequence();
    }

    open_guard.control->unlock_transition();
    open_guard.control.reset();

    if (!lost.empty()) {
        co_await chunk->_degrade(std::move(lost));
    }
    co_return chunk;
}

class Chunk::WriteTicket final {
private:
    Chunk& _chunk;
    unsigned int _ticket;

public:
    explicit WriteTicket(Chunk& chunk) noexcept :
        _chunk(chunk),
        _ticket(chunk._writes.issue()) {}
    WriteTicket(const WriteTicket&) = delete;
    WriteTicket(WriteTicket&&) = delete;
    WriteTicket& operator=(const WriteTicket&) = delete;
    WriteTicket& operator=(WriteTicket&&) = delete;

    ~WriteTicket() { _chunk._writes.finish(_ticket); }
};

size_t Chunk::_in_sync_count() const noexcept {
    size_t ret = 0;
    for (size_t i = 0; i < _members.size(); ++i) {
        if (_state(i) == MemberState::IN_SYNC) {
            ++ret;
        }
    }
    return ret;
}

bool Chunk::_any_leaving() const noexcept {
    for (size_t i = 0; i < _members.size(); ++i) {
        if (_state(i) == MemberState::LEAVING) {
            return true;
        }
    }
    return false;
}

// The register's requests as the Proposer sends them, both only to the
// members that take part in the new configuration: any majority of the
// members decides, and an excluded member keeps the record it has, which is
// how a later open knows it for stale. A member whose request fails is
// recorded in `failed` and is unreachable from then on.
//
// With `data_first`, the accept requests of one round go to the witness only
// after every data member answered, and not at all when none accepted: a
// witness never holds a configuration no data member holds, so a failure of
// all the data members in the middle of a round leaves the witness behind
// them, never ahead.
struct Chunk::RegisterTransport {
    Chunk& chunk;
    std::vector<bool> accepting;
    std::vector<bool> failed;
    uint64_t observed_epoch = 0;
    uint64_t observed_owner = 0;
    uint32_t observed_renewal = 0;
    RawstorObjectBallot observed_ballot{};
    bool data_first = false;
    const RawstorObjectConfig* expired = nullptr;
    // The data members' answers to the accept round of `round_ballot`.
    rawstd::Barrier data_answered = rawstd::Barrier();
    size_t data_accepted = 0;
    rawstd::caspaxos::Ballot round_ballot{};

    rawstd::Task<void> backoff(size_t attempt) {
        co_await chunk._queue.timeout(
            rawstd::caspaxos::retry_delay_usec(attempt)
        );
    }

    rawstd::Task<rawstd::caspaxos::Reply<MirrorConfig>>
    prepare(size_t index, rawstd::caspaxos::Ballot ballot) {
        Member& member = chunk._members[index];
        if (!accepting[index] || !member.slot || !member.reachable) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        RawstorObjectMeta meta{};
        bool ok = false;
        try {
            ok = co_await member.slot->sync_prepare(
                chunk._id, chunk._offset,
                RawstorObjectBallot{ballot.counter, ballot.proposer}, meta
            );
        } catch (...) {
            member.reachable = false;
            throw;
        }
        member.meta = meta;
        auto ret = reply(ok, meta);
        // A value only members outside the voters took was never decided:
        // their ballots do not choose the value the round takes over.
        if (!chunk._control->voters()->votes(index)) {
            ret.state = {ret.state.promised(), {}, ret.state.value()};
        }
        co_return ret;
    }

    MirrorConfig
    recover(const MirrorConfig& latest, rawstd::caspaxos::Ballot accepted) {
        observed_owner = latest.config.resync_owner;
        observed_renewal = latest.config.resync_renewal;
        observed_ballot = {accepted.counter, accepted.proposer};
        // Check before reconstructing roles: recovery can itself release
        // an incomplete resync, which must not erase a later renewal.
        if (expired &&
            (latest.config.resync_owner != expired->resync_owner ||
             latest.config.resync_renewal != expired->resync_renewal)) {
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        }
        observed_epoch = latest.config.epoch;
        MirrorConfig result = latest;
        result.roles.assign(
            chunk._members.size(), RAWSTOR_OBJECT_MEMBER_UNKNOWN
        );
        auto holds = [&](size_t i) {
            const auto& member = chunk._members[i];
            return accepting[i] && member.reachable &&
                   member.meta.accepted.counter == accepted.counter &&
                   member.meta.accepted.proposer == accepted.proposer &&
                   member_has_config(member.meta, latest.config);
        };
        std::vector<bool> holders(chunk._members.size(), false);
        std::vector<bool> heard(chunk._members.size(), false);
        for (size_t i = 0; i < chunk._members.size(); ++i) {
            holders[i] = holds(i);
            heard[i] = accepting[i] && chunk._members[i].reachable;
        }
        const bool undecided =
            undecided_config(*chunk._control->voters(), holders, heard);
        size_t owned_syncing = chunk._members.size();
        {
            auto& control = *chunk._control;
            std::lock_guard<std::mutex> guard(control.mutex());
            const auto* resync = control.resync_locked();
            if (resync && resync->announced() && !resync->heal() &&
                !resync->committing()) {
                const auto own = control.configuration_locked();
                if (own.roles[resync->member()] ==
                        RAWSTOR_OBJECT_MEMBER_SYNCING &&
                    member_has_config(own.config, latest.config)) {
                    owned_syncing = resync->member();
                }
            }
        }
        bool incomplete = false;
        for (size_t i = 0; i < chunk._members.size(); ++i) {
            const auto& member = chunk._members[i];
            if (holds(i) &&
                member.meta.config.role != RAWSTOR_OBJECT_MEMBER_UNKNOWN) {
                result.roles[i] = member.meta.config.role;
            } else if (latest.config.resync_owner != 0 && member.reachable &&
                       (i == owned_syncing ||
                        (heard[i] &&
                         member.meta.config.role ==
                             RAWSTOR_OBJECT_MEMBER_SYNCING &&
                         member_has_config(member.meta, latest.config)))) {
                // A source-only renewal can leave the copying target on an
                // earlier ballot. Its matching lease identifies the same
                // untrusted copy. A local owner knows that role without
                // polling its busy target; neither grants an in-sync vote.
                result.roles[i] = RAWSTOR_OBJECT_MEMBER_SYNCING;
            } else if (((undecided || (member.witness && heard[i])) &&
                        member_behind_in_sync(member.meta, latest.config)) ||
                       (heard[i] &&
                        (member_ahead_in_sync(member.meta, latest.config) ||
                         // A copy this process writes to as one of the set the
                         // new one starts from holds every acknowledged write,
                         // unless a decision started a set without it, and the
                         // value read would name that one.
                         (member_on_next_set(member.meta, latest.config) &&
                          chunk._control
                              ->in_set(i, latest.config.sync_history[0])) ||
                         (undecided &&
                          (member_on_sibling_set(member.meta, latest.config) ||
                           member_on_previous_set(
                               member.meta, latest.config
                           )) &&
                          chunk._control
                              ->in_set(i, latest.config.sync_history[1]))))) {
                result.roles[i] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
                incomplete = true;
            } else {
                result.roles[i] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
                incomplete = true;
            }
        }
        // An incomplete value releases the resync, unless what would be left
        // is no quorum, which none could accept: then the copies of its sync
        // set that took it or the value before it stay. A member is excluded
        // with a new sync id, so they hold every acknowledged write.
        std::vector<bool> kept(chunk._members.size(), false);
        for (size_t i = 0; i < kept.size(); ++i) {
            kept[i] = result.roles[i] == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        }
        const bool keeps_quorum =
            !incomplete || chunk._control->voters()->decided(kept);
        if (!keeps_quorum) {
            for (size_t i = 0; i < chunk._members.size(); ++i) {
                const auto& member = chunk._members[i];
                if (accepting[i] && member.reachable &&
                    member_of_sync_set(member.meta, latest.config)) {
                    result.roles[i] = member.meta.config.role;
                }
            }
        }
        for (size_t i = 0; incomplete && i < result.roles.size(); ++i) {
            if (result.roles[i] == RAWSTOR_OBJECT_MEMBER_SYNCING ||
                (keeps_quorum &&
                 result.roles[i] == RAWSTOR_OBJECT_MEMBER_HEALING)) {
                result.roles[i] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
            }
        }
        // A copy the value leaves out although its record names this sync set
        // is excluded here: a new sync id keeps it from being taken for
        // current, as with any other exclusion.
        bool excludes = false;
        for (size_t i = 0; i < result.roles.size(); ++i) {
            const RawstorObjectConfig& own = chunk._members[i].meta.config;
            excludes |= result.roles[i] == RAWSTOR_OBJECT_MEMBER_EXCLUDED &&
                        own.role != RAWSTOR_OBJECT_MEMBER_SYNCING &&
                        own.role != RAWSTOR_OBJECT_MEMBER_EXCLUDED &&
                        own.sync_history[0] != 0 &&
                        own.sync_history[0] == latest.config.sync_history[0];
        }
        if (excludes) {
            begin_sync_set(result.config);
        }
        if (incomplete) {
            // Above every copy the value keeps: one that is ahead takes no
            // lower epoch.
            for (size_t i = 0; i < chunk._members.size(); ++i) {
                if (heard[i] &&
                    result.roles[i] == RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
                    result.config.epoch = std::max(
                        result.config.epoch, chunk._members[i].meta.config.epoch
                    );
                }
            }
            result.config.resync_owner = 0;
            result.config.resync_renewal = 0;
            if (result.config.epoch == UINT64_MAX) {
                RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
            }
            ++result.config.epoch;
        }
        return result;
    }

    rawstd::Task<rawstd::caspaxos::Reply<MirrorConfig>> accept(
        size_t index, rawstd::caspaxos::Ballot ballot,
        const MirrorConfig& value, rawstd::caspaxos::Ballot next
    ) {
        if (!data_first) {
            co_return co_await accept_member(index, ballot, value, next);
        }
        if (!(round_ballot == ballot)) {
            round_ballot = ballot;
            data_answered = rawstd::Barrier();
            data_accepted = 0;
        }
        if (chunk._members[index].witness) {
            co_await data_answered.at_least(
                static_cast<unsigned int>(std::count_if(
                    chunk._members.begin(), chunk._members.end(),
                    [](const Member& m) { return !m.witness; }
                ))
            );
            if (data_accepted == 0) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            co_return co_await accept_member(index, ballot, value, next);
        }
        struct Answered {
            rawstd::Barrier& barrier;
            ~Answered() { barrier.advance(); }
        } answered{data_answered};
        auto reply = co_await accept_member(index, ballot, value, next);
        // A leaving member takes no data: the witness does not move on its
        // vote alone.
        data_accepted += reply.ok && !chunk._control->leaving(index);
        co_return reply;
    }

private:
    rawstd::Task<rawstd::caspaxos::Reply<MirrorConfig>> accept_member(
        size_t index, rawstd::caspaxos::Ballot ballot,
        const MirrorConfig& value, rawstd::caspaxos::Ballot next
    ) {
        Member& member = chunk._members[index];
        // A member the value excludes keeps its record, whoever else takes
        // part. A leaving one takes the value: it counts for the previous
        // voters, and the epoch fences it.
        if (!accepting[index] ||
            (index < value.roles.size() &&
             value.roles[index] == RAWSTOR_OBJECT_MEMBER_EXCLUDED &&
             !chunk._control->leaving(index))) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        failed[index] = true;
        if (!member.slot || !member.reachable) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
        }
        RawstorObjectMeta meta{};
        bool ok = false;
        try {
            auto request = value.config;
            request.role = value.roles[index];
            chunk._own_membership(request, index);
            ok = co_await member.slot->sync_accept(
                chunk._id, chunk._offset, static_cast<uint8_t>(index),
                RawstorObjectBallot{ballot.counter, ballot.proposer},
                RawstorObjectBallot{next.counter, next.proposer}, request, meta
            );
        } catch (const std::system_error& e) {
            rawstd_error(
                "Mirror member state update failed: %s\n",
                strerror(e.code().value())
            );
            member.reachable = false;
            throw;
        }
        failed[index] = false;
        member.meta = meta;
        co_return reply(ok, meta);
    }

    static rawstd::caspaxos::Reply<MirrorConfig>
    reply(bool ok, const RawstorObjectMeta& meta) {
        return {
            ok, rawstd::caspaxos::Acceptor<MirrorConfig>{
                    {meta.promised.counter, meta.promised.proposer},
                    {meta.accepted.counter, meta.accepted.proposer},
                    MirrorConfig{meta.config, {}}
                }
        };
    }
};

/*
 * Decides `value` as the chunk's configuration through the register, with
 * the transition lock held. `accepting` names the members that take part;
 * the ones among them that did not accept are returned in `failed`. A
 * decision needs a majority of all the members, so a chunk below it
 * freezes like any other lost quorum. A newer configuration taken over is
 * returned in `value` with ESTALE, so the caller can rebuild its change on it.
 */
rawstd::Task<void> Chunk::_decide(
    MirrorConfig& value, const std::vector<bool>& accepting,
    std::vector<size_t>& failed
) {
    MirrorControl& c = *_control;
    RegisterTransport transport{
        *this, accepting, std::vector<bool>(_members.size(), false)
    };
    transport.data_first = true;
    // A configuration decided by another writer is taken over, not
    // overwritten with this process' view of the chunk.
    std::optional<MirrorConfig> foreign;
    bool unreachable = false;
    try {
        auto decided = co_await c.proposer().change(
            transport,
            [&](const MirrorConfig& current) -> std::optional<MirrorConfig> {
                // So is a membership this writer does not know: it changes
                // only by a reconfiguration, never by a health decision.
                const bool first =
                    rawstor_object_uuid_nil(current.config.revision) &&
                    !rawstor_object_uuid_nil(value.config.revision);
                if ((current.config.epoch > c.epoch() &&
                     transport.observed_epoch > c.epoch()) ||
                    (!first && !rawstor_object_same_membership(
                                   &current.config, &value.config, 0
                               ))) {
                    if (current.config.epoch > c.epoch()) {
                        _expect_membership(current);
                    }
                    foreign = current;
                    return std::nullopt;
                }
                auto proposed = value;
                if (proposed.config.resync_owner != 0 &&
                    proposed.config.resync_owner ==
                        current.config.resync_owner) {
                    proposed.config.resync_renewal = std::max(
                        proposed.config.resync_renewal,
                        current.config.resync_renewal
                    );
                }
                if (proposed.config.resync_owner != 0 &&
                    proposed.config.resync_owner == transport.observed_owner) {
                    // Role recovery can clear ownership in `current`, but
                    // reinstating that owner must retain its latest renewal.
                    proposed.config.resync_renewal = std::max(
                        proposed.config.resync_renewal,
                        transport.observed_renewal
                    );
                }
                // A sync set the register has started since this value was
                // made stays.
                if (current.config.sync_history[1] ==
                    proposed.config.sync_history[0]) {
                    memcpy(
                        proposed.config.sync_history,
                        current.config.sync_history,
                        sizeof(proposed.config.sync_history)
                    );
                }
                if (proposed.config.epoch <= current.config.epoch &&
                    (proposed.roles != current.roles || first)) {
                    if (current.config.epoch == UINT64_MAX) {
                        RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
                    }
                    proposed.config.epoch = current.config.epoch + 1;
                }
                proposed.config.epoch =
                    std::max(proposed.config.epoch, current.config.epoch);
                return proposed;
            }
        );
        value = decided;
    } catch (const std::system_error& e) {
        if (e.code().value() != EHOSTUNREACH) {
            throw;
        }
        unreachable = true;
    }
    if (unreachable) {
        co_await _lose_quorum();
    }
    if (foreign) {
        _expect_membership(*foreign);
        {
            std::lock_guard<std::mutex> guard(c.mutex());
            _adopt_locked(*foreign);
        }
        value = *foreign;
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    for (size_t i = 0; i < _members.size(); ++i) {
        // A leaving member is out of the set already.
        if (transport.failed[i] && !c.leaving(i)) {
            failed.push_back(i);
        }
    }
}

/*
 * Takes over a configuration another writer decided, with _control->mutex()
 * held: the members it excludes turn STALE here too (this process' sessions
 * to them are dropped, as for any exclusion), the one it names syncing is
 * duplicated onto, and a resync this process runs for a member the decision
 * does not name syncing ends. A membership whose quorums this writer cannot
 * count is not taken over: it pauses the writer's acknowledgements, as a lost
 * quorum does.
 */
void Chunk::_adopt_locked(const MirrorConfig& v) {
    MirrorControl& c = *_control;
    if (!membership_supported(v.config, _members.size())) {
        rawstd_error("Unsupported chunk membership\n");
        c.freeze_locked();
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    c.set_voters(voters_of(_members.size(), v.config, [&](size_t i) {
        return _voter_config(i, v.config);
    }));
    std::vector<bool> usable(_members.size());
    for (size_t i = 0; i < _members.size(); ++i) {
        usable[i] = _members[i].slot && _members[i].reachable;
    }
    for (size_t i : c.adopt_decided_locked(v, usable)) {
        _members[i].reachable = false;
    }
    MirrorResync* r = c.resync_locked();
    if (r != nullptr && r->announced() && !r->committing() &&
        (v.config.resync_owner != c.resync_owner_locked() ||
         (r->heal() ? !c.healing_locked(r->member())
                    : _state(r->member()) != MemberState::SYNCING))) {
        _resync_abort_locked(
            r->generation(), "another writer decided the configuration"
        );
    }
}

/*
 * Reads the chunk's configuration from the register, with the transition
 * lock held, and takes it over.
 */
rawstd::Task<void> Chunk::_adopt() {
    MirrorControl& c = *_control;
    RegisterTransport transport{
        *this, std::vector<bool>(_members.size(), true),
        std::vector<bool>(_members.size(), false)
    };
    MirrorConfig decided;
    bool unreachable = false;
    try {
        decided = co_await c.proposer().change(
            transport,
            [&](const MirrorConfig& current) -> std::optional<MirrorConfig> {
                if (current.config.epoch > c.epoch()) {
                    _expect_membership(current);
                }
                return std::nullopt;
            }
        );
    } catch (const std::system_error& e) {
        if (e.code().value() != EHOSTUNREACH) {
            throw;
        }
        unreachable = true;
    }
    if (unreachable) {
        co_await _lose_quorum();
    }
    std::lock_guard<std::mutex> guard(c.mutex());
    if (decided.config.epoch > c.epoch_locked()) {
        _adopt_locked(decided);
    }
}

/*
 * The copies a move leaves are released once it is over, and their OST may be
 * gone: a chunk that has not looked since then finds no one to ask among its
 * members. The MDS knows.
 */
rawstd::Task<bool> Chunk::_moved_away() {
    MirrorControl& c = *_control;
    if (!_mds || superseded()) {
        co_return superseded();
    }
    try {
        const mds::WireChunkMembership published = co_await _resolve_membership(
            _queue, *_mds, _id, _offset, RawstdUUID{}
        );
        const RawstdUUID known = c.revision();
        if (rawstd_uuid_cmp(&published.membership.revision, &known) == 0) {
            co_return false;
        }
    } catch (const std::system_error& e) {
        rawstd_warning("Failed to ask the MDS about the chunk: %s\n", e.what());
        co_return false;
    }
    rawstd_info("The chunk's membership changed: it is opened anew\n");
    c.set_superseded();
    co_return true;
}

rawstd::Task<void> Chunk::_lose_quorum() {
    if (!co_await _moved_away()) {
        std::lock_guard<std::mutex> guard(_control->mutex());
        _control->freeze_locked();
    }
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

/*
 * The members of a Chunk stay the ones it was opened on. A register that names
 * another membership -- other members, or other voters among them -- is not
 * taken over: the chunk is superseded and the transition refused (EIO), and
 * whoever holds the Chunk opens the chunk anew.
 */
void Chunk::_expect_membership(const MirrorConfig& v) {
    MirrorControl& c = *_control;
    RawstdUUID revision;
    memcpy(&revision, v.config.revision, sizeof(revision));
    if (rawstd_uuid_is_nil(&revision)) {
        return;
    }
    const RawstdUUID known = c.revision();
    if (rawstd_uuid_cmp(&revision, &known) == 0) {
        return;
    }
    if (_mds) {
        rawstd_info("The chunk's membership changed: it is opened anew\n");
    } else {
        rawstd_error(
            "The chunk's membership changed and cannot be followed: "
            "writes are not acknowledged\n"
        );
    }
    c.set_superseded();
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

rawstd::Task<mds::WireChunkMembership> Chunk::_resolve_membership(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    uint64_t offset, const RawstdUUID& revision
) {
    std::unique_ptr<Slot> slot = co_await Slot::create(queue, mds);
    mds::WireChunkMembership ret;
    std::exception_ptr error;
    try {
        ret = co_await slot->resolve_membership(id, offset, revision);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

const RawstorObjectConfig*
Chunk::_voter_config(size_t index, const RawstorObjectConfig& config) const {
    if (index < _record_configs.size() &&
        !rawstor_object_uuid_nil(config.revision) &&
        same_set(_record_configs[index].source, config.source)) {
        return &_record_configs[index];
    }
    return _members[index].reachable ? &_members[index].meta.config : nullptr;
}

bool Chunk::_below_write_quorum(const std::vector<bool>& votes) const {
    return !_control->voters()->decided(votes);
}

std::vector<bool> Chunk::_quorum_members() const {
    std::vector<bool> ret = _in_sync_members();
    for (size_t i = 0; i < _members.size(); ++i) {
        ret[i] = ret[i] || (_members[i].reachable && _control->leaving(i));
    }
    return ret;
}

std::vector<bool> Chunk::_in_sync_members() const {
    std::vector<bool> ret(_members.size(), false);
    for (size_t i = 0; i < _members.size(); ++i) {
        ret[i] = _state(i) == MemberState::IN_SYNC;
    }
    return ret;
}

// The membership `request` names, as the copy `member` records it: the copy
// keeps its own `member` bits when it already holds those sets, and a value
// that makes every member a voter of a settled membership makes this one. A
// replacement that holds nothing is no voter until the membership says so:
// its bit is not told by the other copies.
void Chunk::_own_membership(RawstorObjectConfig& request, size_t index) const {
    if (rawstor_object_uuid_nil(request.revision)) {
        return;
    }
    const RawstorObjectConfig& held = _members[index].meta.config;
    const auto voters = _control->voters();
    const bool everyone =
        request.phase == RAWSTOR_OBJECT_PHASE_SETTLED &&
        static_cast<size_t>(request.source.data) + request.source.witnesses ==
            _members.size();
    request.source.member =
        everyone || voters->source_voter(request.source, index) ||
                (same_set(held.source, request.source) &&
                 held.source.member == 1)
            ? 1
            : 0;
    request.target.member = voters->target_voter(request.target, index) ||
                                    (same_set(held.target, request.target) &&
                                     held.target.member == 1)
                                ? 1
                                : 0;
}

// Takes the voters from the members' own records again, for the membership the
// chunk is at: a member back from an outage, or one a decision has just
// written, may name itself a voter where it did not.
void Chunk::_refresh_voters() {
    _control->refresh_voters(
        _members.size(), [&](size_t i, const RawstorObjectConfig& config) {
            return _voter_config(i, config);
        }
    );
}

/*
 * Whether the copies of `sync_id` decide the lineage when the histories do not
 * join up: they are more than half of all the members, and every other
 * in-sync candidate is at a strictly lower epoch than each of them. Every
 * acknowledged write after that epoch went through a majority, which shares a
 * member with these copies, so the others hold nothing the majority lacks:
 * they fell behind further than the history reaches. An equal or higher epoch
 * may hold writes the majority lacks, and stays a split brain.
 */
bool Chunk::_leads_by_majority(
    const std::vector<MemberState>& state, uint64_t sync_id
) const noexcept {
    std::vector<bool> votes(_members.size(), false);
    uint64_t lowest = std::numeric_limits<uint64_t>::max();
    uint64_t others = 0;
    for (size_t i = 0; i < _members.size(); ++i) {
        if (state[i] != MemberState::IN_SYNC ||
            _members[i].meta.config.sync_history[0] == 0) {
            continue;
        }
        const uint64_t epoch = _members[i].meta.config.epoch;
        if (_members[i].meta.config.sync_history[0] == sync_id) {
            votes[i] = true;
            lowest = std::min(lowest, epoch);
        } else {
            others = std::max(others, epoch);
        }
    }
    return !_below_write_quorum(votes) && others < lowest;
}

/*
 * Metadata comparison (docs/mirroring.md, comparison rules):
 * - SYNCING copies are untrusted (interrupted resync) and always stale.
 * - sync_id 0 marks a legacy copy: in-sync when the whole set is legacy,
 *   stale next to any established sync set.
 * - the newest sync_id is the one that has every other observed sync_id in
 *   its history; copies with an older sync_id are stale.
 * - disjoint histories are decided by a majority at a strictly higher epoch
 *   (the others fell behind past the history); without one they mean split
 *   brain: unreachable through automatic paths, so refuse the open.
 * - all copies DIRTY with the same sync_id (client crash, case F5): they
 *   diverge only in unacknowledged regions and all stay in the set; the
 *   first CLEAN one (else the first) is the reference the others are
 *   healed from, and reads are served from it meanwhile.
 */
void Chunk::_initialize_version() {
    std::vector<MemberState> state(_members.size(), MemberState::STALE);
    MirrorConfig configuration{};
    configuration.roles.resize(_members.size(), RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    uint64_t size = 0;
    size_t copies = 0;
    size_t reachable = 0;
    for (size_t i = 0; i < _members.size(); ++i) {
        const Member& m = _members[i];
        if (m.witness) {
            continue;
        }
        ++copies;
        if (!m.reachable || m.recreated) {
            continue;
        }
        state[i] = MemberState::IN_SYNC;
        configuration.roles[i] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        // Reads are stamped with an epoch no copy's record is above.
        configuration.config.epoch =
            std::max(configuration.config.epoch, m.meta.config.epoch);
        size = reachable ? std::min<uint64_t>(size, m.meta.spec.size)
                         : m.meta.spec.size;
        ++reachable;
    }
    // As the live chunk, a minority of the copies is served only forced.
    if (!_skip_quorum && reachable * 2 <= copies) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
    if (reachable == 0) {
        rawstd_error("No copy of the version to serve from\n");
        RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
    }

    MirrorControl& c = *_control;
    std::lock_guard<std::mutex> guard(c.mutex());
    c.set_voters(Voters(_members.size()));
    c.initialize_locked(state, size, configuration, 0);
}

void Chunk::_reconcile_sync_set() {
    std::vector<MemberState> state(_members.size());
    for (size_t i = 0; i < _members.size(); ++i) {
        state[i] = (_members[i].reachable && !_members[i].recreated &&
                    !_control->leaving(i))
                       ? MemberState::IN_SYNC
                       : MemberState::STALE;
    }

    for (size_t i = 0; i < _members.size(); ++i) {
        const Member& m = _members[i];
        bool syncing = m.meta.config.role == RAWSTOR_OBJECT_MEMBER_SYNCING;
        if (m.reachable && syncing) {
            rawstd_warning(
                "Mirror member with interrupted resync is stale: %s\n",
                _member_str(m).c_str()
            );
            state[i] = MemberState::STALE;
        }
    }

    std::vector<uint64_t> ids;
    for (size_t i = 0; i < _members.size(); ++i) {
        uint64_t sync_id = _members[i].meta.config.sync_history[0];
        if (state[i] != MemberState::IN_SYNC || sync_id == 0) {
            continue;
        }
        if (std::find(ids.begin(), ids.end(), sync_id) == ids.end()) {
            ids.push_back(sync_id);
        }
    }

    uint64_t newest = 0;

    if (!ids.empty()) {
        size_t dominators = 0;
        for (uint64_t x : ids) {
            bool dominates = true;
            for (uint64_t y : ids) {
                if (y == x) {
                    continue;
                }
                bool found = false;
                for (const Member& m : _members) {
                    if (m.meta.config.sync_history[0] == x &&
                        in_history(m.meta.config, y)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    dominates = false;
                    break;
                }
            }
            if (dominates) {
                newest = x;
                ++dominators;
            }
        }

        if (dominators != 1) {
            dominators = 0;
            newest = 0;
            for (uint64_t x : ids) {
                if (_leads_by_majority(state, x)) {
                    newest = x;
                    ++dominators;
                }
            }
        }

        if (dominators != 1) {
            rawstd_error(
                "Mirror members carry disjoint write histories (split brain); "
                "refusing to open\n"
            );
            RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
        }

        for (size_t i = 0; i < _members.size(); ++i) {
            if (state[i] == MemberState::IN_SYNC &&
                _members[i].meta.config.sync_history[0] != newest) {
                rawstd_warning(
                    "Stale mirror member excluded from the set: %s\n",
                    _member_str(_members[i]).c_str()
                );
                state[i] = MemberState::STALE;
            }
        }
    }

    uint64_t epoch = 0;
    uint64_t size = 0;
    const uint64_t* sync_history = nullptr;
    for (size_t i = 0; i < _members.size(); ++i) {
        const Member& m = _members[i];
        if (state[i] != MemberState::IN_SYNC) {
            continue;
        }
        if (m.meta.config.epoch > epoch) {
            epoch = m.meta.config.epoch;
        }
        /*
         * All surviving IN_SYNC members report the same logical size by
         * now (all reachable members agreed on their persisted shape); take
         * the minimum only as a defensive fallback.
         */
        if (size == 0 || m.meta.spec.size < size) {
            size = m.meta.spec.size;
        }
        if (sync_history == nullptr) {
            sync_history = m.meta.config.sync_history;
        }
    }

    // The same configuration and membership eligibility apply to all roles.
    const RawstorObjectConfig* current = nullptr;
    const RawstorObjectBallot* current_ballot = nullptr;
    for (size_t i = 0; i < _members.size(); ++i) {
        if (state[i] == MemberState::IN_SYNC &&
            (!current || _members[i].meta.config.epoch > current->epoch ||
             (_members[i].meta.config.epoch == current->epoch &&
              std::pair(
                  _members[i].meta.accepted.counter,
                  _members[i].meta.accepted.proposer
              ) >
                  std::pair(
                      current_ballot->counter, current_ballot->proposer
                  )))) {
            current = &_members[i].meta.config;
            current_ballot = &_members[i].meta.accepted;
        }
    }
    if (current) {
        sync_history = current->sync_history;
    }
    // No member in the set: the sync set stays blank.
    const uint64_t blank_history[RAWSTOR_OBJECT_SYNC_HISTORY] = {};
    if (sync_history == nullptr) {
        sync_history = blank_history;
    }
    const uint64_t sync_id = sync_history[0];
    // A membership this writer cannot count quorums for is not served,
    // except to a forced read-only open, which needs no quorum.
    for (const Member& m : _members) {
        if (!_skip_quorum && m.reachable &&
            !membership_supported(m.meta.config, _members.size())) {
            rawstd_error("Unsupported chunk membership\n");
            RAWSTD_THROW_SYSTEM_ERROR(EOPNOTSUPP);
        }
    }
    // The members that count are the voters of the membership the newest
    // value records.
    _control->set_voters(
        current ? voters_of(
                      _members.size(), *current,
                      [&](size_t i) { return _voter_config(i, *current); }
                  )
                : Voters(_members.size())
    );
    // A configuration only some members recorded, too few of them whatever the
    // unreachable ones hold, was never decided: the members behind it stay.
    bool undecided = false;
    if (current) {
        std::vector<bool> holders(_members.size(), false);
        std::vector<bool> heard(_members.size(), false);
        for (size_t i = 0; i < _members.size(); ++i) {
            const Member& m = _members[i];
            holders[i] = m.reachable && member_has_config(m.meta, *current);
            heard[i] = m.reachable && !m.recreated;
        }
        undecided = undecided_config(*_control->voters(), holders, heard);
    }
    auto behind_in_sync = [&](const Member& m) {
        return (undecided || m.witness) &&
               member_behind_in_sync(m.meta, *current);
    };
    size_t data_sources = 0;
    for (size_t i = 0; i < _members.size(); ++i) {
        if (state[i] != MemberState::IN_SYNC) {
            continue;
        }
        if (!current || (!member_matches_config(_members[i].meta, *current) &&
                         !behind_in_sync(_members[i]))) {
            state[i] = MemberState::STALE;
        } else {
            data_sources +=
                !_members[i].witness &&
                _members[i].meta.config.role != RAWSTOR_OBJECT_MEMBER_HEALING;
        }
    }
    std::vector<bool> reachable(_members.size(), false);
    for (size_t i = 0; i < _members.size(); ++i) {
        const Member& member = _members[i];
        const RawstorObjectConfig& own = member.meta.config;
        if (!member.reachable || member.recreated ||
            (newest != 0 && own.sync_history[0] == 0) ||
            (current && own.sync_history[0] == current->sync_history[0] &&
             !member_has_config(member.meta, *current) &&
             !behind_in_sync(member))) {
            continue;
        }
        reachable[i] = true;
    }
    if (!_skip_quorum && _below_write_quorum(reachable)) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
    }
    if (data_sources == 0) {
        rawstd_error("No trusted data member to serve from\n");
        RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
    }

    /*
     * sync_id changes only with the membership of the set (a rejoin
     * moves it too, _resync_finish()). A member whose own record already
     * proves it stale -- an ancestor or blank sync_id, or SYNCING -- was
     * excluded by an earlier change, and reopening without it changes
     * nothing. An unreachable member's copy may still carry the current
     * sync_id and read as in-sync at the next open: the dirty gate records
     * its exclusion with a new sync_id before the first write.
     */
    size_t unrecorded_stale = 0;
    for (size_t i = 0; i < _members.size(); ++i) {
        const Member& m = _members[i];
        if (state[i] == MemberState::IN_SYNC || _control->leaving(i)) {
            continue;
        }
        bool syncing = m.meta.config.role == RAWSTOR_OBJECT_MEMBER_SYNCING;
        if (!m.reachable ||
            (m.meta.config.sync_history[0] == sync_id && !syncing)) {
            ++unrecorded_stale;
        }
    }

    /*
     * A writer vanished (case F5): the in-sync data members may differ in
     * its unacknowledged regions. The reference is the first CLEAN one (no
     * writer ever left it half-written), else the first; every other one
     * that is not CLEAN is healed from it while it stays in the set. Not
     * while another session is open for writing on any member (a writable
     * open counts itself in `writers`): the records are then not a verdict
     * about a vanished writer.
     */
    std::vector<size_t> unhealed;
    size_t reference = static_cast<size_t>(-1);
    if (!_readonly) {
        bool other_writers = false;
        for (const Member& m : _members) {
            other_writers |= m.reachable && m.meta.writers > 1;
        }
        auto data = [&](size_t i) {
            return state[i] == MemberState::IN_SYNC && !_members[i].witness &&
                   _members[i].meta.config.role !=
                       RAWSTOR_OBJECT_MEMBER_HEALING;
        };
        // A heal another writer owns is its business. One that was released
        // is taken up here, other writers or not: it was decided already,
        // and its copy takes their writes.
        bool healing = false;
        for (const Member& m : _members) {
            healing |= m.meta.config.role == RAWSTOR_OBJECT_MEMBER_HEALING;
        }
        const bool foreign_heal =
            healing && current && current->resync_owner != 0;
        const bool released_heal = healing && !foreign_heal;
        for (size_t i = 0;
             (!other_writers || released_heal) && i < _members.size(); ++i) {
            if (data(i) &&
                (reference == static_cast<size_t>(-1) ||
                 (_members[reference].meta.state !=
                      RAWSTOR_OBJECT_SYNC_STATE_CLEAN &&
                  _members[i].meta.state == RAWSTOR_OBJECT_SYNC_STATE_CLEAN))) {
                reference = i;
            }
        }
        for (size_t i = 0;
             !foreign_heal && reference != static_cast<size_t>(-1) &&
             i < _members.size();
             ++i) {
            if (state[i] != MemberState::IN_SYNC || _members[i].witness ||
                i == reference) {
                continue;
            }
            if (_members[i].meta.config.role == RAWSTOR_OBJECT_MEMBER_HEALING ||
                (!other_writers &&
                 _members[i].meta.state != RAWSTOR_OBJECT_SYNC_STATE_CLEAN)) {
                unhealed.push_back(i);
            }
        }
    }

    MirrorControl& c = *_control;
    std::lock_guard<std::mutex> guard(c.mutex());
    MirrorConfig configuration{};
    configuration.config.epoch = epoch;
    memcpy(
        configuration.config.sync_history, sync_history,
        sizeof(configuration.config.sync_history)
    );
    configuration.config.resync_owner = current ? current->resync_owner : 0;
    configuration.config.resync_renewal = current ? current->resync_renewal : 0;
    if (current) {
        copy_membership(configuration.config, *current);
    }
    if (!_record_configs.empty() &&
        rawstor_object_uuid_nil(configuration.config.revision)) {
        // No membership is recorded in the register yet: the first value
        // decided carries the one the MDS published.
        const RawstorObjectConfig& record = _record_configs.front();
        memcpy(
            configuration.config.revision, record.revision,
            sizeof(record.revision)
        );
        configuration.config.phase = record.phase;
        configuration.config.source = record.source;
        configuration.config.source.member = 0;
    }
    configuration.roles.resize(_members.size());
    for (size_t i = 0; i < state.size(); ++i) {
        configuration.roles[i] =
            state[i] == MemberState::IN_SYNC
                ? (_members[i].meta.config.role == RAWSTOR_OBJECT_MEMBER_HEALING
                       ? RAWSTOR_OBJECT_MEMBER_HEALING
                       : RAWSTOR_OBJECT_MEMBER_IN_SYNC)
                : RAWSTOR_OBJECT_MEMBER_EXCLUDED;
        // A named resync stays untrusted but follows its owner until the
        // lease expires. A new open must duplicate writes, not restart it.
        const Member& member = _members[i];
        if (current && current->resync_owner != 0 && member.reachable &&
            !member.recreated &&
            member.meta.config.role == RAWSTOR_OBJECT_MEMBER_SYNCING &&
            member_has_config(member.meta, *current)) {
            state[i] = MemberState::SYNCING;
            configuration.roles[i] = RAWSTOR_OBJECT_MEMBER_SYNCING;
        }
    }
    c.initialize_locked(state, size, configuration, unrecorded_stale);
    if (!_record_configs.empty()) {
        c.set_voters(
            voters_of(_members.size(), configuration.config, [&](size_t i) {
                return _voter_config(i, configuration.config);
            })
        );
    }
    for (const Member& member : _members) {
        c.proposer().observe(
            {member.meta.promised.counter, member.meta.promised.proposer}
        );
        c.proposer().observe(
            {member.meta.accepted.counter, member.meta.accepted.proposer}
        );
    }
    c.set_unhealed_locked(unhealed, reference);
    // Only now, with everything taken over, may writes go on.
    if (c.frozen()) {
        c.complete_recovery_locked();
    }
}

rawstd::Task<std::vector<rawstd::URI>> Chunk::current_copies(
    rawio::Queue& queue, const std::vector<rawstd::URI>& locations,
    const RawstdUUID& id, uint64_t offset, std::optional<rawstd::URI> mds,
    const RawstdUUID& published
) {
    std::unique_ptr<Chunk> chunk = co_await create(
        queue, locations, id, offset, RAWSTOR_READONLY, RawstdUUID{},
        std::move(mds), published
    );
    std::vector<rawstd::URI> ret;
    for (size_t i = 0; i < chunk->_members.size(); ++i) {
        if (!chunk->_members[i].witness &&
            chunk->_state(i) == MemberState::IN_SYNC &&
            !chunk->_control->healing(i)) {
            ret.push_back(chunk->locations()[i]);
        }
    }
    co_await chunk->close(false);
    co_return ret;
}

const std::vector<rawstd::URI>& Chunk::locations() const noexcept {
    return _control->locations();
}

rawstd::Task<std::unique_ptr<Chunk>> Chunk::reopen() const {
    const int flags =
        (_readonly ? RAWSTOR_READONLY : 0) | (_skip_quorum ? RAWSTOR_FORCE : 0);
    // From the members this one has: the open follows what their registers
    // name.
    co_return co_await create(
        _queue, locations(), _id, _offset, flags, RawstdUUID{}, _mds,
        RawstdUUID{}, 0, std::nullopt, this
    );
}

bool Chunk::superseded() const noexcept {
    return _control && _control->superseded();
}

rawstd::Task<void> Chunk::_with_dirty() {
    if (superseded()) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    if (_members.size() == 1) {
        co_return;
    }

    // Gate has no queue of its own: several writers woken by one end()
    // must not each start a barrier.
    while (_meta_gate.running()) {
        co_await _meta_gate.settle();
    }

    if (_control->frozen()) {
        // It may have moved away since it froze, or while the MDS could not
        // be asked. The writes of a whole queue get here together: one asks,
        // the others wait for the answer.
        if (_frozen_gate.running()) {
            co_await _frozen_gate.settle();
        } else {
            _frozen_gate.begin();
            struct Asked {
                rawstd::Gate& gate;
                ~Asked() { gate.end(); }
            } asked{_frozen_gate};
            co_await _moved_away();
        }
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    co_await _connect_missing();

    // A reachable stale copy can restore the quorum through resync.
    // Do not freeze its source while that copy is still being filled.
    MirrorControl& c = *_control;
    co_await c.wait_resync(_queue, [&]() {
        return _closing || c.frozen() || c.resync_locked() == nullptr ||
               !_below_write_quorum(_in_sync_members());
    });
    while (_meta_gate.running()) {
        co_await _meta_gate.settle();
    }
    if (!c.dirty()) {
        co_await _run_dirty_barrier();
    }
}

/*
 * Records DIRTY on every current member before the first write or repair.
 * An unrecorded membership change or a legacy set also gets a new identity.
 * Reopening the same membership keeps its identity. The transition lock
 * makes this one barrier for all writer queues sharing the control.
 */
rawstd::Task<void> Chunk::_run_dirty_barrier() {
    MirrorControl& c = *_control;

    _meta_gate.begin();
    try {
        co_await _lock();
    } catch (...) {
        _meta_gate.end();
        throw;
    }

    try {
        if (!c.dirty()) {
            bool bump = false;
            {
                std::lock_guard<std::mutex> guard(c.mutex());
                bump = c.needs_new_identity_locked();
            }

            co_await _record(bump, 0);
        }

        if (c.frozen()) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
    } catch (...) {
        _unlock();
        _meta_gate.end();
        throw;
    }

    _unlock();
    _meta_gate.end();
}

std::string Chunk::_member_str(const Member& m) const {
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&_id, &uuid_string);
    std::ostringstream oss;
    oss << std::hex << _offset;
    return rawstd::URI(rawstd::URI(m.location, uuid_string), oss.str()).str();
}

/*
 * Excludes members from the mirror set. The members turn LEAVING at once:
 * no I/O is served from them, and every write that skips them waits here
 * for their exclusion to be recorded. While DIRTY the exclusion must be
 * durably recorded on the survivors (epoch bump, new sync_id) before any
 * dependent write is acknowledged (docs/mirroring.md, case F1). While
 * CLEAN nothing acknowledged can be lost, so the recording is deferred to
 * the dirty gate. Called with no members, it only waits for the
 * exclusions other Chunks started.
 */
rawstd::Task<void> Chunk::_degrade(std::vector<size_t> idxs) {
    MirrorControl& c = *_control;

    {
        std::lock_guard<std::mutex> guard(c.mutex());
        for (size_t idx : idxs) {
            if (_state(idx) == MemberState::IN_SYNC) {
                rawstd_warning(
                    "Mirror member degraded: %s\n",
                    _member_str(_members[idx]).c_str()
                );
                _control->begin_exclusion_locked(idx);
            }
        }
    }
    // The reconnect probe brings the member back for a resync.
    for (size_t idx : idxs) {
        _members[idx].reachable = false;
    }

    // Gate has no queue of its own: re-check after every wake-up.
    while (_any_leaving() && !c.frozen()) {
        if (_meta_gate.running()) {
            co_await _meta_gate.settle();
            continue;
        }

        _meta_gate.begin();
        try {
            co_await _lock();
        } catch (...) {
            _meta_gate.end();
            throw;
        }

        try {
            if (c.dirty()) {
                if (_any_leaving()) {
                    co_await _record(true, 0);
                }
            } else {
                std::lock_guard<std::mutex> guard(c.mutex());
                for (size_t i = 0; i < _members.size(); ++i) {
                    if (_state(i) == MemberState::LEAVING) {
                        c.exclude_locked(i, true);
                    }
                }
            }
        } catch (...) {
            _unlock();
            _meta_gate.end();
            throw;
        }

        _unlock();
        _meta_gate.end();
    }

    if (c.frozen()) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

/*
 * Decides the sync configuration through the register, with the transition
 * lock held. The in-sync members take part. When `joining`, the member a
 * resync is bringing back takes the decided value once this process has
 * moved to it: the writes it duplicates onto the member never carry an
 * epoch below the member's. A member that fails the request is excluded:
 * recorded by the very sync_id it now lacks when `bump`, pending otherwise.
 * Whether the joining member took the decision is reported in `joined`; its
 * failure is left to the caller.
 */
rawstd::Task<void>
Chunk::_record(bool bump, size_t joining, bool* joined, bool renew) {
    MirrorControl& c = *_control;
    MirrorConfig configuration;
    {
        std::lock_guard<std::mutex> guard(c.mutex());
        configuration = c.configuration_locked(bump, joining > 0, renew);
    }
    if (joined != nullptr) {
        *joined = joining > 0;
    }
    size_t joiner = _members.size();
    bool joiner_votes = false;
    // Whether the resync the member rejoins by has ended meanwhile; with
    // c.mutex() held.
    const auto rejoin_ended = [&] {
        MirrorResync* r = c.resync_locked();
        return r == nullptr ||
               (_state(r->member()) != MemberState::SYNCING && !r->heal());
    };
    size_t refusals = 0;
    for (;;) {
        bool publish = false;
        std::vector<size_t> targets, leaving;
        std::vector<bool> accepting(_members.size(), false);
        std::vector<bool> present(_members.size(), false);
        {
            std::lock_guard<std::mutex> guard(c.mutex());
            for (size_t i = 0; i < _members.size(); ++i) {
                if (_state(i) == MemberState::IN_SYNC) {
                    targets.push_back(i);
                    accepting[i] = true;
                    present[i] = true;
                } else if (_state(i) == MemberState::SYNCING &&
                           c.resync_locked() == nullptr) {
                    // Observe the foreign copy's role when recovering its
                    // owner's decision; it contributes no write vote.
                    accepting[i] = true;
                } else if (_state(i) == MemberState::LEAVING) {
                    leaving.push_back(i);
                    configuration.roles[i] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
                } else if (_state(i) == MemberState::STALE) {
                    configuration.roles[i] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
                    accepting[i] = present[i] = c.leaving_locked(i);
                }
            }
            if (joining && rejoin_ended()) {
                joining = 0;
            }
            if (joining) {
                joiner = c.resync_locked()->member();
                // Without a majority among the members already in the set
                // the joiner takes part in the decision itself. No write
                // goes on then, for a write quorum is lacking.
                joiner_votes =
                    c.resync_locked()->heal() || _below_write_quorum(present);
                accepting[joiner] = joiner_votes;
                present[joiner] = true;
            }
            if (targets.empty() || _below_write_quorum(present)) {
                c.freeze_locked();
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
        }
        std::vector<size_t> failed;
        bool already = false;
        try {
            co_await _decide(configuration, accepting, failed);
        } catch (const std::system_error& e) {
            if (e.code().value() != ESTALE) {
                throw;
            }
            // Another writer decided meanwhile and its configuration is
            // taken over: the change is made on top of it, unless it is
            // there already.
            std::lock_guard<std::mutex> guard(c.mutex());
            // Settled before the record is rebuilt: one still joining names
            // no owner, and would erase that of another writer's run.
            if (joining && rejoin_ended()) {
                joining = 0;
            }
            configuration = c.configuration_locked(bump, joining > 0, renew);
            if (bump && joining == 0 && c.decided_roles_locked(configuration)) {
                already = true;
            } else {
                continue;
            }
        }
        if (already) {
            co_return;
        }
        {
            std::lock_guard<std::mutex> guard(c.mutex());
            if (joined != nullptr) {
                *joined = joining > 0;
            }
            for (size_t i : targets) {
                if (_state(i) != MemberState::IN_SYNC &&
                    std::find(failed.begin(), failed.end(), i) ==
                        failed.end()) {
                    failed.push_back(i);
                }
            }
            if (failed.empty()) {
                if (joining && rejoin_ended()) {
                    // The rejoin was aborted while these records were in
                    // flight. Record its exclusion before acknowledging.
                    joining = 0;
                } else {
                    c.record_transition_locked(configuration, leaving, bump);
                    c.complete_dirty_barrier_locked();
                    if (!joining || joiner_votes) {
                        co_return;
                    }
                    publish = true;
                }
            }
            for (size_t i : failed) {
                c.begin_exclusion_locked(i);
                _members[i].reachable = false;
            }
        }
        if (publish) {
            // A higher promise is a register conflict, not a failed copy.
            // Re-decide above it before publishing the completed rejoin.
            const auto decided = c.proposer().decided();
            std::vector<bool> accepting(_members.size(), false);
            accepting[joiner] = true;
            RegisterTransport transport{
                *this, accepting, std::vector<bool>(_members.size(), false)
            };
            bool taken = false;
            bool retry = false;
            try {
                const auto reply = co_await transport.accept(
                    joiner, *decided, configuration, {}
                );
                taken = reply.ok;
                if (!taken && *decided < reply.state.promised() &&
                    refusals < 16) {
                    c.proposer().observe(reply.state.promised());
                    c.proposer().observe(reply.state.accepted());
                    ++refusals;
                    retry = true;
                }
            } catch (const std::system_error&) {
            }
            if (retry) {
                co_await transport.backoff(refusals);
                continue;
            }
            if (!taken && joined != nullptr) {
                *joined = false;
            }
            co_return;
        }
        ++configuration.config.epoch;
        begin_sync_set(configuration.config);
        bump = true;
    }
}

/*
 * Online resync of one member (docs/mirroring.md, resync algorithm): a
 * needs-copy bitmap over fixed chunks, client writes duplicated onto the
 * SYNCING member (a write fully covering a chunk clears its bit), and a
 * sweeper copying one chunk at a time from an in-sync source, mutually
 * exclusive with client writes per chunk.
 */
/*
 * What one mirrored write registered with the resync: whether it is
 * tracked (its regions count as in flight), the resync it was tracked
 * under, the SYNCING member it is duplicated onto, and the attach epoch it
 * started under (see _resync_untracked).
 */
struct Chunk::ResyncTicket {
    bool tracked = false;
    uint64_t generation = 0;
    ssize_t syncing = -1;
    uint64_t epoch = 0;
};

struct Chunk::FanOutWriteState {
    size_t result = static_cast<size_t>(-1);
    bool any_success = false;
    std::vector<size_t> failed;
    // The members in `failed` that answered and refused the request
    // itself, rather than being out of reach.
    std::vector<size_t> refused;
    bool has_syncing = false;
    bool syncing_ok = false;
    // A member refused the write for an epoch below its own that no
    // transition of this process explains: another writer decided a new
    // configuration, to be taken over before the write is repeated.
    bool stale = false;
};

rawstd::Task<void> Chunk::_fan_out_write_one(
    size_t idx, std::function<rawstd::Task<size_t>(Slot&)> issue,
    std::shared_ptr<FanOutWriteState> st
) {
    for (;;) {
        uint64_t epoch = _epoch();
        try {
            size_t result = co_await issue(*_members[idx].slot);
            st->any_success = true;
            st->result = std::min(st->result, result);
            co_return;
        } catch (const std::system_error& e) {
            if (e.code().value() != ESTALE) {
                st->failed.push_back(idx);
                if (is_permanent_backend_error(e.code().value())) {
                    st->refused.push_back(idx);
                }
                co_return;
            }
        }
        // This process may have raised the copy's epoch while its shared
        // configuration is still being persisted. Finish that transition
        // before retrying with the new epoch. If nothing changed, the
        // epoch is another writer's.
        co_await _lock();
        uint64_t current = _epoch();
        _unlock();
        if (current == epoch) {
            st->stale = true;
            co_return;
        }
    }
}

// The write duplicated onto the SYNCING member (docs/mirroring.md, online
// resync): its own success/failure never affects the caller's
// acknowledgement (`st->failed`/`any_success` stay untouched) -- a
// failure here instead aborts the resync, checked by the caller once
// every member (this one included) has settled.
rawstd::Task<void> Chunk::_fan_out_write_syncing_one(
    size_t idx, size_t expected_size,
    std::function<rawstd::Task<size_t>(Slot&)> issue,
    std::shared_ptr<FanOutWriteState> st
) {
    try {
        size_t result = co_await issue(*_members[idx].slot);
        st->syncing_ok = result == expected_size;
    } catch (const std::system_error& e) {
        rawstd_error("%s\n", strerror(e.code().value()));
        st->syncing_ok = false;
    }
}

// The write duplicated onto a member another writer is bringing back: it
// is not this process' resync to abort, so a failure excludes the member
// like any other failed write, and the resync it belongs to ends with that.
rawstd::Task<void> Chunk::_fan_out_write_follower_one(
    size_t idx, size_t expected_size,
    std::function<rawstd::Task<size_t>(Slot&)> issue,
    std::shared_ptr<FanOutWriteState> st
) {
    try {
        size_t result = co_await issue(*_members[idx].slot);
        if (result != expected_size) {
            st->failed.push_back(idx);
        }
    } catch (const std::system_error& e) {
        if (e.code().value() == ESTALE) {
            st->stale = true;
        } else {
            rawstd_error("%s\n", strerror(e.code().value()));
            st->failed.push_back(idx);
        }
    }
}

/*
 * Mirrored write fan-out: the operation is acknowledged only after it
 * completed on every in-sync member, or after the failed members -- and any
 * LEAVING one it skipped -- were durably excluded and it completed on all
 * survivors. During a resync the write is also duplicated onto the SYNCING
 * member; its result does not affect the acknowledgement, but a failure
 * aborts the resync. Takes no lock unless a resync is running.
 */
rawstd::Task<size_t> Chunk::_fan_out_write_once(
    uint64_t offset, size_t size,
    std::function<rawstd::Task<size_t>(Slot&)> issue, bool& stale
) {
    // Marks the write failed on every way out but its two co_returns.
    struct Outcome {
        bool& failed;
        bool done = false;
        ~Outcome() {
            if (!done) {
                failed = true;
            }
        }
    } outcome{_write_failed};
    const uint64_t recoveries = _control->recoveries();
    // A recovery takes DIRTY back, and may have since the caller recorded
    // it; a flush (no size) writes nothing.
    if (size != 0) {
        co_await _with_dirty();
    } else {
        co_await _connect_missing();
    }

    // Allocated before the write registers with the resync: nothing below
    // may throw until the guard that unregisters it is in place.
    auto st = std::make_shared<FanOutWriteState>();
    st->failed.reserve(_members.size() + 1);
    std::vector<size_t> idxs;
    idxs.reserve(_members.size());

    ResyncTicket ticket;
    if (_resync_attached != 0 || _control->resync_sequence() != _resync_seen) {
        co_await _resync_enter(offset, size, ticket);
    }
    ticket.epoch = _resync_attach_epoch;
    st->has_syncing = ticket.syncing >= 0;

    // Nothing is sent yet: a chunk recovered meanwhile takes this write on
    // neither the members nor the record it was prepared for.
    if (_control->recoveries() != recoveries ||
        (size != 0 && _members.size() > 1 && !_control->dirty())) {
        if (ticket.tracked) {
            _resync_leave(ticket, offset, size, false, false);
        }
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    bool leaving = false;
    for (size_t i = 0; i < _members.size(); ++i) {
        MemberState s = _state(i);
        if (s == MemberState::IN_SYNC && !_members[i].witness) {
            if (_members[i].slot) {
                idxs.push_back(i);
            } else {
                st->failed.push_back(i);
            }
        } else if (s == MemberState::LEAVING) {
            leaving = true;
        }
    }

    // Members another writer's resync names syncing take this write too.
    std::vector<size_t> followers;
    for (size_t i = 0; i < _members.size(); ++i) {
        if (_state(i) == MemberState::SYNCING && !_members[i].witness &&
            _members[i].slot && (ssize_t)i != ticket.syncing) {
            followers.push_back(i);
        }
    }

    if (idxs.empty()) {
        if (ticket.tracked) {
            _resync_leave(ticket, offset, size, false, false);
        }
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    bool degrade_syncing = false;
    {
        // Settles the write however this block ends, an exception
        // included; before any degrade below, which a resync draining
        // writes must not wait for.
        struct Settle {
            Chunk& chunk;
            const ResyncTicket& ticket;
            uint64_t offset;
            size_t size;
            const FanOutWriteState& st;
            bool& degrade;
            ~Settle() {
                degrade = chunk._write_settle(ticket, offset, size, st);
            }
        } settle{*this, ticket, offset, size, *st, degrade_syncing};

        ++_writes_in_flight;

        size_t n = idxs.size() + (st->has_syncing ? 1 : 0) + followers.size();
        co_await rawstd::gather(n, [&](size_t i) {
            if (i < idxs.size()) {
                return _fan_out_write_one(idxs[i], issue, st);
            }
            if (st->has_syncing && i == idxs.size()) {
                return _fan_out_write_syncing_one(
                    (size_t)ticket.syncing, size, issue, st
                );
            }
            return _fan_out_write_follower_one(
                followers[i - idxs.size() - (st->has_syncing ? 1 : 0)], size,
                issue, st
            );
        });
    }

    if (st->stale) {
        // Nothing of this attempt counts: the caller takes the new
        // configuration over and repeats the write.
        stale = true;
        outcome.done = true;
        co_return 0;
    }

    if (degrade_syncing) {
        // The member is committing its rejoin without this write: once it
        // has joined, it is degraded like any member that failed it.
        uint64_t generation = ticket.generation;
        MirrorControl& c = *_control;
        co_await c.wait_resync(_queue, [&c, generation]() {
            return c.resync_locked() == nullptr ||
                   c.resync_locked()->generation() != generation;
        });
        st->failed.push_back((size_t)ticket.syncing);
    }

    if (st->failed.empty() && !leaving) {
        if (superseded()) {
            // Repeated on the chunk opened anew: no failure of this Chunk.
            outcome.done = true;
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        if (_control->frozen() || _control->recoveries() != recoveries ||
            _below_write_quorum(_quorum_members())) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        outcome.done = true;
        co_return st->result;
    }

    if (!st->any_success) {
        // Every in-sync member failed it. Nothing was acknowledged, and
        // the members that were out of reach, each after its whole retry
        // budget (docs/mirroring.md, F3), leave the set like any failed
        // member: below the write quorum the chunk freezes without
        // contacting them again, so further writes and flushes, close()'s
        // included, fail at once instead of spending another budget each.
        // A member that answered and refused the request itself (no
        // space, no rights, ...) is alive and stays: the refusal may not
        // last. A single copy has no set to leave: its next write tries
        // it again. A chunk moved elsewhere meanwhile takes the write there.
        if (co_await _moved_away()) {
            outcome.done = true;
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        std::vector<size_t> unreachable;
        for (size_t idx : st->failed) {
            if (std::find(st->refused.begin(), st->refused.end(), idx) ==
                st->refused.end()) {
                unreachable.push_back(idx);
            }
        }
        if (_members.size() > 1 && !unreachable.empty()) {
            try {
                co_await _degrade(std::move(unreachable));
            } catch (const std::system_error&) {
            }
        }
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    co_await _degrade(std::move(st->failed));
    if (_control->recoveries() != recoveries) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    outcome.done = true;
    co_return st->result;
}

// A write refused for another writer's epoch takes that writer's decision
// over and starts again, on the members the decision names. What the first
// attempt wrote is written again, to the same place.
rawstd::Task<size_t> Chunk::_fan_out_write(
    uint64_t offset, size_t size,
    std::function<rawstd::Task<size_t>(Slot&)> issue
) {
    unsigned int wait_ms = 1;
    for (size_t attempt = 0; attempt < 16; ++attempt) {
        bool stale = false;
        size_t result =
            co_await _fan_out_write_once(offset, size, issue, stale);
        if (!stale) {
            co_return result;
        }
        const uint64_t before = _epoch();
        co_await _lock();
        try {
            co_await _adopt();
        } catch (...) {
            _unlock();
            throw;
        }
        _unlock();
        if (_epoch() == before && attempt + 1 < 16) {
            // A member refused the epoch before the other writer's decision
            // reached the register: it is being persisted. Give it time
            // rather than spending the attempts at once.
            co_await _queue.timeout(wait_ms * 1000u);
            wait_ms = std::min(wait_ms * 2, 64u);
        }
    }
    // The last adoption may have taken a decision over: write once more
    // on top of it.
    bool stale = false;
    size_t result = co_await _fan_out_write_once(offset, size, issue, stale);
    if (!stale) {
        co_return result;
    }
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

rawstd::Task<size_t> Chunk::_flush_one(Slot& slot) {
    co_await slot.flush(_epoch());
    co_return 0;
}

bool Chunk::_write_settle(
    const ResyncTicket& ticket, uint64_t offset, size_t size,
    const FanOutWriteState& st
) noexcept {
    --_writes_in_flight;

    // A write tracked by an earlier resync also predates this attachment.
    if (ticket.epoch != _resync_attach_epoch && _resync_untracked > 0 &&
        --_resync_untracked == 0) {
        // The last write this Chunk started before it attached to the
        // resync: the sweep may start as far as this Chunk is concerned.
        std::lock_guard<std::mutex> lock(_control->mutex());
        MirrorResync* r = _control->resync_locked();
        if (r != nullptr && r->generation() == _resync_attached) {
            r->settle_before_attach(this);
        }
        _control->wake_resync();
    }
    if (ticket.tracked) {
        return _resync_leave(
            ticket, offset, size, st.has_syncing, st.syncing_ok
        );
    }
    return false;
}

/*
 * Called with _control->mutex() held: once the resync this Chunk is attached to
 * has ended, detaches it. An aborted one leaves the member STALE, and this
 * Chunk's session to it unreachable: the probe brings it back for a later
 * resync.
 */
void Chunk::_resync_follow_locked() noexcept {
    if (_resync_attached == 0) {
        return;
    }
    MirrorResync* r = _control->resync_locked();
    if (r != nullptr && r->generation() == _resync_attached) {
        return;
    }
    if (_state(_resync_idx) == MemberState::STALE) {
        _members[_resync_idx].reachable = false;
    }
    _resync_attached = 0;
}

/*
 * Registers a write with the resync before it is issued: parks while it
 * overlaps the region the sweeper is copying (the copy would otherwise
 * overwrite the fresher data on the member), then counts its regions as in
 * flight and duplicates it onto the SYNCING member -- in one critical
 * section, so the sweeper never picks a region a write is about to reach.
 */
rawstd::Task<void>
Chunk::_resync_enter(uint64_t offset, size_t size, ResyncTicket& ticket) {
    MirrorControl& c = *_control;
    co_await c.wait_resync(_queue, [&]() {
        _resync_seen = c.resync_sequence();
        _resync_follow_locked();
        MirrorResync* r = c.resync_locked();
        if (r == nullptr || r->generation() != _resync_attached) {
            return true;
        }
        if (!r->enter_write(offset, _members[r->member()].witness ? 0 : size)) {
            return false;
        }
        ticket.tracked = true;
        ticket.generation = r->generation();
        if (!r->heal() && !_members[r->member()].witness) {
            ticket.syncing = static_cast<ssize_t>(r->member());
        }
        return true;
    });
}

// Unregisters a tracked write once every member answered it.
bool Chunk::_resync_leave(
    const ResyncTicket& ticket, uint64_t offset, size_t size, bool written,
    bool written_ok
) noexcept {
    MirrorControl& c = *_control;
    bool degrade = false;
    std::lock_guard<std::mutex> lock(c.mutex());
    MirrorResync* r = c.resync_locked();
    if (r != nullptr && r->generation() == ticket.generation) {
        MirrorResync::WriteResult result = r->finish_write(
            offset, _members[r->member()].witness ? 0 : size, written,
            written_ok
        );
        if (result == MirrorResync::WriteResult::DEGRADE) {
            degrade = true;
        } else if (result == MirrorResync::WriteResult::ABORT) {
            _resync_abort_locked(
                ticket.generation, "write to the resync target failed"
            );
        }
    } else if (written && !written_ok &&
               c.resync_committed_locked(ticket.generation)) {
        degrade = true;
    }
    c.wake_resync();
    return degrade;
}

// Starts copying a reachable STALE member back into the set, or healing
// the next member that needs repair. This Chunk owns the copy. A no-op for a
// single-target object, with no such member, or with an empty object.
rawstd::DetachedTask Chunk::_resync_maybe_start(bool heal) {
    // Unlike the rest of this function's own co_awaits (narrowly caught
    // below, by design -- a transient wire error there just means "try
    // again next tick/probe"), an allocation failure has nothing narrower
    // to catch it: DetachedTask's own unhandled_exception() can only stash
    // it for a later, unrelated rethrow_if_pending() call to misattribute
    // (see its own doc comment) -- caught here instead, same as
    // _degrade_detached()/_read_repair()/_probe_watch()'s own blanket
    // catch.
    BackgroundGuard guard(*this);
    try {
        MirrorControl& c = *_control;
        if (_closing || _members.size() == 1) {
            co_return;
        }

        auto candidate = [this, &c, heal]() {
            if (heal) {
                size_t idx = c.next_unhealed_locked(_members.size());
                size_t ref = c.reference();
                if (idx < _members.size() && ref < _members.size() &&
                    _members[idx].slot && _members[idx].reachable &&
                    _members[ref].slot && _members[ref].reachable) {
                    return idx;
                }
                return _members.size();
            }
            const auto configuration = c.configuration_locked();
            if (_in_sync_count() == 0 ||
                (configuration.config.resync_owner != 0 &&
                 !c.owns(configuration.config.resync_owner))) {
                return _members.size();
            }
            for (size_t i = 0; i < _members.size(); ++i) {
                if (_state(i) == MemberState::STALE && !c.leaving_locked(i) &&
                    _members[i].slot && _members[i].reachable &&
                    same_spec(_members[i].meta.spec, _spec, _mds.has_value())) {
                    return i;
                }
            }
            return _members.size();
        };

        // One resync at a time: the slot is claimed under the lock before
        // anything goes to the member. Not a transition -- the member
        // stays out of the set until the commit -- so the transition lock
        // stays free for the barriers meanwhile (the first write's dirty
        // barrier, typically).
        size_t idx = _members.size();
        uint64_t generation = 0;
        MirrorConfig m{};
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            if (!c.can_start_resync_locked()) {
                co_return;
            }
            idx = candidate();
            if (idx == _members.size()) {
                co_return;
            }
            m = heal ? c.start_heal_locked(this, idx)
                     : c.start_resync_locked(
                           this, idx, _members[idx].witness ? 0 : _spec.size
                       );
            generation = c.resync_locked()->generation();
        }

        rawstd_info(
            "Mirror %s: copying onto member: %s\n", heal ? "heal" : "resync",
            _member_str(_members[idx]).c_str()
        );

        // The member's syncing role must be decided before the copy
        // starts: a crash mid-resync must leave it recognizably untrusted
        // (docs/mirroring.md, case F8).
        co_await _lock();
        // Releases the transition lock on every way out of this scope, an
        // unexpected exception included: the lock is chunk-wide, and a
        // leaked one stalls every write that has to retake it.
        struct TransitionLock {
            Chunk& chunk;
            bool held = true;

            void unlock() noexcept {
                if (held) {
                    held = false;
                    chunk._unlock();
                }
            }

            ~TransitionLock() { unlock(); }
        } transition{*this};
        int error = 0;
        bool decided = false;
        std::vector<size_t> failed;
        try {
            for (;;) {
                std::vector<bool> accepting(_members.size(), false);
                {
                    std::lock_guard<std::mutex> lock(c.mutex());
                    MirrorResync* r = c.resync_locked();
                    if (r == nullptr || r->generation() != generation) {
                        co_return;
                    }
                    for (size_t i = 0; i < _members.size(); ++i) {
                        accepting[i] = _state(i) == MemberState::IN_SYNC ||
                                       c.leaving_locked(i);
                    }
                    accepting[idx] = true;
                }
                std::vector<size_t> attempt_failed;
                try {
                    co_await _decide(m, accepting, attempt_failed);
                } catch (const std::system_error& e) {
                    if (e.code().value() != ESTALE) {
                        throw;
                    }
                    // Another writer decided meanwhile and _decide took its
                    // configuration over. The mark is made on top of it,
                    // unless that decision leaves nothing to start: another
                    // resync owns the chunk, or the member is no longer one
                    // this copy is to bring back.
                    std::lock_guard<std::mutex> lock(c.mutex());
                    MirrorResync* r = c.resync_locked();
                    if (r == nullptr || r->generation() != generation) {
                        co_return;
                    }
                    const uint64_t owner = m.config.resync_owner;
                    c.discard_unannounced_resync_locked();
                    if (_closing || c.superseded() || owner != 0) {
                        co_return;
                    }
                    idx = candidate();
                    if (idx == _members.size()) {
                        co_return;
                    }
                    if (c.epoch_locked() == UINT64_MAX) {
                        RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
                    }
                    m = heal ? c.start_heal_locked(this, idx)
                             : c.start_resync_locked(
                                   this, idx,
                                   _members[idx].witness ? 0 : _spec.size
                               );
                    generation = c.resync_locked()->generation();
                    continue;
                }
                failed = std::move(attempt_failed);
                decided = true;
                break;
            }
        } catch (const std::system_error& e) {
            error = e.code().value();
        }

        try {
            {
                std::lock_guard<std::mutex> lock(c.mutex());
                auto self = std::find(failed.begin(), failed.end(), idx);
                if (self != failed.end()) {
                    error = error ? error : EIO;
                    failed.erase(self);
                }
                // What was decided stays decided, whatever became of the resync
                // meanwhile: writes carry its epoch from now on, and the
                // register names this process the owner of a resync until a
                // release.
                if (decided) {
                    c.adopt_locked(m);
                    _owned_syncing = idx;
                }
                MirrorResync* r = c.resync_locked();
                if (r == nullptr || r->generation() != generation) {
                    // Aborted meanwhile (e.g. a writer that opened could not
                    // reach the member).
                    co_return;
                }
                if (error || _closing) {
                    // A writer may be waiting for this run to restore quorum.
                    c.discard_unannounced_resync_locked();
                    if (error) {
                        rawstd_error(
                            "Mirror resync: SYNCING mark failed: %s\n",
                            strerror(error)
                        );
                        if (error != ESTALE) {
                            _members[idx].reachable = false;
                        }
                    }
                } else {
                    // Attach before notifying watchers, preserving the start
                    // ordering.
                    _resync_attach_locked(generation);
                    c.announce_resync_locked(m);
                    _owned_syncing = idx;
                }
            }
        } catch (...) {
            // The resync cannot be started: it must not stay claimed, or no
            // other would ever be.
            std::lock_guard<std::mutex> lock(c.mutex());
            _resync_abort_locked(generation, "it failed to start");
            throw;
        }
        transition.unlock();
        if (!failed.empty()) {
            co_await _degrade(std::move(failed));
        }
        if (error || _closing) {
            co_return;
        }

        _resync_lease(generation);
        _resync_run(generation);
    } catch (const std::exception& e) {
        rawstd_error("Mirror resync failed to start: %s\n", e.what());
    }
}

/*
 * Called with _control->mutex() held, for the resync `generation` (which must
 * be the running one): this Chunk duplicates its writes onto the member from
 * now on. The writes it already has in flight were not duplicated, so the
 * sweep waits for them (pending) before copying anything.
 */
void Chunk::_resync_attach_locked(uint64_t generation) {
    MirrorResync* r = _control->resync_locked();
    _resync_attached = generation;
    _resync_idx = r->member();
    ++_resync_attach_epoch;
    _resync_untracked = _writes_in_flight;
    r->attach(this, _resync_untracked > 0);
    _control->wake_resync();
}

/*
 * Attaches this Chunk to the resync `generation` another Chunk started:
 * connects to the member first if this Chunk has no session to it. Failing
 * to reach it aborts the resync -- a writer that cannot duplicate its
 * writes onto the member must not let it rejoin.
 */
rawstd::Task<void> Chunk::_resync_attach(uint64_t generation, size_t idx) {
    Member& member = _members[idx];
    if (!member.slot || !member.reachable) {
        // The replacement serves the session of the Slot it replaces.
        const RawstdUUID session =
            member.slot ? member.slot->session_id() : RawstdUUID{};
        std::unique_ptr<Slot> slot;
        int error = 0;
        try {
            slot = co_await connect_slot(_queue, member.location, _excluded);
            member.meta = co_await open_member(
                *slot, _id, _offset, 0, RawstdUUID{}, !member.witness, session
            );
            if (!same_spec(member.meta.spec, _spec, _mds.has_value())) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
            }
        } catch (const std::system_error& e) {
            error = e.code().value();
        } catch (const std::exception& e) {
            rawstd_warning("%s\n", e.what());
            error = EIO;
        }
        if (_closing) {
            co_return;
        }
        if (error) {
            _resync_abort(generation, "a writer cannot reach the member");
            co_return;
        }
        _install_slot(member, std::move(slot));
        member.reconnects_seen = 0;
        member.read_trusted = true;
        member.reachable = true;
        member.probe_announced = false;
        _refresh_voters();
    }

    std::lock_guard<std::mutex> lock(_control->mutex());
    MirrorResync* r = _control->resync_locked();
    if (_closing || r == nullptr || r->generation() != generation ||
        r->attached(this)) {
        co_return;
    }
    _resync_attach_locked(generation);
}

/*
 * Every writable mirrored Chunk runs one watcher on its own queue: woken
 * whenever a resync starts or ends, it attaches this Chunk to a new one (so
 * an idle queue duplicates its writes too) and detaches it from one that
 * ended.
 */
rawstd::DetachedTask Chunk::_resync_watch() {
    BackgroundGuard guard(*this);
    try {
        MirrorControl& c = *_control;
        for (;;) {
            uint64_t generation = 0;
            size_t idx = 0;
            co_await c.wait_watch(_queue, [&]() {
                if (_closing) {
                    return true;
                }
                uint64_t seq = c.resync_sequence();
                if (seq == _watch_seen) {
                    return false;
                }
                _watch_seen = seq;
                _resync_follow_locked();
                MirrorResync* r = c.resync_locked();
                if (r != nullptr && r->announced() && !r->attached(this)) {
                    generation = r->generation();
                    idx = r->member();
                }
                return true;
            });
            if (_closing) {
                co_return;
            }
            if (generation != 0) {
                co_await _resync_attach(generation, idx);
            }
        }
    } catch (const std::exception& e) {
        rawstd_error("Mirror resync watcher failed: %s\n", e.what());
    }
}

rawstd::Task<bool> Chunk::_resync_paced(
    std::shared_ptr<rawstor::RatePacer> pacer, bool& pace_done
) {
    co_await pacer->acquire(_queue, RESYNC_CHUNK);
    {
        std::lock_guard<std::mutex> lock(_control->mutex());
        pace_done = true;
    }
    _control->wake_resync();
    co_return true;
}

rawstd::Task<bool>
Chunk::_resync_wait_gone(uint64_t generation, bool& pace_done) {
    MirrorControl& c = *_control;
    co_await c.wait_resync(_queue, [&]() {
        MirrorResync* r = c.resync_locked();
        return pace_done || _closing || r == nullptr ||
               r->generation() != generation;
    });
    co_return false;
}

/*
 * The owner's side of a resync: waits for every Chunk to attach, sweeps
 * the needs-copy regions one at a time from an in-sync source, mutually
 * exclusive with client writes to that region, then finishes. Every step
 * re-checks, under the lock, that the resync is still this one: any Chunk
 * may abort it meanwhile.
 */
rawstd::DetachedTask Chunk::_resync_run(uint64_t generation) {
    BackgroundGuard guard(*this);
    try {
        MirrorControl& c = *_control;
        auto gone_locked = [&]() {
            MirrorResync* r = c.resync_locked();
            return _closing || r == nullptr || r->generation() != generation;
        };

        bool stop = false;
        co_await c.wait_resync(_queue, [&]() {
            if (gone_locked()) {
                stop = true;
                return true;
            }
            return c.begin_sweep_locked();
        });
        if (stop) {
            co_return;
        }

        uint64_t size = 0;
        bool heal = false;
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            size = c.size_locked();
            MirrorResync* r = c.resync_locked();
            heal = r != nullptr && r->generation() == generation && r->heal();
        }

        std::vector<char> buf(RESYNC_CHUNK);
        const std::shared_ptr<rawstor::RatePacer> pacer =
            rawstor::shared_copy_pacer();
        unsigned stale_reads = 0;

        for (;;) {
            // The pause comes before the region is claimed: a claimed region
            // is one client writes park on. It ends at once when the resync
            // is over. A sweep with nothing left sends nothing, so it takes
            // no turn at the rate.
            bool swept = false;
            {
                std::lock_guard<std::mutex> lock(c.mutex());
                MirrorResync* r = c.resync_locked();
                swept = r != nullptr && r->generation() == generation &&
                        r->remaining() == 0;
            }
            if (pacer->limited() && !swept) {
                bool pace_done = false;
                try {
                    bool paced = co_await rawstd::any(
                        2, [&](size_t i) -> rawstd::Task<bool> {
                            return i == 0 ? _resync_paced(pacer, pace_done)
                                          : _resync_wait_gone(
                                                generation, pace_done
                                            );
                        }
                    );
                    if (!paced) {
                        co_return;
                    }
                } catch (const std::system_error& e) {
                    rawstd_warning(
                        "Mirror resync: pacing stopped: %s\n", e.what()
                    );
                    _resync_abort(generation, "pacing stopped");
                    co_return;
                }
            }

            size_t k = 0;
            size_t idx = 0;
            bool done = false;
            co_await c.wait_resync(_queue, [&]() {
                if (gone_locked()) {
                    stop = true;
                    return true;
                }
                MirrorResync* r = c.resync_locked();
                if (heal && _state(r->member()) != MemberState::IN_SYNC) {
                    _resync_abort_locked(generation, "target left the set");
                    stop = true;
                    return true;
                }
                switch (r->claim_region(k)) {
                case MirrorResync::Sweep::DONE:
                    done = true;
                    return true;
                case MirrorResync::Sweep::COPY:
                    idx = r->member();
                    return true;
                case MirrorResync::Sweep::BUSY:
                    return false;
                }
                return false;
            });
            if (stop) {
                co_return;
            }
            if (done) {
                break;
            }

            const uint64_t read_epoch = _epoch();
            auto source_ok = [&](size_t i) {
                return !(heal && i == idx) && !_members[i].witness &&
                       _state(i) == MemberState::IN_SYNC && _members[i].slot &&
                       _members[i].reachable &&
                       _members[i].meta.config.role !=
                           RAWSTOR_OBJECT_MEMBER_HEALING;
            };
            size_t src = _members.size();
            if (heal) {
                // Only the reference is a trusted source for a heal.
                size_t ref = c.reference();
                if (ref < _members.size() && source_ok(ref)) {
                    src = ref;
                }
            } else {
                // A copy that is not LOST first: a LOST one may hold
                // writes nobody acknowledged.
                for (size_t i = 0; i < _members.size(); ++i) {
                    if (source_ok(i) && _members[i].meta.state !=
                                            RAWSTOR_OBJECT_SYNC_STATE_LOST) {
                        src = i;
                        break;
                    }
                }
                for (size_t i = 0;
                     src == _members.size() && i < _members.size(); ++i) {
                    if (source_ok(i)) {
                        src = i;
                    }
                }
            }
            if (src == _members.size()) {
                _resync_abort(generation, "no in-sync source");
                co_return;
            }

            uint64_t off = (uint64_t)k * RESYNC_CHUNK;
            size_t len = (size_t)std::min<uint64_t>(RESYNC_CHUNK, size - off);

            size_t result = 0;
            int error = 0;
            try {
                result = co_await _members[src].slot->pread(
                    buf.data(), len, off, read_epoch
                );
            } catch (const std::system_error& e) {
                error = e.code().value();
            }

            // The source may have been excluded while the read was in
            // flight, by any Chunk; retry the region from another source.
            {
                std::lock_guard<std::mutex> lock(c.mutex());
                if (gone_locked()) {
                    co_return;
                }
                if (!source_ok(src)) {
                    c.resync_locked()->cancel_copy();
                    c.wake_resync();
                    continue;
                }
            }

            if (error == ESTALE && ++stale_reads < 16) {
                // A source can be fenced before the target observes the
                // decision. Adopt it before selecting a source for this
                // region again; the decision may also end this resync.
                co_await _lock();
                try {
                    if (_epoch() == read_epoch) {
                        co_await _adopt();
                    }
                } catch (...) {
                    _unlock();
                    throw;
                }
                _unlock();
                std::lock_guard<std::mutex> lock(c.mutex());
                if (gone_locked()) {
                    co_return;
                }
                c.resync_locked()->cancel_copy();
                c.wake_resync();
                continue;
            }
            if (error || result != len) {
                _resync_abort(generation, "source read failed");
                co_return;
            }
            stale_reads = 0;

            // An all-zero block (typically never written) goes out as
            // write_zeroes(): no payload on the wire, and the target stays
            // sparse (unmap) instead of being filled with explicit zeros.
            const char* data = buf.data();
            bool zero = rawstd_buffer_is_zero(data, len);

            // RESYNC writes preserve every client-written range recorded
            // by the target since it entered SYNCING or HEALING.
            size_t wresult = 0;
            int werror = 0;
            for (int attempt = 0; attempt < 3; ++attempt) {
                werror = 0;
                try {
                    Slot& target = *_members[idx].slot;
                    if (zero) {
                        wresult = co_await target.resync_write_zeroes(
                            len, off, true, false, _epoch()
                        );
                    } else {
                        wresult = co_await target.resync_pwrite(
                            data, len, off, false, _epoch()
                        );
                    }
                } catch (const std::system_error& e) {
                    werror = e.code().value();
                }
                if (werror != ESTALE) {
                    break;
                }
                // Another writer decided a new configuration, or the member
                // keeps no record of client writes. The first is taken over
                // and the copy repeated; the second ends the resync below.
                co_await _lock();
                try {
                    co_await _adopt();
                } catch (...) {
                    _unlock();
                    throw;
                }
                _unlock();
                std::lock_guard<std::mutex> lock(c.mutex());
                if (gone_locked()) {
                    co_return;
                }
            }

            if (werror || wresult != len) {
                _resync_abort(generation, "target write failed");
                if (heal) {
                    co_await _degrade({idx});
                }
                co_return;
            }

            {
                std::lock_guard<std::mutex> lock(c.mutex());
                if (gone_locked()) {
                    co_return;
                }
                MirrorResync* r = c.resync_locked();
                r->complete_copy(k);
                c.wake_resync();
            }
        }

        if (heal) {
            co_await _heal_finish(generation);
        } else {
            co_await _resync_finish(generation);
        }
    } catch (const std::exception& e) {
        rawstd_error("Mirror resync failed: %s\n", e.what());
        _resync_abort(generation, "internal error");
    }
}

/*
 * Every region is copied: under the transition lock, moves the in-sync
 * members to a new sync_id (a rejoin changes the membership,
 * docs/mirroring.md, When sync_id changes), records that identity on the
 * member and lets it serve I/O -- for every Chunk sharing the control at
 * once. Until its own record is written the member is still SYNCING on its
 * old one, so an interruption up to then leaves it stale either way.
 * Client writes go on meanwhile, duplicated onto the member.
 */
rawstd::Task<void> Chunk::_resync_finish(uint64_t generation) {
    MirrorControl& c = *_control;
    auto gone_locked = [&]() {
        MirrorResync* r = c.resync_locked();
        return r == nullptr || r->generation() != generation;
    };

    co_await _lock();

    size_t idx = 0;
    bool gone = false;
    {
        std::lock_guard<std::mutex> lock(c.mutex());
        gone = gone_locked();
        if (!gone) {
            idx = c.resync_locked()->member();
        }
    }
    if (gone) {
        _unlock();
        co_return;
    }

    bool ok = true;
    bool joined = false;
    try {
        // What the sweep copied is durable before the member is in sync.
        if (!_members[idx].witness) {
            co_await _members[idx].slot->flush(_epoch());
        }
        co_await _record(true, 1, &joined);
    } catch (const std::system_error&) {
        ok = false;
    }

    // From COMMITTING on the resync is no longer aborted: a write whose
    // duplicate fails waits for the commit below, then degrades the member.
    // The decision brought the member back in the same step; its LOST mark
    // went with it.
    {
        std::lock_guard<std::mutex> lock(c.mutex());
        gone = gone_locked();
        if (!gone) {
            if (ok) {
                c.begin_resync_commit_locked();
            } else {
                _resync_abort_locked(generation, "sync set update failed");
            }
        }
    }
    if (gone || !ok) {
        _unlock();
        co_return;
    }

    int error = 0;
    if (!joined) {
        error = EIO;
    } else if (!same_spec(_members[idx].meta.spec, _spec, _mds.has_value())) {
        error = ENOTRECOVERABLE;
    }

    {
        std::lock_guard<std::mutex> lock(c.mutex());
        if (error) {
            // The record may have reached the member nevertheless: it
            // leaves the set like an in-sync member, recorded below.
            rawstd_error(
                "Mirror resync: final state update failed: %s: %s\n",
                _member_str(_members[idx]).c_str(), strerror(error)
            );
            _members[idx].reachable = false;
        }
        c.finish_resync_locked(error != 0);
        _resync_attached = 0;
        if (!error) {
            _owned_syncing = static_cast<size_t>(-1);
        }
    }

    if (error) {
        try {
            co_await _record(true, 0);
        } catch (const std::system_error& e) {
            rawstd_error("Mirror resync: %s\n", e.what());
        }
    }

    _unlock();

    if (error) {
        co_return;
    }

    rawstd_info(
        "Mirror resync: the member rejoined the set: %s\n",
        _member_str(_members[idx]).c_str()
    );

    _resync_maybe_start();
    _heal_maybe_start();
}

// A heal uses the same durable start and protected sweep as a resync,
// while keeping the member in the write quorum.
void Chunk::_heal_maybe_start() {
    if (!_readonly && !_closing) {
        _resync_maybe_start(true);
    }
}

// Flush before deciding HEALING -> IN_SYNC. Only this member clears LOST.
rawstd::Task<void> Chunk::_heal_finish(uint64_t generation) {
    MirrorControl& c = *_control;
    co_await _lock();
    try {
        size_t idx;
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            MirrorResync* r = c.resync_locked();
            if (!r || r->generation() != generation) {
                _unlock();
                co_return;
            }
            idx = r->member();
        }
        co_await _members[idx].slot->flush(_epoch());
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            MirrorResync* r = c.resync_locked();
            if (!r || r->generation() != generation) {
                _unlock();
                co_return;
            }
            r->begin_finish();
        }
        bool joined = false;
        co_await _record(false, 1, &joined);
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            MirrorResync* r = c.resync_locked();
            if (r && r->generation() == generation) {
                if (!joined || c.healing_locked(idx)) {
                    _resync_abort_locked(generation, "heal completion failed");
                } else {
                    c.finish_heal_locked();
                    _resync_attached = 0;
                    _owned_syncing = static_cast<size_t>(-1);
                    _members[idx].read_trusted = true;
                }
            }
        }
    } catch (const std::exception& e) {
        _resync_abort(generation, "heal completion failed");
        rawstd_error("Mirror heal: %s\n", e.what());
    }
    _unlock();
    _heal_maybe_start();
}

void Chunk::_resync_abort(uint64_t generation, const char* reason) noexcept {
    std::lock_guard<std::mutex> lock(_control->mutex());
    _resync_abort_locked(generation, reason);
}

/*
 * Called with _control->mutex() held. Ends the resync `generation`, if it is
 * still the running one and not committing: the member stays SYNCING on
 * disk, untrusted until a later resync (docs/mirroring.md, case F8), and
 * turns STALE; every Chunk detaches from it (_resync_follow_locked()).
 */
void Chunk::_resync_abort_locked(
    uint64_t generation, const char* reason
) noexcept {
    MirrorControl& c = *_control;
    MirrorResync* r = c.resync_locked();
    if (r == nullptr) {
        return;
    }
    size_t member = r->member();
    if (!c.abort_resync_locked(generation)) {
        return;
    }
    rawstd_error(
        "Mirror resync aborted: %s: %s\n",
        _member_str(_members[member]).c_str(), reason
    );
    _resync_follow_locked();
}

// Launches _probe_watch() (a no-op for a single-target object).
void Chunk::_probe_setup() {
    if (_members.size() == 1) {
        return;
    }

    _probe_watch(_alive);
}

/*
 * With the transition lock held: the resync this Chunk started ended without
 * the member rejoining, and the register still names the member syncing under
 * this process. It is excluded, so that no writer goes on duplicating onto it
 * for a resync nobody runs.
 */
rawstd::Task<void> Chunk::_resync_release() {
    if (_owned_syncing == static_cast<size_t>(-1)) {
        co_return;
    }
    size_t idx = std::exchange(_owned_syncing, static_cast<size_t>(-1));
    try {
        // An interrupted heal retains its quorum vote: the copy is not
        // excluded, only the heal is given up, so the next writer restarts it
        // without waiting out the lease.
        if (_state(idx) == MemberState::IN_SYNC) {
            co_await _release_heal(idx);
        } else {
            co_await _exclude_syncing(idx, true);
        }
    } catch (const std::system_error& e) {
        rawstd_warning(
            "Mirror resync: releasing the member failed: %s\n",
            strerror(e.code().value())
        );
    }
}

/*
 * Gives up the heal of the member `idx`, with the transition lock held: the
 * member stays healing, under no owner. Nothing is changed if the register
 * names another writer's heal, or if another open of this process runs one.
 */
rawstd::Task<void> Chunk::_release_heal(size_t idx) {
    MirrorControl& c = *_control;
    std::vector<bool> accepting(_members.size(), false);
    {
        std::lock_guard<std::mutex> guard(c.mutex());
        if (c.frozen() || c.resync_locked() != nullptr ||
            !c.healing_locked(idx)) {
            co_return;
        }
        for (size_t i = 0; i < _members.size(); ++i) {
            accepting[i] =
                _state(i) == MemberState::IN_SYNC || c.leaving_locked(i);
        }
    }
    RegisterTransport transport{
        *this, accepting, std::vector<bool>(_members.size(), false)
    };
    const size_t n = _members.size();
    MirrorConfig decided = co_await c.proposer().change(
        transport,
        [&](const MirrorConfig& current) -> std::optional<MirrorConfig> {
            if (current.roles.size() != n ||
                current.roles[idx] != RAWSTOR_OBJECT_MEMBER_HEALING ||
                !c.owns(current.config.resync_owner)) {
                return std::nullopt;
            }
            MirrorConfig next = current;
            ++next.config.epoch;
            next.config.resync_owner = 0;
            next.config.resync_renewal = 0;
            return next;
        }
    );
    std::lock_guard<std::mutex> guard(c.mutex());
    if (decided.config.epoch > c.epoch_locked()) {
        _adopt_locked(decided);
    }
}

/*
 * Excludes the member `idx` of a resync, with the transition lock held: the
 * resync is not run by anyone any more. The change is a function of the
 * configuration the register has decided: it is made only if that still names
 * the member syncing (and, with `own`, under this process), so that a rejoin
 * decided meanwhile, by this process or another, is not undone. The writers
 * that duplicate onto the member stop once they take the decision over.
 */
rawstd::Task<bool> Chunk::_exclude_syncing(
    size_t idx, bool own, const RawstorObjectConfig* expired
) {
    MirrorControl& c = *_control;
    std::vector<bool> accepting(_members.size(), false);
    {
        std::lock_guard<std::mutex> guard(c.mutex());
        for (size_t i = 0; i < _members.size(); ++i) {
            accepting[i] =
                _state(i) == MemberState::IN_SYNC || c.leaving_locked(i);
        }
    }
    RegisterTransport transport{
        *this, accepting, std::vector<bool>(_members.size(), false)
    };
    transport.expired = expired;
    const size_t n = _members.size();
    MirrorConfig decided;
    try {
        decided = co_await c.proposer().change(
            transport,
            [&](const MirrorConfig& current) -> std::optional<MirrorConfig> {
                if (expired && current.config.resync_owner != 0 &&
                    (current.config.resync_owner != expired->resync_owner ||
                     current.config.resync_renewal !=
                         expired->resync_renewal)) {
                    transport.observed_owner = current.config.resync_owner;
                    transport.observed_renewal = current.config.resync_renewal;
                    if (const auto ballot = c.proposer().decided()) {
                        transport.observed_ballot = {
                            ballot->counter, ballot->proposer
                        };
                    }
                    RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                }
                if (current.roles.size() != n ||
                    (current.roles[idx] != RAWSTOR_OBJECT_MEMBER_SYNCING &&
                     !(expired &&
                       current.roles[idx] == RAWSTOR_OBJECT_MEMBER_HEALING)) ||
                    (own && !c.owns(current.config.resync_owner))) {
                    return std::nullopt;
                }
                if (current.config.epoch == UINT64_MAX) {
                    RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
                }
                MirrorConfig next = current;
                ++next.config.epoch;
                if (current.roles[idx] == RAWSTOR_OBJECT_MEMBER_SYNCING) {
                    next.roles[idx] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
                }
                next.config.resync_owner = 0;
                next.config.resync_renewal = 0;
                return next;
            }
        );
    } catch (const std::system_error& e) {
        if (expired && e.code().value() == ESTALE) {
            // The register's selected marker starts a fresh lease wait,
            // even below a cached partial renewal whose only holder failed.
            auto renewed = *expired;
            renewed.resync_owner = transport.observed_owner;
            renewed.resync_renewal = transport.observed_renewal;
            observe_recovery(
                _owner, _id, _offset, locations(), idx, renewed,
                transport.observed_ballot, true
            );
            co_return false;
        }
        throw;
    }
    std::lock_guard<std::mutex> guard(c.mutex());
    if (decided.config.epoch > c.epoch_locked()) {
        _adopt_locked(decided);
    }
    co_return decided.config.resync_owner == 0 && decided.roles.size() == n &&
        (decided.roles[idx] == RAWSTOR_OBJECT_MEMBER_EXCLUDED ||
         decided.roles[idx] == RAWSTOR_OBJECT_MEMBER_HEALING);
}

/*
 * The resync owner advances its durable renewal counter on a timer, so
 * other writers can distinguish its progress from ordinary register traffic.
 */
rawstd::Task<bool> Chunk::_resync_renew(uint64_t generation) {
    MirrorControl& c = *_control;
    co_await _lock();
    bool renewed = true;
    try {
        bool running;
        {
            std::lock_guard<std::mutex> lock(c.mutex());
            MirrorResync* r = c.resync_locked();
            running = r != nullptr && r->generation() == generation;
        }
        if (running) {
            co_await _record(false, 0, nullptr, true);
        }
    } catch (const std::exception& e) {
        renewed = false;
        rawstd_warning("Mirror resync: renewing it failed: %s\n", e.what());
    }
    _unlock();
    co_return renewed;
}

/*
 * Renews the register under which the resync `generation` runs, three times
 * within the lease, until the resync ends. A timer of its own, so that a
 * write to the member or a read of the source that takes long does not make
 * the other writers take the resync for dead. Polls in short steps: close()
 * waits for it.
 */
rawstd::DetachedTask Chunk::_resync_lease(uint64_t generation) {
    BackgroundGuard guard(*this);
    try {
        MirrorControl& c = *_control;
        const auto lease =
            std::chrono::milliseconds(rawstor_opts_mirror_resync_lease());
        const unsigned int step_ms = static_cast<unsigned int>(
            std::clamp<std::chrono::milliseconds::rep>(
                lease.count() / 3, 1, 100
            )
        );
        auto attempted = std::chrono::steady_clock::now();
        auto renewed = attempted;
        for (;;) {
            try {
                co_await _queue.timeout(step_ms * 1000u);
            } catch (const std::system_error& e) {
                if (e.code().value() != ECANCELED) {
                    rawstd_warning(
                        "Mirror resync: renewal stopped: %s\n", e.what()
                    );
                }
                co_return;
            }
            {
                std::lock_guard<std::mutex> lock(c.mutex());
                MirrorResync* r = c.resync_locked();
                if (_closing || r == nullptr || r->generation() != generation) {
                    co_return;
                }
            }
            if (std::chrono::steady_clock::now() - attempted < lease / 3) {
                continue;
            }
            attempted = std::chrono::steady_clock::now();
            // A failed renewal is tried again at the next step. If none
            // succeeds for a whole lease, the other writers take the
            // resync for dead and exclude the member, so it ends here too.
            bool ok = false;
            try {
                ok = co_await _resync_renew(generation);
            } catch (const std::exception& e) {
                rawstd_warning(
                    "Mirror resync: renewing it failed: %s\n", e.what()
                );
            }
            // The other writers see the ballot move when the renewal ends,
            // not when it began: a slow one counts from its end.
            auto now = std::chrono::steady_clock::now();
            if (ok) {
                renewed = now;
            } else if (now - renewed >= lease) {
                rawstd_error(
                    "Mirror resync: the register could not be renewed for a "
                    "whole lease, ending the resync: %s\n",
                    _member_str(_members[_resync_idx]).c_str()
                );
                _resync_abort(generation, "its lease could not be renewed");
                co_return;
            }
        }
    } catch (const std::exception& e) {
        rawstd_warning("Mirror resync: renewal stopped: %s\n", e.what());
    }
}

// Observers own their connection: closing it cannot interrupt client writes.
// Connecting follows the reconnect probe's weak lifetime contract; in
// particular, no Chunk-owned reference is borrowed across Backend::create().
rawstd::Task<std::optional<RawstorObjectMeta>>
Chunk::_watch_meta(size_t idx, std::unique_ptr<BackgroundGuard>& guard) {
    std::weak_ptr<void> alive = _alive;
    rawio::Queue& queue = _queue;
    const rawstd::URI location = _members[idx].location;
    const RawstdUUID id = _id;
    const uint64_t offset = _offset;
    auto backend = co_await Backend::create(queue, location, false);
    std::optional<RawstorObjectMeta> answer;
    std::exception_ptr error;
    if (!alive.expired() && !_closing) {
        guard = std::make_unique<BackgroundGuard>(*this);
        const auto deadline =
            std::chrono::steady_clock::now() +
            std::chrono::milliseconds(rawstor_opts_mirror_resync_lease());
        try {
            co_await rawstd::any(2, [&](size_t task) -> rawstd::Task<bool> {
                if (task == 0) {
                    try {
                        auto metas =
                            co_await backend->meta(id, offset, RawstdUUID{});
                        if (!metas.empty()) {
                            answer = metas.front();
                        }
                    } catch (...) {
                        // Finish the race even on failure so the watchdog
                        // is cancelled and the next probe can retry promptly.
                        error = std::current_exception();
                    }
                    co_return true;
                }
                while (!alive.expired() && !_closing &&
                       std::chrono::steady_clock::now() < deadline) {
                    co_await queue.timeout(10000);
                }
                // META response and serialized send awaiters are not
                // cancellable. Close first, then any() can drain the loser.
                co_await backend->close();
                co_return false;
            });
        } catch (...) {
            error = std::current_exception();
        }
    }
    co_await backend->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return answer;
}

// At most one completion read per member is outstanding. It does not hold
// the lease watcher pending while waiting for a slow member's response.
rawstd::DetachedTask Chunk::_completion_watch(size_t idx) {
    std::weak_ptr<void> alive = _alive;
    if (_closing || _members[idx].completion_pending) {
        co_return;
    }
    _members[idx].completion_pending = true;
    std::unique_ptr<BackgroundGuard> guard;
    struct Pending {
        bool& flag;
        Chunk& chunk;
        ~Pending() {
            if (!alive.expired() && !chunk._closing) {
                flag = false;
            }
        }
        std::weak_ptr<void> alive;
    } pending{_members[idx].completion_pending, *this, alive};
    try {
        const auto answer = co_await _watch_meta(idx, guard);
        if (alive.expired() || _closing || !answer) {
            co_return;
        }
        const auto& meta = *answer;
        if (meta.config.epoch <= _control->epoch()) {
            co_return;
        }
        co_await _lock();
        struct TransitionLock {
            Chunk& chunk;
            ~TransitionLock() { chunk._unlock(); }
        } transition{*this};
        if (!_closing && !_control->superseded() &&
            meta.config.epoch > _control->epoch()) {
            co_await _adopt();
        }
    } catch (const std::system_error& e) {
        rawstd_warning(
            "Mirror resync: checking completion failed: %s\n", e.what()
        );
    }
}

rawstd::Task<void> Chunk::_observe_open_recovery() {
    MirrorControl& c = *_control;
    size_t idx = _members.size();
    std::optional<RawstorObjectMeta> sample;
    {
        std::lock_guard<std::mutex> guard(c.mutex());
        if (c.superseded() || c.resync_locked() != nullptr) {
            co_return;
        }
        const auto current = c.configuration_locked().config;
        if (current.resync_owner == 0) {
            co_return;
        }
        for (size_t i = 0; i < _members.size(); ++i) {
            if (idx == _members.size() &&
                (_state(i) == MemberState::SYNCING || c.healing_locked(i))) {
                idx = i;
            }
            const Member& member = _members[i];
            if (_state(i) == MemberState::IN_SYNC && member.reachable &&
                member_has_config(member.meta, current) &&
                (!sample ||
                 std::pair(
                     member.meta.accepted.counter, member.meta.accepted.proposer
                 ) >
                     std::pair(
                         sample->accepted.counter, sample->accepted.proposer
                     ))) {
                sample = member.meta;
            }
        }
    }
    if (idx == _members.size() || !sample) {
        co_return;
    }
    // These records have already passed open's membership and quorum checks.
    // Save timing evidence before the caller can close this Chunk.
    const auto observation = observe_recovery(
        _owner, _id, _offset, locations(), idx, sample->config, sample->accepted
    );
    if (std::chrono::steady_clock::now() - observation.changed <
        std::chrono::milliseconds(rawstor_opts_mirror_resync_lease())) {
        co_return;
    }
    auto expired = sample->config;
    expired.resync_owner = observation.owner;
    expired.resync_renewal = observation.renewal;
    try {
        if (co_await _exclude_syncing(idx, false, &expired)) {
            _restart_released_heal(idx);
        }
    } catch (const std::system_error& e) {
        rawstd_warning(
            "Mirror recovery: checking the lease during open failed: %s\n",
            e.what()
        );
    }
}

void Chunk::_restart_released_heal(size_t idx) {
    MirrorControl& c = *_control;
    size_t reference = _members.size();
    {
        std::lock_guard<std::mutex> guard(c.mutex());
        if (!c.healing_locked(idx) || c.resync_locked() != nullptr) {
            return;
        }
        for (size_t i = 0; i < _members.size(); ++i) {
            if (i != idx && _state(i) == MemberState::IN_SYNC &&
                !c.healing_locked(i) && !_members[i].witness &&
                _members[i].slot && _members[i].reachable) {
                reference = i;
                c.set_unhealed_locked({idx}, reference);
                break;
            }
        }
    }
    if (reference < _members.size()) {
        _heal_maybe_start();
    }
}

/*
 * A member that is SYNCING in the register while this Chunk runs no resync of
 * it belongs to a resync another writer runs. Its owner-controlled renewal
 * counter must advance within the lease. Once silent for a whole lease,
 * that owner is conditionally released; the next probe may restart the copy.
 */
rawstd::DetachedTask Chunk::_lease_watch() {
    std::weak_ptr<void> alive = _alive;
    std::unique_ptr<BackgroundGuard> guard;
    MirrorControl& c = *_control;
    if (_closing || _resync_attached != 0) {
        co_return;
    }
    size_t idx = _members.size();
    size_t source = _members.size();
    for (size_t i = 0; i < _members.size(); ++i) {
        if (idx == _members.size() &&
            (_state(i) == MemberState::SYNCING || c.healing(i))) {
            idx = i;
        }
        if (source == _members.size() && _state(i) == MemberState::IN_SYNC &&
            _members[i].slot && _members[i].reachable) {
            source = i;
        }
    }
    if (idx == _members.size() || source == _members.size()) {
        co_return;
    }
    // Launch completion reads before awaiting the source: its response is
    // not required for discovering a decision published on other members.
    for (size_t i = 0; i < _members.size(); ++i) {
        if ((i != source || _lease_pending) && _members[i].slot &&
            _members[i].reachable) {
            _completion_watch(i);
        }
    }
    if (_lease_pending) {
        co_return;
    }
    _lease_pending = true;
    struct Pending {
        bool& flag;
        std::weak_ptr<void> alive;
        ~Pending() {
            if (!alive.expired()) {
                flag = false;
            }
        }
    } pending{_lease_pending, alive};
    try {
        const auto answer = co_await _watch_meta(source, guard);
        if (alive.expired() || _closing || !answer) {
            co_return;
        }
        const RawstorObjectMeta& meta = *answer;
        const auto observation = observe_recovery(
            _owner, _id, _offset, locations(), idx, meta.config, meta.accepted
        );
        if (meta.config.epoch > c.epoch()) {
            co_await _lock();
            struct TransitionLock {
                Chunk& chunk;
                ~TransitionLock() { chunk._unlock(); }
            } transition{*this};
            if (!_closing && !c.superseded()) {
                co_await _adopt();
            }
            co_return;
        }
        // A heal its writer released has nobody to wait for.
        if (!c.healing(idx) || observation.owner != 0) {
            if (std::chrono::steady_clock::now() - observation.changed <
                std::chrono::milliseconds(rawstor_opts_mirror_resync_lease())) {
                co_return;
            }
            rawstd_warning(
                "Mirror recovery: the writer running it is silent: %s\n",
                _member_str(_members[idx]).c_str()
            );
        }
        auto expired = meta.config;
        expired.resync_owner = observation.owner;
        expired.resync_renewal = observation.renewal;
        bool released = false;
        co_await _lock();
        try {
            if ((_state(idx) == MemberState::SYNCING || c.healing(idx)) &&
                _resync_attached == 0) {
                released = co_await _exclude_syncing(idx, false, &expired);
            }
        } catch (...) {
            _unlock();
            throw;
        }
        _unlock();
        if (!released) {
            co_return;
        }
        _restart_released_heal(idx);
    } catch (const std::system_error& e) {
        rawstd_warning(
            "Mirror resync: watching it failed: %s\n",
            strerror(e.code().value())
        );
    }
}

/*
 * A writer that vanished while others go on leaves the copies it wrote LOST;
 * the copies may differ in its unacknowledged writes. Those writes cannot be
 * told apart from the others', so a LOST copy is made equal to a reference
 * under the HEALING role. It retains its vote and receives every write;
 * protected RESYNC writes preserve concurrent client writes.
 *
 * Only one copy at a time. The reference is the first copy that is not LOST;
 * when all are, the first one, and it is healed last, from the others.
 */
rawstd::DetachedTask Chunk::_lost_watch() {
    BackgroundGuard guard(*this);
    if (_closing || _readonly || _members.size() == 1 || _lost_pending ||
        _resync_attached != 0) {
        co_return;
    }
    MirrorControl& c = *_control;
    // The heal of the copies in the set (F5) clears LOST itself.
    if (c.unhealed()) {
        co_return;
    }
    {
        std::lock_guard<std::mutex> lock(c.mutex());
        if (c.resync_locked() != nullptr || c.frozen() || _any_leaving()) {
            co_return;
        }
        for (size_t i = 0; i < _members.size(); ++i) {
            if (_state(i) == MemberState::SYNCING) {
                co_return;
            }
        }
    }
    std::vector<size_t> data;
    for (size_t i = 0; i < _members.size(); ++i) {
        if (c.healing(i)) {
            co_return;
        }
        if (_state(i) == MemberState::IN_SYNC && !_members[i].witness &&
            _members[i].slot && _members[i].reachable) {
            data.push_back(i);
        }
    }
    if (data.size() < 2) {
        co_return;
    }
    _lost_pending = true;
    struct Pending {
        bool& flag;
        ~Pending() { flag = false; }
    } pending{_lost_pending};
    try {
        std::vector<bool> lost(data.size(), false);
        bool any = false;
        for (size_t k = 0; k < data.size(); ++k) {
            Member& member = _members[data[k]];
            RawstorObjectMeta meta;
            std::exception_ptr failure;
            bool unreachable = false;
            try {
                meta = (co_await member.slot->meta(_id, _offset, RawstdUUID{}))
                           .front();
            } catch (const std::system_error& e) {
                failure = std::current_exception();
                unreachable = !is_permanent_backend_error(e.code().value());
            }
            if (failure) {
                // A member that cannot answer after its whole retry budget
                // is out of reach like one that failed a write, and is
                // excluded here (while CLEAN the recording waits for the
                // dirty gate), so a chunk no write is waiting on does not
                // leave it to the first write that comes, which would spend
                // a budget of its own.
                if (unreachable) {
                    try {
                        co_await _degrade({data[k]});
                    } catch (const std::system_error&) {
                    }
                }
                std::rethrow_exception(failure);
            }
            member.meta.state = meta.state;
            member.meta.writers = meta.writers;
            member.reconnects_seen = member.slot->reconnects();
            member.read_trusted = meta.state != RAWSTOR_OBJECT_SYNC_STATE_LOST;
            lost[k] = meta.state == RAWSTOR_OBJECT_SYNC_STATE_LOST;
            any |= lost[k];
        }
        if (!any) {
            co_return;
        }
        size_t reference = 0;
        for (size_t k = 0; k < data.size(); ++k) {
            if (!lost[k]) {
                reference = k;
                break;
            }
        }
        size_t healee = data.size();
        for (size_t k = 0; k < data.size(); ++k) {
            if (lost[k] && k != reference) {
                healee = k;
                break;
            }
        }
        if (healee == data.size()) {
            co_return;
        }
        rawstd_info(
            "Mirror heal: a writer vanished and left a copy LOST, resyncing "
            "it: %s\n",
            _member_str(_members[data[healee]]).c_str()
        );
        {
            std::lock_guard<std::mutex> guard(c.mutex());
            if (c.can_start_resync_locked()) {
                c.set_unhealed_locked({data[healee]}, data[reference]);
            }
        }
        _heal_maybe_start();
    } catch (const std::system_error& e) {
        rawstd_warning(
            "Mirror heal: looking for LOST copies failed: %s\n",
            strerror(e.code().value())
        );
    }
}

// Ticks every mirror_probe_interval via the queue's own timeout_multishot()
// -- no fd/buffer of this object's own to manage, unlike a raw timerfd: the
// stream is entirely self-contained, and its own destructor cancels the
// registration, so nothing here has to. mirror_probe_interval is read once,
// at registration (it's a process-wide value fixed by rawstor_initialize(),
// never changed afterward, so there's nothing to notice by re-reading it
// every tick the way a single-shot timeout()-based loop would have to).
// Nothing actively tears this stream down before then, though: this
// coroutine frame just outlives the Chunk by up to one more interval,
// notices alive.expired() and returns -- the same trade-off every other
// alive-guarded DetachedTask in this file already makes. io_uring can end
// the multishot timer on its own (e.g. on a full completion ring), which
// the stream reports as ENOBUFS: the timer is then armed again, or
// probing would stop for the rest of the Chunk's life.
rawstd::DetachedTask Chunk::_probe_watch(std::weak_ptr<void> alive) {
    try {
        unsigned int ms = rawstor_opts_mirror_probe_interval();
        for (;;) {
            rawio::TimeoutStream stream = _queue.timeout_multishot(ms * 1000u);
            int error = 0;
            while (error == 0) {
                try {
                    co_await stream.next();
                } catch (const std::system_error& e) {
                    error = e.code().value();
                    if (!alive.expired() && error != ECANCELED &&
                        error != ENOBUFS) {
                        rawstd_warning(
                            "Mirror probe timer failed: %s\n", e.what()
                        );
                    }
                    break;
                }
                if (alive.expired() || _closing) {
                    co_return;
                }
                _recover();
                _heal_maybe_start();
                // A resync that could not be started is tried again: a
                // chunk with no I/O has nothing else to start it.
                if (!_readonly) {
                    _resync_maybe_start();
                }
                _probe_tick();
                _lease_watch();
                _lost_watch();
            }
            if (alive.expired() || error != ENOBUFS) {
                co_return;
            }
        }
    } catch (const std::exception& e) {
        rawstd_warning("%s\n", e.what());
    }
}

void Chunk::_install_slot(Member& member, std::unique_ptr<Slot> slot) {
    std::unique_ptr<Slot> retired = std::move(member.slot);
    member.slot = std::move(slot);
    if (retired) {
        _retire_slot(std::move(retired));
    }
}

rawstd::DetachedTask Chunk::_retire_slot(std::unique_ptr<Slot> slot) {
    BackgroundGuard guard(*this);
    // Declared after the guard so it is destroyed before it: the Slot is
    // gone by the time close() may free the Chunk.
    std::unique_ptr<Slot> retired = std::move(slot);
    try {
        co_await retired->close();
    } catch (const std::exception& e) {
        rawstd_warning("Retired Slot::close(): %s\n", e.what());
    }
}

rawstd::DetachedTask Chunk::_probe_tick() {
    std::weak_ptr<void> alive = _alive;

    // Not a BackgroundGuard user: the reconnect goes through a Slot of its
    // own, never through a member's, so close() need not wait for it.
    if (_closing || _probe_pending || _resync_attached != 0 ||
        _control->frozen()) {
        co_return;
    }

    size_t idx = _members.size();
    for (size_t i = 0; i < _members.size(); ++i) {
        if (_state(i) == MemberState::STALE && !_members[i].reachable) {
            idx = i;
            break;
        }
    }
    if (idx == _members.size()) {
        co_return;
    }

    if (!_members[idx].probe_announced) {
        rawstd_info(
            "Mirror probe: reconnecting a stale member: %s\n",
            _member_str(_members[idx]).c_str()
        );
        _members[idx].probe_announced = true;
    }
    _probe_pending = true;

    // Copied out: the Chunk may be gone by the time the connect completes.
    rawio::Queue& queue = _queue;
    rawstd::URI location = _members[idx].location;
    RawstdUUID id = _id;
    uint64_t offset = _offset;
    const bool data_io = !_members[idx].witness;
    const RawstorObjectSpec spec = _spec;
    const RawstdUUID owner = _owner;
    const bool managed = _mds.has_value();
    // A member on its way out is not made anew.
    const bool leaving = _control->leaving(idx);
    // The replacement serves the session of the Slot it replaces.
    const RawstdUUID session =
        _members[idx].slot ? _members[idx].slot->session_id() : RawstdUUID{};

    const uint64_t recoveries = _control->recoveries();

    std::unique_ptr<Slot> slot;
    RawstorObjectMeta meta;
    int error = 0;
    try {
        slot = co_await connect_slot(queue, location, _excluded);
        if (alive.expired() || _closing) {
            co_return;
        }
        // The probe only ever runs for a writable, live chunk (READONLY
        // never starts it, the constructor's own check).
        bool missing = false;
        try {
            meta = co_await open_member(
                *slot, id, offset, 0, RawstdUUID{}, data_io, session
            );
        } catch (const std::system_error& e) {
            if (e.code().value() != ENOENT || leaving) {
                throw;
            }
            missing = true;
        }
        if (alive.expired() || _closing) {
            co_return;
        }
        if (missing) {
            if (_below_write_quorum(_quorum_members())) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            co_await slot->create(
                id, offset, spec,
                data_io ? RAWSTOR_MEMBER_DATA : RAWSTOR_MEMBER_WITNESS, owner
            );
            meta = co_await open_member(
                *slot, id, offset, 0, RawstdUUID{}, data_io, session
            );
        }
        if (!same_spec(meta.spec, spec, managed)) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOTRECOVERABLE);
        }
    } catch (const std::system_error& e) {
        error = e.code().value();
    } catch (const std::exception& e) {
        rawstd_warning("%s\n", e.what());
        error = EIO;
    }

    if (alive.expired()) {
        co_return;
    }

    _probe_pending = false;

    // The next tick retries; a closing object's _members may already be
    // gone. A quorum lost meanwhile leaves the member to _recover(), whose
    // verdict on the copy is the newer one.
    if (error || _closing || _control->frozen() ||
        _control->recoveries() != recoveries) {
        co_return;
    }
    _members[idx].meta = meta;

    _install_slot(_members[idx], std::move(slot));
    _members[idx].reconnects_seen = 0;
    _members[idx].read_trusted = true;
    _members[idx].reachable = true;
    _members[idx].probe_announced = false;
    _refresh_voters();
    _resync_maybe_start();
}

/*
 * A Chunk opened while a member was away has no Slot for it, and the member
 * may be back in the set by another Chunk's recovery: connected before any
 * I/O, which would otherwise read without it, or count it as failed.
 */
rawstd::Task<void> Chunk::_connect_missing() {
    const uint64_t recoveries = _control->recoveries();
    if (recoveries == _connected_recoveries || _control->frozen()) {
        co_return;
    }
    bool all = true;
    for (size_t i = 0; i < _members.size(); ++i) {
        Member& member = _members[i];
        if (member.slot || _state(i) != MemberState::IN_SYNC) {
            continue;
        }
        std::unique_ptr<Slot> slot;
        RawstorObjectMeta meta;
        try {
            slot = co_await connect_slot(_queue, member.location, _excluded);
            meta = co_await open_member(
                *slot, _id, _offset, 0, RawstdUUID{}, !member.witness,
                RawstdUUID{}
            );
        } catch (const std::exception& e) {
            rawstd_warning("%s\n", e.what());
            all = false;
            continue;
        }
        // Other I/O may have connected it meanwhile.
        if (member.slot) {
            continue;
        }
        if (!same_spec(meta.spec, _spec, _mds.has_value())) {
            all = false;
            continue;
        }
        _install_slot(member, std::move(slot));
        member.meta = meta;
        member.reconnects_seen = 0;
        member.read_trusted = meta.state != RAWSTOR_OBJECT_SYNC_STATE_LOST;
        member.reachable = true;
        member.probe_announced = false;
        _refresh_voters();
    }
    // Only now: I/O arriving meanwhile connects for itself. A member left
    // without a Slot is tried again by the next one.
    if (all) {
        _connected_recoveries = recoveries;
    }
}

rawstd::Task<void>
Chunk::_recover_ask(size_t idx, RawstorObjectMeta& meta, char& answered) {
    // Only _recover() replaces the Slot of a frozen chunk's member.
    Slot* slot = _members[idx].slot.get();
    if (slot == nullptr) {
        co_return;
    }
    try {
        meta = (co_await slot->meta(_id, _offset, RawstdUUID{})).front();
        answered = 1;
    } catch (const std::system_error&) {
        // A new session is tried next.
    }
}

/*
 * A chunk frozen below its write quorum cannot record anything, so what this
 * process holds about the members may match no record of theirs: a decision
 * cut short, or every member lost at once. Once enough of them answer again,
 * they are reconnected and compared as at open (_reconcile_sync_set()).
 */
rawstd::DetachedTask Chunk::_recover() {
    MirrorControl& c = *_control;
    if (_closing || _readonly || _members.size() == 1 || _recover_pending ||
        _resync_attached != 0 || !c.frozen() || c.superseded() ||
        c.resyncing()) {
        co_return;
    }
    _recover_pending = true;
    // Clears the flag on every way out, or no later probe would try again.
    // The Chunk may be gone by then.
    struct Pending {
        Chunk& chunk;
        std::weak_ptr<void> alive;
        ~Pending() {
            if (!alive.expired()) {
                chunk._recover_pending = false;
            }
        }
    } pending{*this, _alive};
    // Another open may recover the chunk, and lose its quorum again, while
    // the answers are gathered: they describe the set only if none did.
    const uint64_t recoveries = c.recoveries();

    std::weak_ptr<void> alive = _alive;
    // Copied out: the Chunk may be gone by the time a connect completes.
    rawio::Queue& queue = _queue;
    const RawstdUUID id = _id;
    const uint64_t offset = _offset;
    std::vector<rawstd::URI> locations;
    std::vector<bool> witness;
    std::vector<RawstdUUID> sessions;
    for (const Member& m : _members) {
        locations.push_back(m.location);
        witness.push_back(m.witness);
        sessions.push_back(m.slot ? m.slot->session_id() : RawstdUUID{});
    }

    std::vector<std::unique_ptr<Slot>> slots(locations.size());
    std::vector<RawstorObjectMeta> metas(locations.size());
    // A session that still answers is kept: a second one next to it would
    // count as another writer of the copy, and nothing would be healed.
    std::vector<char> answered(locations.size(), 0);
    {
        BackgroundGuard guard(*this);
        co_await rawstd::gather(locations.size(), [&](size_t i) {
            return _recover_ask(i, metas[i], answered[i]);
        });
    }
    if (alive.expired() || _closing) {
        co_return;
    }
    // All at once: a member that fails slowly delays none of the others.
    co_await rawstd::gather(locations.size(), [&](size_t i) {
        return connect_member(
            queue, locations[i], id, offset, !witness[i], sessions[i],
            answered[i], metas[i], slots[i], _excluded
        );
    });
    if (alive.expired() || _closing) {
        co_return;
    }

    BackgroundGuard guard(*this);
    std::vector<std::pair<RawstorObjectMeta, bool>> before;
    before.reserve(_members.size());
    bool recovered = false;
    co_await _lock();
    {
        // Releases the lock on every way out of this scope.
        struct Locked {
            Chunk& chunk;
            ~Locked() { chunk._unlock(); }
        } locked{*this};

        if (!_closing && c.frozen() && !c.superseded() && !c.resyncing() &&
            c.recoveries() == recoveries) {
            for (size_t i = 0; i < _members.size(); ++i) {
                Member& m = _members[i];
                before.emplace_back(m.meta, m.reachable);
                const bool found = answered[i] || slots[i];
                m.reachable =
                    found && same_spec(metas[i].spec, _spec, _mds.has_value());
                if (found) {
                    m.meta = metas[i];
                    // Judged by its record from now on, as at any open.
                    m.recreated = false;
                }
            }
            // A copy made anew, by this process or another, has no sync
            // id. A set none of whose answers carries one cannot tell it
            // from a copy with data, and stays frozen.
            bool identified = false;
            for (const Member& m : _members) {
                identified |=
                    m.reachable && m.meta.config.sync_history[0] != 0 &&
                    m.meta.config.role != RAWSTOR_OBJECT_MEMBER_SYNCING;
            }
            try {
                for (size_t i = 0; identified && i < _members.size(); ++i) {
                    if (_members[i].reachable &&
                        metas[i].config.epoch > c.epoch()) {
                        _expect_membership(MirrorConfig{metas[i].config, {}});
                    }
                }
                if (identified) {
                    _reconcile_sync_set();
                    recovered = true;
                }
            } catch (const std::exception& e) {
                rawstd_debug(
                    "Mirror recovery not possible yet: %s\n", e.what()
                );
            }
            for (size_t i = 0; i < _members.size(); ++i) {
                Member& m = _members[i];
                if (!recovered) {
                    m.meta = before[i].first;
                    m.reachable = before[i].second;
                } else if (slots[i] || answered[i]) {
                    if (slots[i]) {
                        _install_slot(m, std::move(slots[i]));
                    }
                    m.probe_announced = false;
                }
            }
        }
    }

    if (recovered) {
        rawstd_info("Mirror members compared anew after a lost quorum\n");
        _refresh_voters();
        _heal_maybe_start();
        _resync_maybe_start();
    }
}

/*
 * Whether member `idx` may serve reads (`trusted`), and with what the check
 * failed: `error` is the errno of the failed state query, 0 when it was
 * answered. A member whose session cannot even answer it is not read from
 * either: the read would spend a second retry budget on the same dead
 * session.
 */
rawstd::Task<void> Chunk::_read_trusted(size_t idx, char& trusted, int& error) {
    Member& member = _members[idx];
    trusted = 1;
    error = 0;
    // A recovery may have found any copy LOST, whatever this Chunk held.
    const uint64_t recoveries = _control->recoveries();
    const bool recovered = recoveries != member.recoveries_seen;
    if (!recovered && !_control->dirty() && member.read_trusted) {
        // A clean close flushes before marking CLEAN: nothing a restart
        // could have lost.
        co_return;
    }
    const uint64_t reconnects = member.slot->reconnects();
    if (!recovered && reconnects == member.reconnects_seen) {
        trusted = member.read_trusted;
        co_return;
    }
    try {
        RawstorObjectMeta meta =
            (co_await member.slot->meta(_id, _offset, RawstdUUID{})).front();
        member.meta.state = meta.state;
        member.reconnects_seen = reconnects;
        member.recoveries_seen = recoveries;
        member.read_trusted = meta.state != RAWSTOR_OBJECT_SYNC_STATE_LOST;
    } catch (const std::system_error& e) {
        error = e.code().value() ? e.code().value() : EIO;
    }
    trusted = member.read_trusted;
}

/*
 * Checks, at once, which of `group` may serve reads: the members that can be
 * trusted go to `good`, the ones that cannot (a restarted copy that lost
 * writes) to `suspect`, and the ones whose session could not even answer
 * the check to `unanswered`, with `error` the last of their errors.
 */
rawstd::Task<void> Chunk::_read_select(
    const std::vector<size_t>& group, std::vector<size_t>& good,
    std::vector<size_t>& suspect, std::vector<size_t>& unanswered, int& error
) {
    std::vector<char> trusted(group.size(), 1);
    std::vector<int> errors(group.size(), 0);
    co_await rawstd::gather(group.size(), [&](size_t i) {
        return _read_trusted(group[i], trusted[i], errors[i]);
    });
    for (size_t i = 0; i < group.size(); ++i) {
        size_t idx = group[i];
        if (errors[i]) {
            rawstd_warning(
                "Mirror member read failed: %s: %s; trying next member\n",
                _member_str(_members[idx]).c_str(), strerror(errors[i])
            );
            unanswered.push_back(idx);
            error = errors[i];
        } else {
            (trusted[i] ? good : suspect).push_back(idx);
        }
    }
}

/*
 * Read failover state: in-sync members are tried in target-list order, the
 * reference first. Members whose session is retrying a failed operation
 * (other than the reference) are tried after the others: they are most
 * likely dead, and every read asking them would spend a retry budget on it
 * before reaching a live copy. The members' states are checked at once, not
 * one after another, so a read meeting several dead members waits for one
 * retry budget, not one for each. A member that cannot be trusted serves
 * only when no trusted one exists at all. A failed member is handled once
 * another member served the data: a payload error (EPROTO) triggers a
 * read-repair of the region, a transport error, or a failed state check,
 * marks the member stale (with a durable degrade if the object is DIRTY,
 * case F6). If every member fails, the error is reported without touching
 * the states.
 */
rawstd::Task<size_t> Chunk::_read(
    uint64_t offset, std::function<rawstd::Task<size_t>(Slot&)> issue,
    std::function<void(std::vector<char>&, size_t)> copy_to
) {
    // Keep the epoch captured by issue before replica selection, even if
    // the configuration changes while checking candidates.
    co_await _connect_missing();
    std::vector<size_t> order;
    order.reserve(_members.size());
    for (size_t i = 0; i < _members.size(); ++i) {
        if (!_members[i].witness && _state(i) == MemberState::IN_SYNC &&
            _members[i].slot && !_control->healing(i)) {
            order.push_back(i);
        }
    }
    // Until the copies are made equal, the reference is the one to trust.
    // Otherwise rotate across in-sync copies so reads spread across mirrors.
    const size_t reference = _control->reference();
    auto first = std::find(order.begin(), order.end(), reference);
    if (first != order.end()) {
        std::rotate(order.begin(), first, first + 1);
    } else if (order.size() > 1) {
        const size_t start = _read_cursor++ % order.size();
        if (start != 0) {
            std::rotate(order.begin(), order.begin() + start, order.end());
        }
    }
    std::vector<size_t> head;
    std::vector<size_t> tail;
    for (size_t idx : order) {
        bool dead = idx != reference && _members[idx].slot->retrying();
        (dead ? tail : head).push_back(idx);
    }

    std::vector<std::pair<size_t, int>> failures;
    failures.reserve(_members.size());
    // Members that could not answer the state check: lost, not corrupted.
    std::vector<size_t> unanswered;
    int last_error = 0;

    std::vector<size_t> good;
    std::vector<size_t> suspect;
    bool any_trusted = false;

    // 0: the trusted members of `head`; 1: those of `tail`, checked only
    // now; 2: the members that cannot be trusted, when nothing else could.
    for (int stage = 0; stage < 3; ++stage) {
        std::vector<size_t> candidates;
        if (stage == 0) {
            co_await _read_select(head, good, suspect, unanswered, last_error);
            any_trusted = !good.empty();
            candidates = std::move(good);
        } else if (stage == 1) {
            if (tail.empty()) {
                continue;
            }
            co_await _read_select(tail, good, suspect, unanswered, last_error);
            any_trusted = any_trusted || !good.empty();
            candidates = std::move(good);
        } else {
            if (any_trusted) {
                continue;
            }
            candidates = std::move(suspect);
        }

        for (size_t idx : candidates) {
            try {
                size_t result = co_await issue(*_members[idx].slot);

                std::vector<size_t> lost;
                for (const auto& failure : failures) {
                    size_t fidx = failure.first;
                    int ferror = failure.second;
                    if (_readonly) {
                        /* Nothing here may write (read-repair/degrade). */
                    } else if (ferror == EPROTO) {
                        std::vector<char> data(result);
                        copy_to(data, result);
                        _read_repair(fidx, offset, std::move(data), _alive);
                    } else if (_control->dirty()) {
                        /*
                         * While DIRTY a lost session may hide a restarted
                         * backend that lost acknowledged writes: the member
                         * must be excluded durably (docs/mirroring.md, case
                         * F6).
                         */
                        lost.push_back(fidx);
                    }
                    /*
                     * While CLEAN a transport failure loses nothing (a clean
                     * close flushes before marking CLEAN): the member stays
                     * in the set and the next operation will retry it.
                     */
                }
                // A member whose state is unknown is not repaired, whatever
                // its error was: the rest of its copy may be stale too. The
                // check is made only while DIRTY.
                if (!_readonly) {
                    lost.insert(
                        lost.end(), unanswered.begin(), unanswered.end()
                    );
                }
                // All at once: degraded one by one, the first would record
                // its exclusion on the others that failed, and spend a
                // whole retry budget on each of them.
                if (!lost.empty()) {
                    _degrade_detached(std::move(lost), _alive);
                }

                co_return result;
            } catch (const std::system_error& e) {
                int error = e.code().value();
                // A newer configuration invalidates the choice of replicas.
                // Do not fall back to a potentially excluded copy.
                if (error == ESTALE) {
                    throw;
                }
                rawstd_warning(
                    "Mirror member read failed: %s: %s; trying next member\n",
                    _member_str(_members[idx]).c_str(), strerror(error)
                );
                failures.push_back({idx, error});
                last_error = error;
            }
        }
    }

    RAWSTD_THROW_SYSTEM_ERROR(last_error ? last_error : EIO);
}

/*
 * Rewrites a region on an member that served a corrupted payload. The repair
 * goes through the dirty gate (repairing a CLEAN copy could otherwise
 * leave a torn region behind a CLEAN mark on a crash) and runs detached
 * from the read that triggered it.
 */
rawstd::DetachedTask Chunk::_read_repair(
    size_t idx, uint64_t offset, std::vector<char> data,
    std::weak_ptr<void> alive
) {
    BackgroundGuard guard(*this);

    if (_closing) {
        co_return;
    }

    try {
        co_await _with_dirty();
    } catch (const std::exception& e) {
        rawstd_error("Read repair aborted: %s\n", e.what());
        co_return;
    }

    if (alive.expired() || _closing) {
        co_return;
    }

    if (_state(idx) != MemberState::IN_SYNC) {
        co_return;
    }

    rawstd_warning("Read repair: rewriting a corrupted region\n");

    try {
        size_t result = co_await _members[idx].slot->pwrite(
            data.data(), data.size(), offset, false, _epoch()
        );
        if (alive.expired()) {
            co_return;
        }
        if (result != data.size()) {
            rawstd_error("Read repair failed: short write\n");
            _degrade_detached({idx}, alive);
        }
    } catch (const std::exception& e) {
        if (alive.expired()) {
            co_return;
        }
        rawstd_error("Read repair failed: %s\n", e.what());
        _degrade_detached({idx}, alive);
    }
}

rawstd::DetachedTask
Chunk::_degrade_detached(std::vector<size_t> idxs, std::weak_ptr<void> alive) {
    if (alive.expired()) {
        co_return;
    }
    // Runs to the end even while closing: close() waits for it, so the
    // CLEAN mark leaves the degraded members out.
    BackgroundGuard guard(*this);
    try {
        co_await _degrade(std::move(idxs));
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
    }
}

rawstd::Task<size_t> Chunk::_read_fenced(
    uint64_t offset, std::function<rawstd::Task<size_t>(Slot&, uint64_t)> issue,
    std::function<void(std::vector<char>&, size_t)> copy_to
) {
    for (size_t attempt = 0; attempt < 16; ++attempt) {
        uint64_t epoch = _epoch();
        std::exception_ptr error;
        bool stale = false;
        try {
            co_return co_await _read(
                offset,
                [&issue, epoch](Slot& slot) { return issue(slot, epoch); },
                copy_to
            );
        } catch (const std::system_error& e) {
            error = std::current_exception();
            stale = e.code().value() == ESTALE;
        }
        // A writer takes another writer's epoch over from the members; a
        // READONLY chunk takes part in no decision and asks the MDS. A
        // version is not where the chunk is published.
        if (!_version && (!stale || _readonly) && co_await _moved_away()) {
            // A superseded chunk is replaced by the caller, which repeats the
            // read on the chunk opened anew.
            RAWSTD_THROW_SYSTEM_ERROR(superseded() && stale ? ESTALE : EIO);
        }
        if (!stale) {
            std::rethrow_exception(error);
        }
        // This process may have raised the epoch of the copies while its
        // configuration is still being persisted: finish that transition
        // first. An epoch that did not change is another writer's, whose
        // decision is taken over. A READONLY chunk takes part in no
        // decision, and a superseded one has none to take over: the caller
        // sees ESTALE.
        co_await _lock();
        try {
            if (_epoch() == epoch) {
                if (_readonly || superseded()) {
                    // An epoch can change without a membership revision.
                    // A live MDS reader reopens to revalidate its copies;
                    // it must not decide the register just to refresh them.
                    if (_readonly && _mds && !_version) {
                        _control->set_superseded();
                    }
                    RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
                }
                co_await _adopt();
            }
        } catch (...) {
            _unlock();
            throw;
        }
        _unlock();
    }
    RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

rawstd::Task<size_t> Chunk::pread(void* buf, size_t size, uint64_t offset) {
    _check_range(offset, size);
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        'o', "pread(): size = %zu, offset = %" PRIu64 "\n", size, offset
    );

    try {
        size_t result = co_await _read_fenced(
            offset,
            [buf, size, offset](Slot& slot, uint64_t epoch) {
                return slot.pread(buf, size, offset, epoch);
            },
            [buf](std::vector<char>& dst, size_t n) {
                memcpy(dst.data(), buf, n);
            }
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = %zu, error = 0\n", result
        );
        co_return result;
    } catch (const std::system_error& e) {
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = 0, error = %d\n", e.code().value()
        );
        throw;
    }
}

rawstd::Task<size_t>
Chunk::preadv(iovec* iov, unsigned int niov, size_t size, uint64_t offset) {
    _check_range(offset, size);
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        'o', "preadv(): size = %zu, offset = %" PRIu64 "\n", size, offset
    );

    try {
        size_t result = co_await _read_fenced(
            offset,
            [iov, niov, size, offset](Slot& slot, uint64_t epoch) {
                return slot.preadv(iov, niov, size, offset, epoch);
            },
            [iov, niov](std::vector<char>& dst, size_t n) {
                rawstd_iovec_to_buf(iov, niov, 0, dst.data(), n);
            }
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = %zu, error = 0\n", result
        );
        co_return result;
    } catch (const std::system_error& e) {
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = 0, error = %d\n", e.code().value()
        );
        throw;
    }
}

uint64_t Chunk::_epoch() const {
    return _control->epoch();
}

rawstd::Task<size_t>
Chunk::pwrite(const void* buf, size_t size, uint64_t offset, bool sync) {
    _check_range(offset, size);

    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        'o', "pwrite(): size = %zu, offset = %" PRIu64 ", sync = %d\n", size,
        offset, sync
    );

    // A READONLY chunk (create()'s `flags`) never writes anything.
    if (_readonly) {
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    }

    constexpr size_t zero_align = 4096;
    const bool zero = size >= zero_align && (offset & (zero_align - 1)) == 0 &&
                      (size & (zero_align - 1)) == 0 &&
                      rawstd_buffer_is_zero(buf, size);

    WriteTicket ticket(*this);

    try {
        co_await _with_dirty();
        size_t result = co_await _fan_out_write(
            offset, size,
            [this, buf, size, offset, sync,
             zero](Slot& slot) -> rawstd::Task<size_t> {
                if (zero) {
                    return slot.write_zeroes(
                        size, offset, true, sync, _epoch()
                    );
                }
                return slot.pwrite(buf, size, offset, sync, _epoch());
            }
        );
        if (!sync) {
            _unflushed = true;
        }
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = %zu, error = 0\n", result
        );
        co_return result;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = 0, error = %s\n", e.what()
        );
        throw;
    }
}

rawstd::Task<size_t> Chunk::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset, bool sync
) {
    _check_range(offset, size);
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        'o', "pwritev(): size = %zu, offset = %" PRIu64 ", sync = %d\n", size,
        offset, sync
    );

    // A READONLY chunk (create()'s `flags`) never writes anything.
    if (_readonly) {
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    }

    constexpr size_t zero_align = 4096;
    const bool zero = size >= zero_align && (offset & (zero_align - 1)) == 0 &&
                      (size & (zero_align - 1)) == 0 &&
                      rawstd_iov_is_zero(iov, niov, size);

    WriteTicket ticket(*this);

    try {
        co_await _with_dirty();
        size_t result = co_await _fan_out_write(
            offset, size,
            [this, iov, niov, size, offset, sync,
             zero](Slot& slot) -> rawstd::Task<size_t> {
                if (zero) {
                    return slot.write_zeroes(
                        size, offset, true, sync, _epoch()
                    );
                }
                return slot.pwritev(iov, niov, size, offset, sync, _epoch());
            }
        );
        if (!sync) {
            _unflushed = true;
        }
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = %zu, error = 0\n", result
        );
        co_return result;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = 0, error = %s\n", e.what()
        );
        throw;
    }
}

rawstd::Task<size_t> Chunk::discard(size_t size, uint64_t offset) {
    _check_range(offset, size);

    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        'o', "discard(): size = %zu, offset = %" PRIu64 "\n", size, offset
    );

    // A READONLY chunk (create()'s `flags`) never writes anything.
    if (_readonly) {
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    }

    // discard() is purely advisory (see rawstor::Backend::discard()'s own
    // doc comment) -- it doesn't dirty the object the way pwrite()/
    // write_zeroes() do, so unlike those it doesn't bump _writes_issued/
    // go through the dirty gate: flush() has nothing to wait for or
    // durability-cover on its account, and nothing acknowledged could be
    // lost from a failed member here. Still fanned out to every in-sync member,
    // same as a write, so every replica's space accounting stays
    // consistent.
    // 0/0 rather than offset/size: discard() never actually changes what
    // a read returns, so unlike a real write there's nothing here for a
    // concurrent resync sweep to race with (no chunk park, no clearing a
    // needs-copy bit) -- it still reaches the SYNCING member, same as every
    // other in-sync member, purely for its own space-accounting consistency.
    try {
        size_t result = co_await _fan_out_write(
            0, 0, [this, size, offset](Slot& slot) -> rawstd::Task<size_t> {
                return slot.discard(size, offset, _epoch());
            }
        );
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = %zu, error = 0\n", result
        );
        co_return result;
    } catch (const std::system_error& e) {
        rawstd_error("%s\n", strerror(e.code().value()));
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = 0, error = %d\n", EIO
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

rawstd::Task<size_t>
Chunk::write_zeroes(size_t size, uint64_t offset, bool unmap, bool sync) {
    _check_range(offset, size);

    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT(
        'o',
        "write_zeroes(): size = %zu, offset = %" PRIu64
        ", unmap = %d, sync = %d\n",
        size, offset, unmap, sync
    );

    // A READONLY chunk (create()'s `flags`) never writes anything.
    if (_readonly) {
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    }

    WriteTicket ticket(*this);

    try {
        co_await _with_dirty();
        size_t result = co_await _fan_out_write(
            offset, size,
            [this, size, offset, unmap,
             sync](Slot& slot) -> rawstd::Task<size_t> {
                return slot.write_zeroes(size, offset, unmap, sync, _epoch());
            }
        );
        if (!sync) {
            _unflushed = true;
        }
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = %zu, error = 0\n", result
        );
        co_return result;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        RAWSTD_TRACE_EVENT_MESSAGE(
            trace_event, "result = 0, error = %s\n", e.what()
        );
        throw;
    }
}

rawstd::Task<void> Chunk::flush() {

    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('o', "%s\n", "flush()");

    // A target fixed now, rather than waiting for
    // "nothing outstanding", is what keeps this from starving under a
    // continuous write stream: a live in-flight count can hover above zero
    // forever if a new write always fills the slot a completing one just
    // freed, but this target is fixed the moment flush() is called, so
    // the barrier reaching it is only ever a matter of the writes already
    // issued finishing -- unaffected by anything issued afterward, same as
    // fsync() never covering a write that hasn't happened yet.
    co_await _writes.settled();

    // Nothing written since the last successful flush (or ever) -- every
    // member's own flush() below would be a pure no-op round trip, so skip
    // dispatching it at all. Not cleared on failure below: a failed flush
    // leaves whatever was dirty still not durable.
    if (!_unflushed) {
        RAWSTD_TRACE_EVENT_MESSAGE(trace_event, "error = 0 (nothing dirty)\n");
        co_return;
    }

    // A configuration transition must finish before its epoch is used
    // for the durability barrier on the surviving members.
    while (_meta_gate.running()) {
        co_await _meta_gate.settle();
    }
    try {
        co_await _fan_out_write(
            0, 0, [this](Slot& slot) -> rawstd::Task<size_t> {
                return _flush_one(slot);
            }
        );
        _unflushed = false;
        RAWSTD_TRACE_EVENT_MESSAGE(trace_event, "error = 0\n");
    } catch (const std::system_error& e) {
        rawstd_error("%s\n", strerror(e.code().value()));
        RAWSTD_TRACE_EVENT_MESSAGE(trace_event, "error = %d\n", EIO);
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

rawstd::Task<void> Chunk::close(bool clean, bool replaced) {
    rawstd::TraceEvent trace_event = RAWSTD_TRACE_EVENT('o', "%s\n", "close()");

    // Every write issued before this call is guaranteed durable before
    // this function's own Task completes -- matches this function's
    // documented contract ("pending write buffers are flushed... before
    // the close completes"), and flush() already handles waiting for a
    // write still in flight (its own @p cb not fired yet) rather than
    // racing its connection/fd out from under it. Every connection below
    // is still closed regardless of a flush failure -- leaking them over
    // it would be worse than reporting the failure alongside an otherwise
    // clean close.
    // A replacement restarts the copy itself, and a close that is not clean
    // does not wait for anything.
    if (clean && !replaced && !superseded()) {
        co_await _resync_drain();
    }
    _closing = true;
    // Only a replacement can take over a skipped flush. Decide here,
    // where another queue cannot change the result of the check.
    const bool skip_flush = superseded();
    bool flush_failed = skip_flush && clean && !replaced;
    try {
        if (skip_flush) {
            // Pending writes still need the control to handle stale replies.
            co_await _writes.settled();
        } else {
            co_await flush();
        }
    } catch (const std::system_error& e) {
        flush_failed = true;
        rawstd_error(
            "Chunk::close(): flush failed: %s\n", strerror(e.code().value())
        );
    }

    // A running resync is aborted and every background coroutine still
    // issuing I/O on the members' Slots finishes before they are closed.
    co_await _stop_background();

    // A metadata barrier may be in flight even before DIRTY is set (e.g.
    // one triggered by a detached read-repair): settled first, or tearing
    // the connections down below would race it out from under itself.
    co_await _meta_gate.settle();

    // The members mark themselves CLEAN once their last session left
    // cleanly (docs/multiattach.md, "DIRTY, CLEAN and LOST"). These
    // sessions leave cleanly unless this is no clean close, a write or a
    // flush failed, or an exclusion is still unrecorded -- then the
    // copies they wrote go LOST, the safe direction.
    MirrorControl& c = *_control;
    co_await _lock();
    co_await _resync_release();
    bool leave = clean && !flush_failed && !_write_failed && !_any_leaving() &&
                 c.exclusions_recorded() && !c.unhealed();
    // Only the members in the set: an excluded one's record is rewritten
    // by its next resync anyway. A witness takes no writes, so it has no
    // session to leave (an MDS hosting it doesn't know LEAVE at all).
    std::vector<Slot*> leaving;
    for (size_t i = 0; leave && i < _members.size(); ++i) {
        if (_members[i].slot && !_members[i].witness &&
            _state(i) == MemberState::IN_SYNC) {
            leaving.push_back(_members[i].slot.get());
        }
    }
    try {
        co_await rawstd::gather(leaving.size(), [&](size_t i) {
            return leaving[i]->leave();
        });
    } catch (const std::exception& e) {
        rawstd_warning("Chunk::close(): leave failed: %s\n", e.what());
    }
    c.release();
    _unlock();
    _control.reset();
    std::vector<Slot*> slots;
    for (auto& member : _members) {
        if (member.slot) {
            slots.push_back(member.slot.get());
        }
    }

    // Every Slot is closed concurrently; every one is still attempted
    // regardless of an earlier failure (gather() never abandons a task
    // still in flight). _members is cleared either way once gather()
    // returns -- by then every close() has actually been attempted, so
    // ~Chunk() (which still runs once the caller deletes this Chunk
    // after this Task completes) has nothing left to close.
    try {
        co_await rawstd::gather(slots.size(), [&](size_t i) {
            return slots[i]->close();
        });
        if (flush_failed) {
            RAWSTD_TRACE_EVENT_MESSAGE(trace_event, "error = %d\n", EIO);
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        RAWSTD_TRACE_EVENT_MESSAGE(trace_event, "error = 0\n");
    } catch (const std::system_error& e) {
        _members.clear();
        rawstd_error("%s\n", strerror(e.code().value()));
        RAWSTD_TRACE_EVENT_MESSAGE(trace_event, "error = %d\n", EIO);
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    _members.clear();
}

unsigned int Chunk::resync_failures() const noexcept {
    return _control->resync_failures();
}

} // namespace rawstor
