#include "target.hpp"
#include "tls.hpp"

#include "chunk.hpp"
#include "chunk_move.hpp"
#include "ec_chunk.hpp"
#include "location.hpp"
#include "mds_backend.hpp"
#include "object.hpp"
#include "opts.h"
#include "rate_pacer.hpp"
#include "slot.hpp"

#include <rawstor/list.h>
#include <rawstor/target.h>

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/list.h>
#include <rawstd/logging.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <algorithm>
#include <charconv>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <new>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {

// The owner an address stands for (docs/accounts.md): the account it names as
// user information, the default account when it names none. EINVAL for an
// account that is not a UUID.
RawstdUUID owner_of(const rawstd::URI& uri) {
    RawstdUUID id;
    const std::string& name = uri.username();
    if (name.empty()) {
        return rawstor::tls::default_owner();
    }
    if (rawstd_uuid_from_string(&id, name.c_str()) < 0) {
        // Not the whole URI: its user information may carry a password.
        rawstd_error(
            "%s://%s%s: account \"%s\" is not a UUID\n", uri.scheme().c_str(),
            uri.host().c_str(), uri.path().str().c_str(), name.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return id;
}

// The owner every URI of an address stands for: they must all agree, EINVAL
// otherwise.
RawstdUUID owner_of(const std::vector<rawstd::URI>& uris) {
    RawstdUUID owner = owner_of(uris.front());
    for (const rawstd::URI& uri : uris) {
        RawstdUUID other = owner_of(uri);
        if (rawstd_uuid_cmp(&owner, &other) != 0) {
            rawstd_error("target names different accounts\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }
    return owner;
}

// How long a version's write barrier may stand if its holder dies
// (docs/mds.md, "Versions").
const std::chrono::milliseconds version_freeze_lease{30000};

// An optional witness occupies the last location beyond the data width.
bool has_witness(const RawstorObjectSpec& spec, size_t members) noexcept {
    return members == spec.width + 1;
}

// Splits a path into '/'-separated segments, dropping the leading empty
// one the leading '/' itself produces -- "/a/b/c" -> {"a", "b", "c"}.
std::vector<std::string> path_segments(const std::string& path) {
    std::vector<std::string> ret;
    size_t start = !path.empty() && path.front() == '/' ? 1 : 0;
    while (start <= path.size()) {
        size_t end = path.find('/', start);
        if (end == std::string::npos) {
            ret.push_back(path.substr(start));
            break;
        }
        ret.push_back(path.substr(start, end - start));
        start = end + 1;
    }
    return ret;
}

void validate_not_empty(const std::vector<rawstd::URI>& uris) {
    if (!uris.empty()) {
        return;
    }

    rawstd_error("Empty uri list\n");
    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
}

// A connect()ed Slot's metadata methods take a bare id (like the
// Backend methods they wrap) rather than a full target -- extract it once
// here instead of in every one of this file's own call sites.
RawstdUUID uuid_from_target(const rawstd::URI& target) {
    return rawstor::parse_target_path(target.path().str()).id;
}

// The bound version embedded in a URI's own trailing path
// segments, if any -- see TargetPath's own doc comment in target.hpp.
RawstdUUID extract_version_id(const rawstd::URI& uri) {
    return rawstor::parse_target_path(uri.path().str()).version_id;
}

// This URI's own byte offset within the larger object it's one chunk of,
// if any -- see TargetPath's own doc comment in target.hpp. Doubles
// as the key the constructor below sorts every URI of a multi-chunk
// target into its own chunk by (see its own comment) -- distinct chunks
// always differ here, same-chunk mirrors never do.
uint64_t extract_offset(const rawstd::URI& uri) {
    return rawstor::parse_target_path(uri.path().str()).offset;
}

// The membership revision the URI's chunk has published, which an mds://
// target names as the `rev` parameter of each of its member URIs: nil
// when the URI has none.
RawstdUUID extract_revision(const rawstd::URI& uri) {
    RawstdUUID ret{};
    const std::optional<std::string> rev = uri.query().find("rev");
    if (rev && rawstd_uuid_from_string(&ret, rev->c_str()) != 0) {
        rawstd_error("Invalid revision in %s\n", uri.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return ret;
}

// The URI with its own trailing identity (TargetPath) stripped back off
// -- the Location it was built under (Location::create()'s own
// inverse). Calls URI::parent() once per identity segment instead of
// just once, now that the identity doesn't always fit in a single
// trailing one.
rawstd::URI strip_path(const rawstd::URI& uri) {
    rawstor::TargetPath path = rawstor::parse_target_path(uri.path().str());
    rawstd::URI ret = uri;
    for (unsigned int i = 0; i < path.segments; ++i) {
        ret = ret.parent();
    }
    return ret;
}

// Compared on each URI's own stripped location, not the raw URI string:
// two spellings of the same chunk mirror (e.g. "<uuid>" and "<uuid>/0",
// both offset 0 -- already guaranteed equal within one chunk's own uris
// by the constructor's own grouping) would otherwise pass as "different"
// and end up as two Members sharing one physical copy.
void validate_different_uris(const std::vector<rawstd::URI>& uris) {
    if (uris.empty()) {
        return;
    }

    std::set<rawstd::URI> seen;
    for (const auto& uri : uris) {
        rawstd::URI location = strip_path(uri);
        if (seen.find(location) != seen.end()) {
            rawstd_error("Different uris expected\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        seen.insert(location);
    }
}

// Every chunk's own uris in `uris`, in order -- offset-contiguous runs
// (Target's own storage is one flat, offset-sorted list, Target's own
// class doc comment in target.hpp), reconstructing the split
// Target::Target()'s own constructor already validated at parse time.
// Only create()/open() need every chunk's own uris at once; spec() only
// ever touches the first chunk (`.front()` of this method's own
// result), and meta()/sync_prepare() each touch exactly one
// chunk, named by their own `offset` parameter (chunk_uris_at_offset()
// below).
std::vector<std::vector<rawstd::URI>>
chunk_uris_by_offset(const std::vector<rawstd::URI>& uris) {
    std::vector<std::vector<rawstd::URI>> ret;
    for (const rawstd::URI& uri : uris) {
        if (ret.empty() ||
            extract_offset(ret.back().front()) != extract_offset(uri)) {
            ret.emplace_back();
        }
        ret.back().push_back(uri);
    }
    return ret;
}

// The uris of one specific chunk -- the one whose own offset segment
// equals `offset` (0 names an ordinary plain target's only chunk).
// Unlike chunk_uris_by_offset() above, this doesn't build every chunk's
// own list at once: meta()/sync_prepare() below take `offset`
// explicitly so a caller managing a real multi-chunk object can address
// any one of its chunks directly, not just the first. Throws ENOENT if
// no chunk in `uris` sits at `offset`.
std::vector<rawstd::URI>
chunk_uris_at_offset(const std::vector<rawstd::URI>& uris, uint64_t offset) {
    std::vector<rawstd::URI> ret;
    for (const rawstd::URI& uri : uris) {
        if (extract_offset(uri) == offset) {
            ret.push_back(uri);
        }
    }
    if (ret.empty()) {
        rawstd_error("No chunk at offset %llu\n", (unsigned long long)offset);
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    return ret;
}

// MDS targets name logical resources; their physical members come from the
// placement layout. An explicit offset selects one logical chunk, not a native
// metadata record on the MDS server.
bool is_opaque(const std::vector<rawstd::URI>& uris) {
    return uris.size() == 1 && uris.front().scheme() == "mds";
}

bool is_logical_chunk(const std::vector<rawstd::URI>& uris) {
    return is_opaque(uris) &&
           rawstor::parse_target_path(uris.front().path().str())
               .explicit_offset;
}

// The (stripped) locations resolve_spec()/resolve_meta()/resolve_chunks()
// should query for real offset `offset` -- `opaque` (is_opaque() above)
// means a single location whose own real per-chunk shape isn't reflected
// in `uris` at all: that one location answers regardless of which real
// `offset` was asked for, resolving it internally. A non-opaque target
// is fully self-describing instead: chunk_uris_at_offset() finds the
// exact group `offset` names, or throws ENOENT if none does.
std::vector<rawstd::URI> locations_for(
    const std::vector<rawstd::URI>& uris, uint64_t offset, bool opaque
) {
    std::vector<rawstd::URI> group =
        opaque ? uris : chunk_uris_at_offset(uris, offset);
    std::vector<rawstd::URI> ret;
    ret.reserve(group.size());
    for (const auto& uri : group) {
        ret.push_back(strip_path(uri));
    }
    return ret;
}

// Every URI in `targets` must name the same logical resource as `id`/
// `version_id` -- compared on their *parsed* values (uuid_from_target()/
// extract_version_id()), not the raw path string, so equivalent-but-
// differently-spelled URIs (e.g. "<uuid>" and "<uuid>/0" -- offset is
// already guaranteed equal within one chunk's own uris, both landed in
// the same bucket via extract_offset() in the constructor below) are
// correctly accepted as the same resource rather than rejected as a
// mismatch. Takes the expected id/version_id explicitly rather than
// deriving them from `targets.front()` itself, so the same check works
// both within one chunk's own uris and across every chunk's own uris of
// a multi-chunk target (Target's own class doc comment: the whole
// target agrees on one id/version_id, not just one chunk's own uris).
void validate_same_uuid(
    const std::vector<rawstd::URI>& targets, const RawstdUUID& id,
    const RawstdUUID& version_id
) {
    for (const auto& target : targets) {
        RawstdUUID other_id = uuid_from_target(target);
        if (rawstd_uuid_cmp(&id, &other_id) != 0) {
            rawstd_error("Equal UUID expected\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        RawstdUUID other_version_id = extract_version_id(target);
        if (rawstd_uuid_cmp(&other_version_id, &version_id) != 0) {
            rawstd_error("Equal version expected\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }
}

// Parses optional direct-EC query parameters (`?ec=k+m[&strip=N][&rot=R]`)
// from a target URI list. Returns std::nullopt if no URI carries `ec`.
std::optional<rawstor::EcConfig> parse_ec_config(
    const std::vector<rawstd::URI>& uris, uint64_t logical_size = 0
) {
    auto parameter = [&](std::string_view name) {
        std::optional<std::string_view> result;
        for (const auto& uri : uris) {
            for (const auto& [key, value] : uri.query().params()) {
                if (key != name) {
                    continue;
                }
                if (result && *result != value) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                result = value;
            }
        }
        return result;
    };
    auto ec = parameter("ec");
    if (!ec) {
        return std::nullopt;
    }
    auto number = [](std::string_view text) {
        uint32_t value = 0;
        const auto end = text.data() + text.size();
        auto [ptr, error] = std::from_chars(text.data(), end, value);
        if (error != std::errc{} || ptr != end || value == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        return value;
    };
    const auto plus = ec->find('+');
    if (plus == std::string_view::npos) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const auto k = number(ec->substr(0, plus));
    const auto m = number(ec->substr(plus + 1));
    if (k > 32 || m > 32 || k + m != uris.size()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    rawstor::EcConfig cfg{};
    cfg.k = static_cast<uint8_t>(k);
    cfg.m = static_cast<uint8_t>(m);
    if (auto strip = parameter("strip")) {
        cfg.strip_size = number(*strip);
    }
    if (auto rot = parameter("rot")) {
        cfg.rotation_stripes = number(*rot);
    }
    cfg.logical_size = logical_size;
    if (!cfg.valid_layout() || (logical_size && !cfg.valid())) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return cfg;
}

// One URI's worth of Target::create()/remove() work: connect a
// single-backend Slot just for this call, do the one metadata op, close
// it again. Factored out so create()/remove() can fan these out across
// every URI via rawstd::gather() instead of awaiting them one at a time.
// The op's own exception (if any) is recorded rather than let propagate
// directly -- co_await isn't allowed inside a catch block, so close()
// couldn't run there -- and rethrown only after close() has run outside
// the handler, so the connection doesn't leak on a failed op the way it
// would if close() were simply skipped. close() itself never throws
// (Slot::close()'s own doc comment: any backend's own failure is logged
// and swallowed, best-effort), so this never masks the op's own
// exception with a second one.
rawstd::Task<void> create_one(
    rawio::Queue& queue, const rawstd::URI& target, const RawstorObjectSpec& sp,
    const RawstdUUID& owner, RawstorMemberRole role = RAWSTOR_MEMBER_DATA
) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        co_await slot->create(id, offset, sp, role, owner);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

/*
 * Records the first value of a chunk's register on its `members`: epoch 1,
 * one generation `sync_id` (a fresh one if 0) and, from `membership` (one
 * entry per member, when given), each member's membership reference and
 * summary. With `taken_ok`, a member whose register another proposer has
 * already decided for the same membership is left as it is; otherwise its
 * refusal is EIO.
 */
rawstd::Task<void> initialize_members(
    rawio::Queue& queue, const std::vector<rawstd::URI>& members,
    const std::vector<RawstorObjectConfig>* membership = nullptr,
    uint64_t sync_id = 0, bool taken_ok = false
) {
    if (membership && membership->size() != members.size()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const RawstorObjectBallot initial_ballot{1, 1};
    RawstorObjectConfig config{};
    config.epoch = 1;
    config.sync_history[0] = sync_id;
    if (config.sync_history[0] == 0) {
        RawstdUUID generation{};
        if (rawstd_uuid7_init(&generation) != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        memcpy(
            &config.sync_history[0], generation.bytes + 8,
            sizeof(config.sync_history[0])
        );
    }
    config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    // Persist one CLEAN generation on all members. A witness is last in
    // the location list and becomes a voter only after the data members.
    // A failure is rolled back with the creation.
    for (size_t i = 0; i < members.size(); ++i) {
        if (membership) {
            const RawstorObjectConfig& m = (*membership)[i];
            memcpy(config.revision, m.revision, sizeof(config.revision));
            config.phase = m.phase;
            memcpy(config.plan_id, m.plan_id, sizeof(config.plan_id));
            config.plan_gen = m.plan_gen;
            config.source = m.source;
            config.target = m.target;
        }
        auto slot =
            co_await rawstor::Slot::create(queue, strip_path(members[i]));
        std::exception_ptr error;
        try {
            RawstorObjectMeta meta{};
            // The first decision of the register, taken without a prepare:
            // no proposer has promised anything on a new member.
            if (!co_await slot->sync_accept(
                    uuid_from_target(members[i]), extract_offset(members[i]),
                    static_cast<uint8_t>(i), initial_ballot,
                    RawstorObjectBallot{}, config, meta
                ) &&
                !(taken_ok && meta.config.epoch != 0 &&
                  (!membership || memcmp(
                                      meta.config.revision, config.revision,
                                      sizeof(config.revision)
                                  ) == 0))) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
        } catch (...) {
            error = std::current_exception();
        }
        co_await slot->close();
        if (error) {
            std::rethrow_exception(error);
        }
    }
}

rawstd::Task<void> remove_one(rawio::Queue& queue, const rawstd::URI& target) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    RawstdUUID version_id = extract_version_id(target);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        if (rawstd_uuid_is_nil(&version_id)) {
            co_await slot->remove(id, offset);
        } else {
            co_await slot->remove_version(id, offset, version_id);
        }
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> create_version_one(
    rawio::Queue& queue, const rawstd::URI& target, const RawstdUUID& version_id
) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        co_await slot->create_version(id, offset, version_id);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> freeze_one(
    rawio::Queue& queue, const rawstd::URI& target, const RawstdUUID& token,
    std::chrono::milliseconds lease
) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        co_await slot->freeze(id, offset, token, lease);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> thaw_one(
    rawio::Queue& queue, const rawstd::URI& target, const RawstdUUID& token
) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        co_await slot->thaw(id, offset, token);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

// Thaws every member, each attempted; the first error is left in `first`
// instead of thrown, so a caller already unwinding can use it.
rawstd::Task<void> thaw_many(
    rawio::Queue& queue, const std::vector<rawstd::URI>& members,
    const RawstdUUID& token, std::exception_ptr& first
) {
    std::vector<rawstd::Task<void>> tasks;
    tasks.reserve(members.size());
    for (const auto& uri : members) {
        tasks.push_back(thaw_one(queue, uri, token));
    }
    for (auto& task : tasks) {
        try {
            co_await task;
        } catch (...) {
            if (!first) {
                first = std::current_exception();
            }
        }
    }
}

// Freezes every member or none: on a failure the ones already frozen are
// thawed before it is rethrown.
rawstd::Task<void> freeze_many(
    rawio::Queue& queue, const std::vector<rawstd::URI>& members,
    const RawstdUUID& token, std::chrono::milliseconds lease
) {
    std::vector<rawstd::Task<void>> tasks;
    tasks.reserve(members.size());
    for (const auto& uri : members) {
        tasks.push_back(freeze_one(queue, uri, token, lease));
    }
    std::vector<rawstd::URI> frozen;
    std::exception_ptr error;
    for (size_t i = 0; i < members.size(); ++i) {
        try {
            co_await tasks[i];
            frozen.push_back(members[i]);
        } catch (...) {
            if (!error) {
                error = std::current_exception();
            }
        }
    }
    if (error) {
        std::exception_ptr ignored;
        co_await thaw_many(queue, frozen, token, ignored);
        std::rethrow_exception(error);
    }
}

rawstd::Task<void>
resize_one(rawio::Queue& queue, const rawstd::URI& target, uint64_t new_size) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        co_await slot->resize(id, offset, new_size);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> transfer_one(
    rawio::Queue& queue, const rawstd::URI& target, const RawstdUUID& account
) {
    RawstdUUID id = uuid_from_target(target);
    uint64_t offset = extract_offset(target);
    RawstdUUID version_id = extract_version_id(target);
    if (!rawstd_uuid_is_nil(&version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, strip_path(target));
    std::exception_ptr error;
    try {
        co_await slot->set_owner(id, offset, account);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
}

// One location's worth of resolve_spec()/resolve_meta() below: connect a
// single-backend Slot just for this call, meta() it, close it again --
// same connect/close shape as create_one()/remove_one() above, but for a
// read-only lookup rather than a mutating one, and (like those) with no
// connection kept around afterward. `location` is already identity-
// stripped, `id`/`offset` already parsed and shared by every location of
// the same chunk. Taken by value, all three: a coroutine parameter
// declared as a reference is not lifetime-extended past the initiating
// call the way an ordinary function's would be, and every one of these
// is still read well after this coroutine's own first suspension point
// (slot->meta() below). Returns whatever Backend::meta() itself returns
// -- one entry for every backend but mds::Backend, whose own real
// per-member count at a real chunk offset this call has no reason to
// second-guess (Backend::meta()'s own doc comment); resolve_spec() below
// only ever wants its own first entry, resolve_meta() wants every one of
// them.
rawstd::Task<std::vector<RawstorObjectMeta>> meta_one(
    rawio::Queue& queue, rawstd::URI location, RawstdUUID id, uint64_t offset,
    RawstdUUID version_id
) {
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    std::vector<RawstorObjectMeta> ret;
    std::exception_ptr error;
    try {
        ret = co_await slot->meta(id, offset, version_id);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

// One location's worth of resolve_chunks() below -- same one-off shape
// as meta_one() above, for an id-filtered Slot::list_chunks() instead of
// Slot::meta() (Backend::list_chunks()'s own doc comment). A location
// holding no chunk of `id` at all is ENOENT here, so resolve_chunks()
// moves on to the next one the same way it would for an unreachable one.
rawstd::Task<std::vector<uint64_t>> chunks_one(
    rawio::Queue& queue, rawstd::URI location, RawstdUUID id,
    RawstdUUID version_id
) {
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    std::vector<rawstor::ChunkGroup> groups;
    RawstdUUID token{};
    std::exception_ptr error;
    try {
        co_await slot->list_chunks(id, 0, groups, token, {}, version_id);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    if (groups.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    co_return std::move(groups.front().offsets);
}

// One location's worth of Target::versions() -- same one-off shape as
// meta_one() above, for Slot::list_versions().
rawstd::Task<std::vector<RawstdUUID>> versions_one(
    rawio::Queue& queue, rawstd::URI location, RawstdUUID id, uint64_t offset
) {
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    std::vector<RawstdUUID> ret;
    std::exception_ptr error;
    try {
        ret = co_await slot->list_versions(id, offset);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

// width is this chunk's own per-copy count: the chunk's own URI count
// when it has more than one (an ordinary mirror set can only ever be
// that -- no single URI in it is self-aware enough to say otherwise), or
// whatever the sole backend itself reported for a single-URI chunk (an
// mds:// object's own configured redundancy, never derivable by
// counting). Metadata decoders require a non-zero width. `size` is
// identical on every copy, so this only needs one to answer: locations
// are tried in order, first reachable wins -- unlike resolve_meta()
// below, which queries every one of them instead of stopping at the
// first answer.
rawstd::Task<RawstorObjectSpec> resolve_spec(
    rawio::Queue& queue, std::vector<rawstd::URI> locations, RawstdUUID id,
    uint64_t offset, RawstdUUID version_id
) {
    int first_error = 0;
    for (const auto& location : locations) {
        try {
            std::vector<RawstorObjectMeta> ms =
                co_await meta_one(queue, location, id, offset, version_id);
            // An mds:// location reports every member of the chunk, a
            // member that didn't answer as a zero-filled (UNREACHABLE)
            // entry that may well come first: the spec is the first one
            // that did answer, and none answering is this location's own
            // failure.
            auto answered = std::find_if(
                ms.begin(), ms.end(), [](const RawstorObjectMeta& m) {
                    return m.state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE;
                }
            );
            if (answered == ms.end()) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            RawstorObjectSpec ret = answered->spec;
            if (locations.size() > 1) {
                ret.width = static_cast<unsigned int>(
                    has_witness(ret, locations.size()) && ret.width % 2 == 0
                        ? ret.width
                        : locations.size()
                );
            }
            co_return ret;
        } catch (const std::system_error& e) {
            rawstd_warning("Mirror member unreachable: %s\n", e.what());
            if (first_error == 0) {
                first_error = e.code().value();
            }
        }
    }

    RAWSTD_THROW_SYSTEM_ERROR(first_error ? first_error : ENOTCONN);
}

rawstd::Task<RawstorObjectSpec> resolve_ec_spec(
    rawio::Queue& queue, std::vector<rawstd::URI> locations, RawstdUUID id,
    RawstdUUID version_id, rawstor::EcConfig cfg
) {
    int first_error = 0;
    for (size_t i = 0; i < locations.size(); ++i) {
        try {
            std::vector<RawstorObjectMeta> ms = co_await meta_one(
                queue, locations[i], id, static_cast<uint64_t>(i), version_id
            );
            auto answered = std::find_if(
                ms.begin(), ms.end(), [](const RawstorObjectMeta& m) {
                    return m.state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE;
                }
            );
            if (answered == ms.end()) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOTCONN);
            }
            RawstorObjectSpec ret = answered->spec;
            if (ret.size <= cfg.footer_size)
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            ret.size -= cfg.footer_size;
            if (ret.size > UINT64_MAX / cfg.k) {
                RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
            }
            ret.size *= cfg.k;
            ret.width = cfg.total_shards();
            co_return ret;
        } catch (const std::system_error& e) {
            rawstd_warning("EC shard %zu unreachable: %s\n", i, e.what());
            if (first_error == 0) {
                first_error = e.code().value();
            }
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(first_error ? first_error : ENOTCONN);
}

} // namespace

namespace rawstor {

// Unlike resolve_spec() above, every location is queried, not just the
// first reachable one: a caller asking for mirror consistency state
// wants to see each copy's own state (docs/mirroring.md), not one
// answer papered over the rest by fail-over. Every location is still
// queried concurrently (own tasks, awaited one by one below, same
// pattern as Target::create()'s own per-location tracking -- this can't
// use gather() either, for the same reason: one location's failure must
// not erase what the others answered). A location that doesn't answer
// gets a single zero-filled entry rather than being left out -- for
// every backend but mds::Backend, that location's own vector is always
// exactly one entry either way, answering or not, so the result's own
// index still ties an entry back to its location. An mds:// location's
// own vector, when it does answer, is instead flattened in -- every one
// of that one real chunk's own real members, in their own WireLayout order
// (mds_backend.cpp) -- so `locations` and the result no longer
// correspond index-for-index once one of them is mds://, same as any
// other multi-entry-per-location case would. Every answering entry's own
// spec.width is trusted verbatim, no override: Target::create() already
// guarantees it's persisted correctly on every member (exactly the
// chunk's own location count for an ordinary multi-URI mirror set, or a
// real, always non-zero value otherwise -- its own comment).
rawstd::Task<std::vector<RawstorObjectMeta>> resolve_meta(
    rawio::Queue& queue, std::vector<rawstd::URI> locations, RawstdUUID id,
    uint64_t offset, RawstdUUID version_id
) {
    std::vector<rawstd::Task<std::vector<RawstorObjectMeta>>> tasks;
    tasks.reserve(locations.size());
    for (const auto& location : locations) {
        tasks.push_back(meta_one(queue, location, id, offset, version_id));
    }

    std::vector<RawstorObjectMeta> ret;
    ret.reserve(locations.size());
    for (size_t i = 0; i < tasks.size(); ++i) {
        try {
            std::vector<RawstorObjectMeta> ms = co_await tasks[i];
            ret.insert(ret.end(), ms.begin(), ms.end());
        } catch (const std::system_error& e) {
            rawstd_warning("Mirror member unreachable: %s\n", e.what());
            RawstorObjectMeta missing{};
            ret.push_back(missing);
        }
    }

    co_return ret;
}

} // namespace rawstor

namespace {

// Every distinct chunk offset the object at `id` actually has,
// backend-verified (rawstor_target_chunks(), Backend::list_chunks()'s own doc
// comment) -- same first-reachable-wins fail-over tolerance as
// resolve_spec() above, since every location of one chunk answers the
// same either way (this is a property of the chunk/object as a whole,
// not of one particular copy).
rawstd::Task<std::vector<uint64_t>> resolve_chunks(
    rawio::Queue& queue, std::vector<rawstd::URI> locations, RawstdUUID id,
    RawstdUUID version_id
) {
    int first_error = 0;
    for (const auto& location : locations) {
        try {
            co_return co_await chunks_one(queue, location, id, version_id);
        } catch (const std::system_error& e) {
            rawstd_warning("Mirror member unreachable: %s\n", e.what());
            if (first_error == 0) {
                first_error = e.code().value();
            }
        }
    }

    RAWSTD_THROW_SYSTEM_ERROR(first_error ? first_error : ENOTCONN);
}

// Shared by Target::remove() and the rollback path in Target::create():
// REMOVE every URI in `targets` concurrently.
rawstd::Task<void>
remove_many(rawio::Queue& queue, const std::vector<rawstd::URI>& targets) {
    co_await rawstd::gather(targets.size(), [&](size_t i) {
        return remove_one(queue, targets[i]);
    });
}

// One location's worth of Target::_expand() -- same one-off shape as
// meta_one() above, for Slot::resolve_targets().
rawstd::Task<std::vector<rawstd::URI>> targets_one(
    rawio::Queue& queue, rawstd::URI location, RawstdUUID id,
    RawstdUUID version_id
) {
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    std::vector<rawstd::URI> ret;
    std::exception_ptr error;
    try {
        ret = co_await slot->resolve_targets(id, version_id);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return ret;
}

// C ABI adapter for rawstor_target_open(): mirrors the rest of the
// target/location group's ssize_t result/data callback shape (negative on
// error, zero on success -- there's nothing else to report here, since
// the opened object itself is delivered through `object` instead, an
// out-parameter written here immediately before `cb` runs). Same shape
// as launch_create_op_coro() and friends below: `t` is taken by value
// into this coroutine's own frame, for the same reason (Target::open()
// needs to be called from inside a coroutine that survives its own
// await -- see the comment below), and the same four exception types
// are caught for the same reason (preserving what the old synchronous
// wrapper used to map to -ENOMEM/-EINVAL, now that the call is async).
rawstd::DetachedTask launch_open_op_coro(
    rawstor::Target t, rawio::Queue* queue, int flags, RawstorObject** object,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    *object = nullptr;
    try {
        // GCC 11 (RHEL 9/AlmaLinux 9) hits an internal "no suspend point
        // info" LTO diagnostic bug when a non-trivial local (here, a
        // std::unique_ptr) is direct-initialized from co_await inside a
        // DetachedTask coroutine's try block -- chaining .release() on
        // the co_await'd temporary directly, without a named local,
        // sidesteps it.
        *object = (co_await t.open(*queue, flags)).release();
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// C ABI adapters for rawstor_target_create()/_remove()/_spec() (same
// shape as launch_open_op_coro() above): `t` is taken by value into the
// coroutine's own frame, since Target::create()/remove()/spec() need to
// be *called* from inside a coroutine that survives their own await (a
// coroutine method call's `this` is a plain pointer into whatever
// object it was called on, not lifetime-extended past that call the way
// a by-value coroutine *parameter* is -- see co_target_open()'s own doc
// comment in ost/src/client.cpp for the general hazard this avoids;
// Target::create()'s own uris[i] access right after its own
// `co_await tasks[i]` is a real, confirmed instance of it, not just a
// theoretical one). Each reports a result code via `cb` -- 0 on success,
// negative errno on failure (mirroring every other error/result callback
// in this codebase, e.g. close_trampoline() in ost/src/client.cpp) -- and
// catches every exception type the old synchronous wrappers used to:
// those wrappers mapped std::bad_alloc/std::exception/... to
// -ENOMEM/-EINVAL too, and this is the only place left to preserve that
// once the call is async -- an uncaught exception here would instead
// leak out as an unrelated DetachedTask exception on whatever
// rawio_wait() happens to resume this next (see DetachedTask's own doc
// comment), not surface through `cb` at all.
rawstd::DetachedTask launch_create_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstorObjectSpec spec,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        co_await t.create(*queue, spec);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

rawstd::DetachedTask launch_remove_op_coro(
    rawstor::Target t, rawio::Queue* queue,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        co_await t.remove(*queue);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// C ABI adapter for rawstor_target_create_version()'s actual CoW-version
// step, once `t` is already the exact target to create a version of
// (rawstor_target_ create_version() itself resolves the version id and, unless
// `t` was already bound, splices it onto every URI -- so `t` here is always
// already bound, as t.create_version(queue) below requires). `length` is
// threaded through as the success result -- rawstor_target_create_version()
// keeps its snprintf()-style contract (the resulting target string's length,
// always < the buffer size on success) even though the actual version is
// asynchronous, same shape as location.cpp's own launch_create_op_coro() for
// rawstor_location_create().
rawstd::DetachedTask launch_create_version_op_coro(
    rawstor::Target t, rawio::Queue* queue, ssize_t length,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = length;
    try {
        co_await t.create_version(*queue);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

rawstd::DetachedTask launch_transfer_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstdUUID account,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        co_await t.transfer(*queue, account);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Carries out the change of an object's members (a migration, or a change of
// the number of mirrors) and reports it to `cb`: the number of chunks changed,
// or -ECANCELED when some could not be.
rawstd::DetachedTask launch_change_op_coro(
    rawstor::Target t,
    std::function<rawstd::Task<rawstor::MigrateResult>(const rawstor::Target&)>
        change,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        const rawstor::MigrateResult done = co_await change(t);
        for (uint64_t offset : done.failed) {
            rawstd_error(
                "Chunk at %llu was not changed\n",
                static_cast<unsigned long long>(offset)
            );
        }
        if (done.left != 0) {
            rawstd_error(
                "Cancelled: %llu chunk(s) left as they were\n",
                static_cast<unsigned long long>(done.left)
            );
        }
        result = done.failed.empty() && done.left == 0
                     ? static_cast<ssize_t>(done.moved)
                     : -ECANCELED;
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

rawstd::DetachedTask launch_resize_op_coro(
    rawstor::Target t, rawio::Queue* queue, uint64_t new_size,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        co_await t.resize(*queue, new_size);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Same shape as launch_create_op_coro()/launch_remove_op_coro() above,
// except the retrieved RawstorObjectSpec is delivered through `spec`, an
// out-parameter written here immediately before `cb` runs (same
// convention as launch_open_op_coro()'s `object`).
rawstd::DetachedTask launch_spec_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstorObjectSpec* spec,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        *spec = co_await t.spec(*queue);
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Same shape as launch_spec_op_coro() above, for Target::meta() -- except
// `metas` is an array now, one entry per URI of the chunk at `offset`,
// and `count` is only a buffer capacity (same truncation convention as
// rawstor_target_id()/_location(): the result, on success, is always
// that chunk's own URI count, even past `count` -- only the first
// `count` entries are actually written).
rawstd::DetachedTask launch_meta_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstorObjectMeta* metas,
    size_t count, int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        std::vector<RawstorObjectMeta> ret = co_await t.meta(*queue);
        size_t n = count < ret.size() ? count : ret.size();
        for (size_t i = 0; i < n; ++i) {
            metas[i] = ret[i];
        }
        result = static_cast<ssize_t>(ret.size());
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Converts an enumeration of targets into an owned C string list.
using TargetListMethod =
    rawstd::Task<std::vector<rawstor::Target>> (rawstor::Target::*)(
        rawio::Queue&
    ) const;

rawstd::DetachedTask launch_targets_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstorStringList** output,
    TargetListMethod enumerate, int (*cb)(ssize_t result, void* data),
    void* data
) {
    ssize_t result = 0;
    RawstorStringList* list = nullptr;
    try {
        auto targets = co_await (t.*enumerate)(*queue);
        list = (RawstorStringList*)rawstd_list_create(sizeof(const char*));
        if (list == nullptr) {
            throw std::bad_alloc();
        }
        for (const auto& target : targets) {
            std::string value = rawstd::URI::uris(target.uris());
            char* str = strdup(value.c_str());
            if (!str) {
                throw std::bad_alloc();
            }
            char** it = (char**)rawstd_list_append((RawstdList*)list);
            if (!it) {
                free(str);
                throw std::bad_alloc();
            }
            *it = str;
        }
        *output = list;
        list = nullptr;
        result = static_cast<ssize_t>(targets.size());
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    rawstor_string_list_delete(list);
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// C ABI adapter for rawstor_target_versions(): every version id becomes
// that version's own target string -- every URI of `t`'s own live form
// (any bound version stripped off first) with the id appended, the same
// string rawstor_target_create_version() prints.
rawstd::DetachedTask launch_versions_op_coro(
    rawstor::Target t, rawio::Queue* queue, RawstorStringList** versions,
    int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    RawstorStringList* list = nullptr;
    try {
        std::vector<RawstdUUID> ids = co_await t.versions(*queue);

        std::vector<rawstd::URI> live;
        live.reserve(t.uris().size());
        for (const auto& uri : t.uris()) {
            live.push_back(
                rawstd_uuid_is_nil(&t.version_id()) ? uri : uri.parent()
            );
        }

        list = (RawstorStringList*)rawstd_list_create(sizeof(const char*));
        if (list == nullptr) {
            throw std::bad_alloc();
        }
        for (const RawstdUUID& id : ids) {
            RawstdUUIDString uuid_string;
            rawstd_uuid_to_string(&id, &uuid_string);
            std::vector<rawstd::URI> uris;
            uris.reserve(live.size());
            for (const auto& uri : live) {
                uris.emplace_back(uri, std::string(uuid_string));
            }
            std::string target = rawstd::URI::uris(uris);

            char* str = (char*)malloc(target.length() + 1);
            if (str == nullptr) {
                RAWSTD_THROW_ERRNO();
            }
            memcpy(str, target.c_str(), target.length() + 1);

            char** it = (char**)rawstd_list_append((RawstdList*)list);
            if (it == nullptr) {
                free(str);
                RAWSTD_THROW_ERRNO();
            }
            *it = str;
        }

        *versions = list;
        list = nullptr;
        result = static_cast<ssize_t>(ids.size());
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    rawstor_string_list_delete(list);
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Delivers acceptance as 1 or 0; failures are negative errno values.
rawstd::DetachedTask launch_sync_op_coro(
    rawstd::Task<bool> op, int (*cb)(ssize_t result, void* data), void* data
) {
    ssize_t result = 0;
    try {
        result = co_await op ? 1 : 0;
    } catch (const std::system_error& e) {
        result = -e.code().value();
    } catch (const std::bad_alloc&) {
        result = -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        result = -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        result = -EINVAL;
    }
    int res = cb(result, data);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
}

// Runs one register request against `t`, which lives in this frame for
// the request's whole life.
rawstd::Task<bool> sync_prepare_coro(
    rawstor::Target t, rawio::Queue* queue, size_t member_index,
    RawstorObjectBallot ballot, RawstorObjectMeta& meta
) {
    co_return co_await t.sync_prepare(*queue, member_index, ballot, meta);
}

rawstd::Task<bool> sync_accept_coro(
    rawstor::Target t, rawio::Queue* queue, size_t member_index,
    RawstorObjectBallot ballot, RawstorObjectBallot next,
    RawstorObjectConfig config, RawstorObjectMeta& meta
) {
    co_return co_await t.sync_accept(
        *queue, member_index, ballot, next, config, meta
    );
}

RawstdUUID fresh_uuid() {
    RawstdUUID id;
    if (rawstd_uuid7_init(&id) < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    return id;
}

enum class Outcome { MOVED, SKIPPED, FAILED, CANCELLED };

// How long an operation another run holds is waited for: its lease (60 s by
// default) and then some.
const unsigned int busy_poll_usec = 2000000;
const std::chrono::seconds busy_limit{120};

// Releases the copies ended plans of the object have left behind, whoever ran
// them. A copy that cannot be released now stays listed for a later run. The
// copies on `dead`, a location that is gone, are reported released without
// being asked.
rawstd::Task<void> release_leftovers(
    rawio::Queue& queue, rawstor::Slot& mds, const RawstdUUID& id,
    const RawstdUUID& dead, std::optional<uint64_t> offset = std::nullopt
) {
    for (const rawstor::mds::WireRelease& release :
         co_await mds.plan_releases(id)) {
        if (offset && release.offset != *offset) {
            continue;
        }
        // An OST the topology no longer has cannot be asked.
        if (release.slot.location.empty()) {
            continue;
        }
        if (!rawstd_uuid_is_nil(&dead) &&
            rawstd_uuid_cmp(&release.slot.ost_id, &dead) == 0) {
            try {
                co_await mds.plan_released(
                    release.plan_id, release.slot.ost_id
                );
            } catch (const std::system_error& e) {
                rawstd_warning(
                    "Release at %s not reported: %s\n",
                    release.slot.location.c_str(), strerror(e.code().value())
                );
            }
            continue;
        }
        std::unique_ptr<rawstor::Slot> member;
        std::exception_ptr error;
        try {
            member = co_await rawstor::Slot::create(
                queue, rawstor::mds::slot_location(release.slot)
            );
            try {
                co_await member->release(
                    id, release.offset, release.plan_id, false
                );
            } catch (const std::system_error& e) {
                if (e.code().value() != ENOENT) {
                    throw;
                }
            }
            co_await mds.plan_released(release.plan_id, release.slot.ost_id);
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Release at %s left for a later run: %s\n",
                release.slot.location.c_str(), strerror(e.code().value())
            );
        }
        if (member) {
            co_await member->close();
        }
    }
}

// One chunk: a plan, tried up to `attempts` times, then given up.
rawstd::Task<Outcome> move_chunk(
    rawio::Queue& queue, const rawstd::URI& mds, rawstor::Slot& slot,
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& operation_id,
    const RawstdUUID& owner, const RawstdUUID& account, unsigned int attempts,
    const std::function<bool()>& cancelled, const RawstdUUID& dead
) {
    rawstor::mds::Plan plan{};
    bool have_plan = false;
    // Not started: the chunk is left as it is.
    if (cancelled && cancelled()) {
        co_return Outcome::CANCELLED;
    }
    // A chunk whose voters that stay are not a majority of the ones it has
    // cannot commit a change without the dead location, and a plan that was
    // started could not be given up either: it is not started.
    if (!rawstd_uuid_is_nil(&dead)) {
        try {
            const rawstor::mds::WireChunkMembership layout =
                co_await slot.resolve_membership(id, offset, RawstdUUID{});
            size_t voters = 0;
            size_t gone = 0;
            for (const rawstor::mds::WireSlot& ws : layout.slots) {
                if (ws.voter) {
                    ++voters;
                    gone += rawstd_uuid_cmp(&ws.ost_id, &dead) == 0;
                }
            }
            if (gone != 0 && (voters - gone) * 2 <= voters) {
                rawstd_warning(
                    "Chunk at %llu: %zu of its %zu voters are left, not a "
                    "majority\n",
                    static_cast<unsigned long long>(offset), voters - gone,
                    voters
                );
                co_return Outcome::FAILED;
            }
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Chunk at %llu: its members are not known: %s\n",
                static_cast<unsigned long long>(offset),
                strerror(e.code().value())
            );
            co_return Outcome::FAILED;
        }
        // Asked to stop meanwhile: no plan is started.
        if (cancelled && cancelled()) {
            co_return Outcome::CANCELLED;
        }
    }
    bool stopped = false;
    for (unsigned int attempt = 0; attempt < std::max(1u, attempts);
         ++attempt) {
        int error = 0;
        try {
            if (!have_plan) {
                plan =
                    co_await slot.plan_create(id, offset, operation_id, owner);
                have_plan = true;
            }
            rawstor::ChunkMove move(queue, mds, plan, cancelled, dead);
            co_await move.run(account);
            co_return Outcome::MOVED;
        } catch (const std::system_error& e) {
            error = e.code().value();
        }
        // Asked to stop, by the caller or by the operation: no further try.
        if (error == ECANCELED) {
            stopped = true;
            break;
        }
        // No slot of the chunk is on the location the object leaves.
        if (!have_plan && error == ENODATA) {
            co_return Outcome::SKIPPED;
        }
        // Asked to stop while the try failed: the next would fail as late.
        if (cancelled && cancelled()) {
            stopped = true;
            break;
        }
        rawstd_warning(
            "Chunk at %llu: attempt %u failed: %s\n",
            static_cast<unsigned long long>(offset), attempt + 1,
            strerror(error)
        );
        if (!have_plan && error == EINVAL &&
            attempt + 1 < std::max(1u, attempts)) {
            bool cleanup_cancelled = false;
            try {
                const auto releases = co_await slot.plan_releases(id);
                const bool pending = std::any_of(
                    releases.begin(), releases.end(), [&](const auto& release) {
                        return release.offset == offset;
                    }
                );
                if (pending) {
                    // An ended plan can still occupy the only destination
                    // while its data sessions depart. Wait without holding
                    // the copy's record lock, then retry this chunk's cleanup.
                    constexpr unsigned int slice_usec = 50000;
                    for (unsigned int waited = 0; waited < busy_poll_usec;
                         waited += slice_usec) {
                        co_await queue.timeout(slice_usec);
                        if (cancelled && cancelled()) {
                            cleanup_cancelled = true;
                            break;
                        }
                    }
                    if (!cleanup_cancelled) {
                        co_await release_leftovers(
                            queue, slot, id, dead, offset
                        );
                    }
                }
            } catch (const std::system_error& e) {
                cleanup_cancelled = e.code().value() == ECANCELED;
                if (!cleanup_cancelled) {
                    rawstd_warning(
                        "Chunk cleanup failed: %s\n", strerror(e.code().value())
                    );
                }
            }
            if (cleanup_cancelled || (cancelled && cancelled())) {
                stopped = true;
                break;
            }
        }
        // The plan this run holds is not the chunk's any more: the next
        // attempt asks for the one it has now. The last one keeps the plan,
        // to give it up.
        if (error == ESTALE && attempt + 1 < std::max(1u, attempts)) {
            have_plan = false;
        }
    }
    if (have_plan) {
        try {
            rawstor::ChunkMove move(queue, mds, plan, nullptr, dead);
            // A plan found past its commit is completed, not given up.
            if (!co_await move.abort() &&
                plan.state == rawstor::mds::PlanState::CREATED) {
                co_return Outcome::MOVED;
            }
        } catch (const std::system_error& e) {
            rawstd_warning(
                "Chunk at %llu: its plan could not be given up: %s\n",
                static_cast<unsigned long long>(offset),
                strerror(e.code().value())
            );
        }
    }
    co_return stopped ? Outcome::CANCELLED : Outcome::FAILED;
}

// A migration off `from` (to `to`, the MDS's choice when nil), or with
// `mirrors` a change of the number of copies to it (0 for the number the object
// has), carried out on every chunk
// of the object. With `dead`, `from` is a location that is gone: it is never
// asked.
rawstd::Task<rawstor::MigrateResult> run_operation(
    rawio::Queue& queue, const rawstd::URI& mds, const RawstdUUID& id,
    const std::string& from, const std::string& to,
    std::optional<uint8_t> mirrors, unsigned int parallel,
    unsigned int attempts, const std::function<bool()>& cancelled,
    const std::function<void(uint64_t, uint64_t)>& progress, bool dead
) {
    // Held for the whole run: what one copy still owes its rate is owed by
    // the next one.
    const std::shared_ptr<rawstor::RatePacer> pacer =
        rawstor::shared_copy_pacer();
    // The id of the location that is gone, once the operation names it.
    RawstdUUID gone{};
    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, mds);
    rawstor::MigrateResult result;
    std::exception_ptr error;
    try {
        // The operation of this run: a new one, or the one the object has
        // that asks for the same and no run holds any more. One that a run
        // still holds is waited for.
        const RawstdUUID asked = fresh_uuid();
        const auto busy_until = std::chrono::steady_clock::now() + busy_limit;
        rawstor::mds::Operation operation{};
        while (true) {
            try {
                if (mirrors) {
                    operation = co_await slot->operation_start_mirrors(
                        id, asked, *mirrors
                    );
                } else {
                    operation = co_await slot->operation_start_migrate(
                        id, asked, from, to
                    );
                }
                break;
            } catch (const std::system_error& e) {
                if (e.code().value() != EAGAIN) {
                    throw;
                }
            }
            if (cancelled && cancelled()) {
                RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
            }
            if (std::chrono::steady_clock::now() >= busy_until) {
                rawstd_error("Another run carries the operation out\n");
                RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
            }
            co_await queue.timeout(busy_poll_usec);
        }
        if (dead) {
            gone = operation.from_ost;
        }
        // The width the MDS has taken the change for.
        if (mirrors) {
            mirrors = static_cast<uint8_t>(operation.width);
        }
        const RawstdUUID operation_id = operation.operation_id;
        const RawstdUUID owner = fresh_uuid();
        // Whose the object is; no transfer changes it while the operation is
        // there.
        const RawstdUUID account = operation.account_id;
        // Frees the locations earlier plans have left before placing anew.
        co_await release_leftovers(queue, *slot, id, gone);

        // Read once the operation is there: no resize changes it from here.
        const rawstor::mds::WireShape shape = co_await slot->resolve_shape(id);
        const uint64_t size = shape.size;
        const uint64_t chunk_size = shape.chunk_size;
        if (size == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
        // A chunk_size of 0 is one chunk that spans the object.
        const uint64_t step = chunk_size != 0 ? chunk_size : size;
        std::vector<uint64_t> offsets;
        for (uint64_t offset = 0; offset < size; offset += step) {
            offsets.push_back(offset);
        }
        const size_t width = std::max(1u, parallel);
        for (size_t first = 0; first < offsets.size(); first += width) {
            const size_t count = std::min(width, offsets.size() - first);
            std::vector<Outcome> outcomes(count, Outcome::FAILED);
            co_await rawstd::gather(count, [&](size_t i) -> rawstd::Task<void> {
                outcomes[i] = co_await move_chunk(
                    queue, mds, *slot, id, offsets[first + i], operation_id,
                    owner, account, attempts, cancelled, gone
                );
            });
            for (size_t i = 0; i < count; ++i) {
                switch (outcomes[i]) {
                case Outcome::MOVED:
                    ++result.moved;
                    break;
                case Outcome::SKIPPED:
                    ++result.skipped;
                    break;
                case Outcome::FAILED:
                    result.failed.push_back(offsets[first + i]);
                    break;
                case Outcome::CANCELLED:
                    ++result.left;
                    break;
                }
            }
            if (progress) {
                progress(
                    result.moved + result.skipped + result.failed.size() +
                        result.left,
                    offsets.size()
                );
            }
        }

        co_await release_leftovers(queue, *slot, id, gone);

        // A change of the number of mirrors that did not reach every chunk
        // is given up, so that the object keeps the width it had; a
        // migration is finished all the same. Either way the object takes a
        // resize again, and another run takes the chunks up.
        const bool incomplete = !result.failed.empty() || result.left != 0;
        try {
            if (mirrors && incomplete) {
                co_await slot->operation_abort(id, operation_id);
            }
            co_await slot->operation_finish(id, operation_id);
        } catch (const std::system_error& e) {
            // ESTALE: the operation is not this run's any more, another run
            // took it over, or another operation follows it. EBUSY of a run
            // that left chunks unchanged: one of them still has a plan, never
            // taken up or not given up, and the operation stays with it for
            // the next run.
            const int code = e.code().value();
            if (code != ESTALE && !(code == EBUSY && incomplete)) {
                throw;
            }
        }
        // A run that took it over may have given it up: the width tells.
        if (mirrors && !incomplete &&
            (co_await slot->resolve_shape(id)).width != *mirrors) {
            RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
        }
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return result;
}

} // namespace

namespace rawstor {

// See TargetPath's own doc comment in target.hpp for the three shapes
// (physical-with-version, physical-live, logical) parsed here.
//
// A location's own path can end in an arbitrary number of segments
// before the identity even starts (e.g. file:///a/b/<uuid>), so the
// identity is always read off the *end*: find the trailing run of
// UUID-shaped segments (empty if the last segment isn't UUID-shaped at
// all). A target binds at most one version, so a run longer than two
// segments is EINVAL. If the run is non-empty and a valid hexadecimal
// offset, with another UUID (the id) right before that, precede it, it's
// the physical-with-version shape -- offset from that hexadecimal
// segment, id from the UUID before it, and the run (exactly one segment
// here) the version_id. If the run is non-empty but isn't preceded that
// way, it's the logical shape instead: the run's first segment is the id
// and its second, if any, the version_id. If the run is empty (the last
// segment is hexadecimal, not a UUID), the only remaining possibility is the
// physical-live shape: that hexadecimal segment is the offset, and the UUID
// right before it is the id, with no version segment anywhere -- anything else
// at this point is malformed. Hex, not decimal: every other numeric field this
// codebase persists or transmits alongside a chunk's own identity
// (meta_encode()'s own chunk_size, epoch, sync_id, ...) is already hex,
// so a human reading a target string, a backend's own physical path, or
// a persisted meta record side by side sees the same base everywhere
// instead of having to remember which fields are which.
TargetPath parse_target_path(const std::string& path) {
    std::vector<std::string> segments = path_segments(path);
    if (segments.empty() || segments.back().empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    size_t chain = 0;
    while (chain < segments.size()) {
        RawstdUUID probe;
        const std::string& candidate = segments[segments.size() - 1 - chain];
        if (rawstd_uuid_from_string(&probe, candidate.c_str()) != 0) {
            break;
        }
        ++chain;
    }
    if (chain > 2) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    TargetPath ret{};

    if (chain > 0 && segments.size() >= chain + 2) {
        const std::string& offset_segment =
            segments[segments.size() - chain - 1];
        const std::string& id_segment = segments[segments.size() - chain - 2];
        std::istringstream iss(offset_segment);
        uint64_t offset = 0;
        if ((iss >> std::hex >> offset) && iss.eof() &&
            rawstd_uuid_from_string(&ret.id, id_segment.c_str()) == 0) {
            if (chain > 1) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            ret.offset = offset;
            ret.explicit_offset = true;
            rawstd_uuid_from_string(&ret.version_id, segments.back().c_str());
            ret.segments = static_cast<unsigned int>(chain + 2);
            return ret;
        }
    }

    if (chain > 0) {
        // No valid offset precedes the trailing UUID run -- the logical
        // shape (TargetPath's own doc comment): the run's first segment
        // is the id, and its second, if any, the bound version.
        rawstd_uuid_from_string(
            &ret.id, segments[segments.size() - chain].c_str()
        );
        if (chain > 1) {
            rawstd_uuid_from_string(&ret.version_id, segments.back().c_str());
        }
        ret.segments = static_cast<unsigned int>(chain);
        return ret;
    }

    if (segments.size() >= 2) {
        std::istringstream iss(segments.back());
        uint64_t offset = 0;
        if ((iss >> std::hex >> offset) && iss.eof() &&
            rawstd_uuid_from_string(
                &ret.id, segments[segments.size() - 2].c_str()
            ) == 0) {
            ret.offset = offset;
            ret.explicit_offset = true;
            ret.segments = 2;
            return ret;
        }
    }

    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
}

// Validated once, here: _uris never changes after construction, so
// nothing past this point can un-validate it, and no public method below
// needs to re-check it.
//
// `uris` is one flat list, same as any plain target (mirroring, no
// chunking): nothing in it marks where one chunk's own uris end and the
// next chunk's begin -- mds::Backend's own multi-chunk list is the same
// shape, every chunk's own mirrors all together.
// The split into chunk uris falls out of each URI's own offset
// (extract_offset() above, its own trailing path segment, index *
// chunk_size): URIs sharing one offset are mirrors of the same chunk
// (never two different chunks -- distinct logical indices always
// differ here), so bucketing by it and keeping the buckets in ascending
// order reconstructs exactly the per-chunk split and logical-index
// order -- done here only to validate each chunk's own uris in
// isolation (validate_different_uris()/validate_same_uuid() below),
// then flattened straight back into `_uris` in that same
// ascending-offset order (Target's own class doc comment, target.hpp:
// the split into chunk uris is never stored, only ever re-derived on
// demand by chunk_uris_by_offset()/chunk_uris_at_offset() above). A
// plain, non-mds:// target's URIs all carry no offset segment at all --
// extract_offset()'s own default of 0 for all of them puts every one of
// them in the same single bucket, the ordinary single-chunk case.
Target::Target(
    const std::vector<rawstd::URI>& uris, std::optional<rawstd::URI> mds
) :
    _mds(std::move(mds)) {
    validate_not_empty(uris);

    // The whole target's own identity (Target's own class doc comment,
    // target.hpp) -- any URI answers it identically, so the very first
    // one (before sorting into chunk uris reorders anything) is as good
    // as any other; validate_same_uuid() below then checks every URI of
    // every chunk actually agrees.
    _id = uuid_from_target(uris.front());
    _version_id = extract_version_id(uris.front());

    std::map<uint64_t, std::vector<rawstd::URI>> by_offset;
    for (const rawstd::URI& uri : uris) {
        by_offset[extract_offset(uri)].push_back(uri);
    }

    _uris.reserve(uris.size());
    for (auto& [offset, chunk_uris] : by_offset) {
        validate_different_uris(chunk_uris);
        validate_same_uuid(chunk_uris, _id, _version_id);
        for (rawstd::URI& uri : chunk_uris) {
            _uris.push_back(std::move(uri));
        }
    }
}

const RawstdUUID& Target::object_id() const {
    return _id;
}

Location Target::location() const {
    // Every URI, across every chunk -- not just the first
    // (Target::location()'s own doc comment, target.hpp) -- deduplicated
    // (Location itself rejects a duplicate URI, and nothing about
    // placement rules out two different chunks landing on the same OST).
    std::set<rawstd::URI> seen;
    std::vector<rawstd::URI> stripped;
    stripped.reserve(_uris.size());
    for (const auto& uri : _uris) {
        rawstd::URI s = strip_path(uri);
        if (seen.insert(s).second) {
            stripped.push_back(std::move(s));
        }
    }
    return Location(stripped);
}

const RawstdUUID& Target::version_id() const {
    return _version_id;
}

RawstdUUID Target::owner() const {
    return owner_of(_uris);
}

rawstd::Task<void>
Target::create(rawio::Queue& queue, const RawstorObjectSpec& sp) const {
    co_await create(queue, sp, owner());
}

rawstd::Task<void> Target::create(
    rawio::Queue& queue, const RawstorObjectSpec& sp, const RawstdUUID& owner,
    std::vector<std::vector<RawstorObjectConfig>> memberships
) const {
    if (is_logical_chunk(_uris)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    if (!rawstd_uuid_is_nil(&_version_id)) {
        // create() is only ever for a fresh object -- creating a version
        // of an existing one is create_version()'s own job (this class's
        // own doc comment), never this method's.
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    if (auto ec = parse_ec_config(_uris, sp.size)) {
        auto locations = locations_for(_uris, 0, true);
        co_await EcChunk::create(queue, locations, _id, *ec, owner);
        co_return;
    }

    std::vector<std::vector<rawstd::URI>> chunks = chunk_uris_by_offset(_uris);
    if (!memberships.empty() && memberships.size() != chunks.size()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // No implicit width, ever: the caller must always state it, checked
    // before any I/O at all. It is the object's redundancy policy,
    // persisted verbatim on every copy, and need not equal a chunk's own
    // URI count: a target may address one data member of a wider object,
    // and its stored width is that object's policy. Every persisted/wire width
    // and failure_domain is a uint8_t, so anything wider is rejected rather
    // than silently truncated.
    if (sp.width == 0) {
        rawstd_error("Spec width must be set (0 is not a valid width)\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (sp.width > UINT8_MAX) {
        rawstd_error("Spec width (%u) is too large\n", sp.width);
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    // A chunk has at most RAWSTOR_OBJECT_MAX_WIDTH members (one role byte
    // each), as Chunk::create() checks at open: none is created that could
    // not be opened.
    for (const std::vector<rawstd::URI>& uris : chunks) {
        if (has_witness(sp, uris.size()) && sp.width % 2 != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        if (uris.size() > RAWSTOR_OBJECT_MAX_WIDTH) {
            rawstd_error(
                "Too many uris: %zu, at most %d\n", uris.size(),
                RAWSTOR_OBJECT_MAX_WIDTH
            );
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
    }
    if (sp.failure_domain > UINT8_MAX) {
        rawstd_error(
            "Spec failure_domain (%u) is too large\n", sp.failure_domain
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // sp.chunk_size backs a wire chunk_shift (RawstorFrameAllocate-
    // Payload's own doc comment, protocol.h) that can only represent a
    // power of two -- checked once, here, rather than letting a
    // non-power-of-two policy silently round down (__builtin_ctzll()) at
    // the OST relay boundary. Only meaningful once there's more than one
    // chunk to size at all (target.h: 0 is a valid, if meaningless, value
    // for the ordinary single-chunk case).
    if (chunks.size() > 1 &&
        (sp.chunk_size == 0 || (sp.chunk_size & (sp.chunk_size - 1)) != 0)) {
        rawstd_error(
            "Spec chunk_size must be a nonzero power of two for a "
            "multi-chunk target\n"
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // An object made of chunks is always a whole number of them: every
    // chunk, the last one included, is exactly chunk_size -- which is what
    // lets an object's own size be read back as chunk_size times its chunk
    // count (spec()/open() below), and a grow add whole chunks without ever
    // having to extend an existing, partial one.
    if (sp.chunk_size != 0 && sp.size % sp.chunk_size != 0) {
        rawstd_error(
            "Spec size (%llu) is not a multiple of chunk_size (%llu)\n",
            (unsigned long long)sp.size, (unsigned long long)sp.chunk_size
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // Every URI actually created so far, across every chunk -- rolled
    // back as one flat list on any later failure (below), so a chunk
    // that fails partway through still gets its own already-created
    // mirrors undone alongside every earlier chunk's.
    std::vector<rawstd::URI> created;
    std::exception_ptr eptr;

    for (size_t chunk = 0; chunk < chunks.size(); ++chunk) {
        const std::vector<rawstd::URI>& uris = chunks[chunk];
        // A single chunk (the ordinary case, including a single mds://
        // URI -- sp.chunk_size there is just the volume's own future
        // chunking policy, not a statement that *this* call's own size
        // needs splitting) gets `sp.size` unmodified; only a genuine
        // multi-chunk target (mds::Backend's own internal flat string)
        // splits it, sp.size then being the whole object's own total
        // size and every chunk's own share exactly `sp.chunk_size`
        // (the size check above), starting at its own offset
        // (extract_offset(), already stamped on its own URIs).
        RawstorObjectSpec chunk_sp = sp;
        const bool witness = has_witness(sp, uris.size());
        if (chunks.size() > 1) {
            uint64_t offset = extract_offset(uris.front());
            if (offset >= sp.size) {
                rawstd_error(
                    "Chunk offset (%llu) is past the object's own size "
                    "(%llu)\n",
                    (unsigned long long)offset, (unsigned long long)sp.size
                );
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            chunk_sp.size = sp.chunk_size;
        }

        // Every URI's CREATE goes out concurrently instead of one at a
        // time. This can't just gather() them, though: on failure, only
        // the URIs THIS call actually created may be rolled back -- e.g.
        // test_create_twice creating an already-existing target fails
        // with EEXIST, and rolling back every URI regardless (as if
        // remove()-ing an uncreated one were always harmless) would
        // delete the pre-existing object a completely unrelated, earlier
        // call created. So each task's own success/failure is tracked
        // here instead of going through gather()'s single pass/fail-the-
        // whole-batch result.
        std::vector<rawstd::Task<void>> tasks;
        tasks.reserve(uris.size());
        for (size_t index = 0; index < uris.size(); ++index) {
            RawstorMemberRole role = witness && index + 1 == uris.size()
                                         ? RAWSTOR_MEMBER_WITNESS
                                         : RAWSTOR_MEMBER_DATA;
            tasks.push_back(
                create_one(queue, uris[index], chunk_sp, owner, role)
            );
        }

        // co_await isn't allowed inside a catch block, so the failure is
        // only recorded here; rolling back happens just below, outside
        // the handler.
        for (size_t i = 0; i < uris.size(); ++i) {
            try {
                co_await tasks[i];
                created.push_back(uris[i]);
            } catch (const std::exception& e) {
                // Named here: the error itself says what failed, not
                // where -- and for an mds:// object it surfaces as the MDS
                // location's own failure, one level up.
                rawstd_error(
                    "Failed to create %s: %s\n", uris[i].str().c_str(), e.what()
                );
                if (!eptr) {
                    eptr = std::current_exception();
                }
            } catch (...) {
                if (!eptr) {
                    eptr = std::current_exception();
                }
            }
        }

        if (!eptr) {
            try {
                // An mds:// target names a logical object: the chunks the
                // MDS creates on its locations record their own register.
                if (!is_opaque(uris)) {
                    co_await initialize_members(
                        queue, uris,
                        memberships.empty() ? nullptr : &memberships[chunk]
                    );
                }
            } catch (...) {
                eptr = std::current_exception();
            }
        }
        if (eptr) {
            // A later chunk's own mirrors were never even attempted --
            // nothing of theirs to roll back.
            break;
        }
    }

    if (eptr) {
        if (!created.empty()) {
            try {
                co_await remove_many(queue, created);
            } catch (const std::exception& e) {
                rawstd_error(
                    "Failed to rollback create operation: %s\n", e.what()
                );
            }
        }
        std::rethrow_exception(eptr);
    }
}

rawstd::Task<void> Target::initialize(
    rawio::Queue& queue,
    const std::vector<std::vector<RawstorObjectConfig>>& memberships,
    uint64_t generation
) const {
    std::vector<std::vector<rawstd::URI>> chunks = chunk_uris_by_offset(_uris);
    if (memberships.size() != chunks.size() || generation == 0 ||
        is_opaque(_uris)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    for (size_t chunk = 0; chunk < chunks.size(); ++chunk) {
        co_await initialize_members(
            queue, chunks[chunk], &memberships[chunk], generation, true
        );
    }
}

rawstd::Task<std::vector<rawstd::URI>>
Target::_data_members(rawio::Queue& queue) const {
    std::vector<rawstd::URI> members;
    if (parse_ec_config(_uris)) {
        // Each EC shard is a single physical chunk at its index.
        RawstdUUIDString id, version;
        rawstd_uuid_to_string(&_id, &id);
        rawstd_uuid_to_string(&_version_id, &version);
        for (size_t i = 0; i < _uris.size(); ++i) {
            std::ostringstream path;
            path << id << "/" << std::hex << i;
            if (!rawstd_uuid_is_nil(&_version_id)) {
                path << "/" << version;
            }
            members.emplace_back(strip_path(_uris[i]), path.str());
        }
        co_return members;
    }
    for (const auto& uris : chunk_uris_by_offset(_uris)) {
        bool skip_last = false;
        if (uris.size() > 1) {
            std::vector<rawstd::URI> locations;
            for (const auto& uri : uris) {
                locations.push_back(strip_path(uri));
            }
            auto metadata = co_await resolve_meta(
                queue, std::move(locations), uuid_from_target(uris.front()),
                extract_offset(uris.front()), RawstdUUID{}
            );
            auto answer = std::find_if(
                metadata.begin(), metadata.end(), [](const auto& meta) {
                    return meta.state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE;
                }
            );
            skip_last = metadata.size() == uris.size() &&
                        metadata.back().state ==
                            RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE &&
                        answer != metadata.end() &&
                        answer->spec.width % 2 == 0 &&
                        has_witness(answer->spec, uris.size());
        }
        members.insert(members.end(), uris.begin(), uris.end() - skip_last);
    }
    co_return members;
}

rawstd::Task<void>
Target::freeze(rawio::Queue& queue, std::chrono::milliseconds lease) const {
    if (is_logical_chunk(_uris) || rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::vector<rawstd::URI> members = co_await _data_members(queue);
    co_await freeze_many(queue, members, _version_id, lease);
}

rawstd::Task<void> Target::thaw(rawio::Queue& queue) const {
    if (is_logical_chunk(_uris) || rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::vector<rawstd::URI> members = co_await _data_members(queue);
    std::exception_ptr error;
    co_await thaw_many(queue, members, _version_id, error);
    if (error) {
        std::rethrow_exception(error);
    }
}

rawstd::Task<void>
Target::create_version(rawio::Queue& queue, bool frozen) const {
    if (is_logical_chunk(_uris)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    if (rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // Create the CoW version with that exact id on every current copy, so the
    // version covers the whole chunk and every copy of it holds the same: one
    // left out of the sync set would give the version other bytes. ENOTSUP on a
    // backend without native CoW (file://, classic LVM).
    //
    // Every one of them is attempted even if an earlier one fails, the first
    // error encountered reported -- but this can't just gather() them:
    // on failure, the URIs THIS call did create it on are rolled back (same
    // reasoning as create()'s own rollback), or a partial failure would
    // leave versions behind that nobody knows about. The URI that
    // failed is not rolled back, since it may name a pre-existing
    // version this call didn't create.
    std::vector<rawstd::URI> members = co_await _data_members(queue);

    // The write barrier covers every member for the whole of the CoW, unless
    // the caller holds it already. Writes wait, they do not fail.
    if (!frozen) {
        co_await freeze_many(queue, members, _version_id, version_freeze_lease);
    }

    // co_await isn't allowed inside a catch block, so the failure is
    // only recorded here; rolling back happens just below.
    std::vector<rawstd::URI> created;
    std::exception_ptr eptr;

    // Which copies are current is read under the barrier: no write is
    // acknowledged between that and the CoW.
    std::vector<rawstd::URI> copies;
    try {
        auto ec = parse_ec_config(_uris);
        if (ec) {
            auto locations = locations_for(_uris, 0, true);
            ec->logical_size =
                (co_await resolve_ec_spec(queue, locations, _id, {}, *ec)).size;
            EcChunk head(queue, std::move(locations), _id, *ec);
            co_await head.open(1, true);
            co_await head.close();
        }
        for (const auto& uris : chunk_uris_by_offset(ec ? members : _uris)) {
            std::vector<rawstd::URI> locations;
            for (const auto& uri : uris) {
                locations.push_back(strip_path(uri));
            }
            // A single URI is the copy the caller names.
            std::vector<rawstd::URI> current = locations;
            if (uris.size() > 1) {
                current = co_await Chunk::current_copies(
                    queue, locations, uuid_from_target(uris.front()),
                    extract_offset(uris.front())
                );
            }
            for (size_t i = 0; i < uris.size(); ++i) {
                if (std::any_of(
                        current.begin(), current.end(),
                        [&](const rawstd::URI& location) {
                            return location.str() == locations[i].str();
                        }
                    ) &&
                    std::find_if(
                        members.begin(), members.end(),
                        [&](const rawstd::URI& member) {
                            return member.str() == uris[i].str();
                        }
                    ) != members.end()) {
                    copies.push_back(uris[i]);
                }
            }
        }
    } catch (...) {
        eptr = std::current_exception();
        // Nothing is created: the rollback would take it for this call's even
        // where it was already there (file:// answers success for one).
        copies.clear();
    }

    std::vector<rawstd::Task<void>> tasks;
    tasks.reserve(copies.size());
    for (const auto& uri : copies) {
        tasks.push_back(create_version_one(queue, uri, _version_id));
    }

    for (size_t i = 0; i < copies.size(); ++i) {
        try {
            co_await tasks[i];
            created.push_back(copies[i]);
        } catch (...) {
            if (!eptr) {
                eptr = std::current_exception();
            }
        }
    }

    // Writers resume as soon as the copies exist. A lease that ran out
    // meanwhile means they did not wait for all of them: not a consistent
    // point, so it counts as a failure and is rolled back like one.
    if (!frozen) {
        std::exception_ptr thaw_error;
        co_await thaw_many(queue, members, _version_id, thaw_error);
        if (thaw_error && !eptr) {
            eptr = thaw_error;
        }
    }

    if (eptr) {
        if (!created.empty()) {
            try {
                co_await remove_many(queue, created);
            } catch (const std::exception& e) {
                rawstd_error(
                    "Failed to rollback create_version operation: %s\n",
                    e.what()
                );
            }
        }
        std::rethrow_exception(eptr);
    }
}

rawstd::Task<void>
Target::commit_version(rawio::Queue& queue, uint64_t size) const {
    if (is_logical_chunk(_uris) || rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    for (const auto& uri : _uris) {
        const RawstdUUID id = uuid_from_target(uri);
        const uint64_t offset = extract_offset(uri);
        std::unique_ptr<rawstor::Slot> slot =
            co_await rawstor::Slot::create(queue, strip_path(uri));
        std::exception_ptr error;
        try {
            co_await slot->commit_version(id, offset, _version_id, size);
        } catch (...) {
            error = std::current_exception();
        }
        co_await slot->close();
        if (error) {
            std::rethrow_exception(error);
        }
    }
}

// Only ever touches the target's own first real chunk -- a multi-chunk
// target's later chunks may have a different width, but spec() has room
// for exactly one answer, so it can't generalize across every chunk the
// way a caller looping meta()/sync_prepare() over each one's
// own offset can. The actual lookup (first reachable location wins, width
// fallback) is resolve_spec()'s own job; locations_for() above resolves
// which locations to ask, real offsets come from chunks() below (a
// no-op re-derivation of chunk_uris_by_offset()'s own grouping for an
// ordinary, self-describing target -- no extra round trip there).
//
// size, unlike width, does generalize: it's the whole object's own
// total -- chunk_size times the chunk count, every chunk being exactly
// chunk_size (create()'s own size check), for a multi-chunk or opaque
// (mds://, whose member specs are per-chunk) target. A single-chunk
// plain target takes that one chunk's own size instead, whatever its
// chunk_size.
rawstd::Task<RawstorObjectSpec> Target::spec(rawio::Queue& queue) const {
    if (auto ec = parse_ec_config(_uris)) {
        auto locations = locations_for(_uris, 0, true);
        co_return co_await resolve_ec_spec(
            queue, std::move(locations), _id, _version_id, *ec
        );
    }

    bool opaque = is_opaque(_uris);
    RawstdUUID id = uuid_from_target(_uris.front());

    std::vector<uint64_t> offsets = co_await _offsets(queue);

    RawstorObjectSpec ret = co_await resolve_spec(
        queue, locations_for(_uris, offsets.front(), opaque), id,
        offsets.front(), _version_id
    );
    if (ret.chunk_size != 0 && (opaque || offsets.size() > 1)) {
        ret.size = ret.chunk_size * offsets.size();
    }

    co_return ret;
}

// Metadata is per addressed chunk. Whole MDS objects use their first chunk;
// callers inspecting every chunk enumerate physical targets with chunks().
rawstd::Task<std::vector<RawstorObjectMeta>>
Target::meta(rawio::Queue& queue) const {
    uint64_t offset = extract_offset(_uris.front());
    if (chunk_uris_by_offset(_uris).size() != 1) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    bool opaque = is_opaque(_uris);
    RawstdUUID id = uuid_from_target(_uris.front());
    return resolve_meta(
        queue, locations_for(_uris, offset, opaque), id, offset, _version_id
    );
}

// Every distinct chunk offset this target actually has -- purely
// syntactic (chunk_uris_by_offset(), no I/O) for an ordinary target,
// whose own URI shape (an explicit offset segment, or none at all for a
// plain, unchunked object -- either way, no backend needs asking, see
// is_opaque()'s own doc comment) already names every one of them; an
// opaque (mds://) target instead asks its own Backend directly
// (resolve_chunks(), Backend::list_chunks()'s own doc comment), for the
// bound version's own chunks when there is one.
rawstd::Task<std::vector<uint64_t>>
Target::_offsets(rawio::Queue& queue) const {
    if (!is_opaque(_uris)) {
        std::vector<std::vector<rawstd::URI>> groups =
            chunk_uris_by_offset(_uris);
        std::vector<uint64_t> ret;
        ret.reserve(groups.size());
        for (const auto& group : groups) {
            ret.push_back(extract_offset(group.front()));
        }
        co_return ret;
    }

    if (is_logical_chunk(_uris)) {
        co_return std::vector<uint64_t>{extract_offset(_uris.front())};
    }
    RawstdUUID id = uuid_from_target(_uris.front());
    co_return co_await resolve_chunks(
        queue, locations_for(_uris, 0, true), id, _version_id
    );
}

rawstd::Task<std::vector<Target>> Target::chunks(rawio::Queue& queue) const {
    if (!is_opaque(_uris)) {
        std::vector<Target> targets;
        for (const auto& group : chunk_uris_by_offset(_uris)) {
            targets.emplace_back(group, _mds);
        }
        co_return targets;
    }
    if (is_logical_chunk(_uris)) {
        std::vector<Target> targets;
        targets.emplace_back(_uris);
        co_return targets;
    }
    auto offsets = co_await _offsets(queue);
    std::vector<rawstd::URI> locations = locations_for(_uris, 0, true);
    std::vector<Target> targets;
    RawstdUUIDString id, version;
    rawstd_uuid_to_string(&object_id(), &id);
    rawstd_uuid_to_string(&_version_id, &version);
    for (uint64_t offset : offsets) {
        std::ostringstream path;
        path << id << "/" << std::hex << offset;
        if (!rawstd_uuid_is_nil(&_version_id)) {
            path << "/" << version;
        }
        targets.emplace_back(
            std::vector<rawstd::URI>{rawstd::URI(locations.front(), path.str())}
        );
    }
    co_return targets;
}

rawstd::Task<std::vector<Target>>
Target::_physical_chunks(rawio::Queue& queue) const {
    if (!is_opaque(_uris)) {
        co_return co_await chunks(queue);
    }
    Target expanded = co_await _expand(queue);
    std::vector<Target> targets = co_await expanded.chunks(queue);
    if (is_logical_chunk(_uris)) {
        uint64_t offset = extract_offset(_uris.front());
        std::erase_if(targets, [&](const Target& t) {
            return extract_offset(t._uris.front()) != offset;
        });
        if (targets.empty()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
    }
    co_return targets;
}

rawstd::Task<Target> Target::_expand(rawio::Queue& queue) const {
    rawstd::URI mds = strip_path(_uris.front());
    std::vector<rawstd::URI> members =
        co_await targets_one(queue, mds, object_id(), _version_id);
    co_return Target(members, std::move(mds));
}

rawstd::Task<std::vector<Target>> Target::slots(rawio::Queue& queue) const {
    auto chunks = co_await this->_physical_chunks(queue);
    std::vector<Target> slots;
    for (const auto& chunk : chunks) {
        for (const auto& uri : chunk.uris()) {
            slots.emplace_back(std::vector<rawstd::URI>{uri.without_query()});
        }
    }
    co_return slots;
}

// Every location is queried concurrently and their answers merged; a
// location that doesn't answer is skipped, and only none answering at all
// fails the call.
rawstd::Task<std::vector<RawstdUUID>>
Target::versions(rawio::Queue& queue) const {
    const bool ec = parse_ec_config(_uris).has_value();
    bool opaque = is_opaque(_uris);
    RawstdUUID id = uuid_from_target(_uris.front());
    // A version covers the whole object, so the first chunk's copies
    // answer for it; an mds:// backend ignores the offset.
    uint64_t offset = 0;
    if (!opaque && !ec) {
        std::vector<uint64_t> offsets = co_await _offsets(queue);
        offset = offsets.front();
    }
    std::vector<rawstd::URI> locations =
        locations_for(_uris, offset, opaque || ec);

    std::vector<rawstd::Task<std::vector<RawstdUUID>>> tasks;
    tasks.reserve(locations.size());
    for (size_t i = 0; i < locations.size(); ++i) {
        tasks.push_back(versions_one(queue, locations[i], id, ec ? i : offset));
    }

    std::vector<RawstdUUID> ret;
    bool answered = false;
    int first_error = 0;
    for (size_t i = 0; i < tasks.size(); ++i) {
        try {
            std::vector<RawstdUUID> ids = co_await tasks[i];
            answered = true;
            ret.insert(ret.end(), ids.begin(), ids.end());
        } catch (const std::system_error& e) {
            rawstd_warning("Mirror member unreachable: %s\n", e.what());
            if (first_error == 0) {
                first_error = e.code().value();
            }
        }
    }
    if (!answered) {
        RAWSTD_THROW_SYSTEM_ERROR(first_error ? first_error : ENOTCONN);
    }

    auto less = [](const RawstdUUID& lhs, const RawstdUUID& rhs) {
        return rawstd_uuid_cmp(&lhs, &rhs) < 0;
    };
    auto equal = [](const RawstdUUID& lhs, const RawstdUUID& rhs) {
        return rawstd_uuid_cmp(&lhs, &rhs) == 0;
    };
    std::sort(ret.begin(), ret.end(), less);
    ret.erase(std::unique(ret.begin(), ret.end(), equal), ret.end());
    co_return ret;
}

// Only ever touches the chunk at `offset` (chunk_uris_at_offset() above)
// -- never "every chunk"; a caller wanting that (e.g. rawstor resolve
// with no explicit --offset) loops over every chunk's own offset itself.
// Writes to exactly one real member: `member_index` into that chunk's
// own real member list -- an opaque (mds://) target resolves it by
// expanding to its real members first (_expand(), one WireLayout round
// trip); a non-opaque target's own member list is already fully described by
// chunk_uris_at_offset() itself, no backend needed. Either way, this is
// the same list rawstor_target_meta()'s own per-chunk result reports
// state in, so `member_index` (rawstor resolve's own --winner) means the
// same position in both. A caller wanting every member of the chunk
// written calls this once per member instead of relying on any fan-out
// here.
rawstd::Task<rawstd::URI> Target::_member_location(
    rawio::Queue& queue, uint64_t offset, size_t member_index
) const {
    if (!rawstd_uuid_is_nil(&_version_id)) {
        // Would otherwise rewrite the live chunk's state.
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    std::vector<rawstd::URI> members;
    if (is_opaque(_uris)) {
        Target expanded = co_await _expand(queue);
        members = locations_for(expanded._uris, offset, false);
    } else {
        members = locations_for(_uris, offset, false);
    }

    if (member_index >= members.size()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    co_return members[member_index];
}

rawstd::Task<bool> Target::sync_prepare(
    rawio::Queue& queue, size_t member_index, RawstorObjectBallot ballot,
    RawstorObjectMeta& meta
) const {
    uint64_t offset = extract_offset(_uris.front());
    rawstd::URI location =
        co_await _member_location(queue, offset, member_index);
    RawstdUUID id = uuid_from_target(_uris.front());

    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    bool accepted = false;
    std::exception_ptr error;
    try {
        accepted = co_await slot->sync_prepare(id, offset, ballot, meta);
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return accepted;
}

rawstd::Task<bool> Target::sync_accept(
    rawio::Queue& queue, size_t member_index, RawstorObjectBallot ballot,
    RawstorObjectBallot next, RawstorObjectConfig config,
    RawstorObjectMeta& meta
) const {
    uint64_t offset = extract_offset(_uris.front());
    rawstd::URI location =
        co_await _member_location(queue, offset, member_index);
    RawstdUUID id = uuid_from_target(_uris.front());

    std::unique_ptr<rawstor::Slot> slot =
        co_await rawstor::Slot::create(queue, location);
    bool accepted = false;
    std::exception_ptr error;
    try {
        accepted = co_await slot->sync_accept(
            id, offset, static_cast<uint8_t>(member_index), ballot, next,
            config, meta
        );
    } catch (...) {
        error = std::current_exception();
    }
    co_await slot->close();
    if (error) {
        std::rethrow_exception(error);
    }
    co_return accepted;
}

rawstd::Task<void> Target::remove(rawio::Queue& queue) const {
    if (is_logical_chunk(_uris)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    if (parse_ec_config(_uris)) {
        auto members = co_await _data_members(queue);
        co_await remove_many(queue, members);
        co_return;
    }

    // Every URI of every chunk's own REMOVE goes out concurrently
    // instead of one chunk (or one URI) at a time -- _uris is already a
    // flat list of all of them (Target's own class doc comment), so
    // there's no flattening left to do here. Every one is still
    // attempted regardless of an earlier failure (gather() never
    // abandons a task still in flight). On failure, gather() surfaces
    // exactly one exception (not one per failed URI). remove_one() reads
    // each URI's own bound version back out of its own path
    // (extract_version_id(), nil meaning the live version) and dispatches to
    // Slot::remove()/remove_version() accordingly -- this method itself
    // stays a single entry point regardless, since the identity being
    // removed is already fully described by the target string.
    co_await remove_many(queue, _uris);
}

rawstd::Task<void>
Target::resize(rawio::Queue& queue, uint64_t new_size) const {
    if (is_logical_chunk(_uris)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    std::vector<std::vector<rawstd::URI>> chunks = chunk_uris_by_offset(_uris);
    const std::vector<rawstd::URI>& uris = chunks.front();
    // Every URI's own backend is asked to grow -- for the one real
    // caller (a single mds:// URI, mds::Backend::resize()) this is a
    // single call; a plain (non-mds://) target has no backend that
    // implements resize() at all (Backend::resize()'s own ENOTSUP
    // default), so this simply reports that instead of guessing which
    // mirror alone should have grown.
    co_await rawstd::gather(uris.size(), [&](size_t i) {
        return resize_one(queue, uris[i], new_size);
    });
}

rawstd::Task<MigrateResult> Target::migrate(
    rawio::Queue& queue, const std::string& from, const std::string& to,
    unsigned int parallel, unsigned int attempts,
    const std::function<bool()>& cancelled,
    const std::function<void(uint64_t done, uint64_t total)>& progress,
    bool dead
) const {
    if (is_logical_chunk(_uris) || _uris.size() != 1 ||
        _uris.front().scheme() != "mds" || !rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (from.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    // As the MDS compares them, and without the password a URI may carry.
    co_return co_await run_operation(
        queue, strip_path(_uris.front()), uuid_from_target(_uris.front()),
        rawstd::URI(from).canonical(),
        to.empty() ? std::string() : rawstd::URI(to).canonical(), std::nullopt,
        parallel, attempts, cancelled, progress, dead
    );
}

rawstd::Task<MigrateResult> Target::mirrors(
    rawio::Queue& queue, unsigned int width, unsigned int parallel,
    unsigned int attempts, const std::function<bool()>& cancelled,
    const std::function<void(uint64_t done, uint64_t total)>& progress
) const {
    if (is_logical_chunk(_uris) || _uris.size() != 1 ||
        _uris.front().scheme() != "mds" || !rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (width == 0 || width > UINT8_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    co_return co_await run_operation(
        queue, strip_path(_uris.front()), uuid_from_target(_uris.front()), {},
        {}, static_cast<uint8_t>(width), parallel, attempts, cancelled,
        progress, false
    );
}

rawstd::Task<MigrateResult> Target::heal(
    rawio::Queue& queue, unsigned int parallel, unsigned int attempts,
    const std::function<bool()>& cancelled
) const {
    if (is_logical_chunk(_uris) || _uris.size() != 1 ||
        _uris.front().scheme() != "mds" || !rawstd_uuid_is_nil(&_version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    co_return co_await run_operation(
        queue, strip_path(_uris.front()), uuid_from_target(_uris.front()), {},
        {}, uint8_t{0}, parallel, attempts, cancelled, {}, false
    );
}

rawstd::Task<void>
Target::transfer(rawio::Queue& queue, const RawstdUUID& account) const {
    if (is_logical_chunk(_uris)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // Every URI of every chunk records the owner concurrently, the way
    // remove() reaches them. An mds:// URI is one call: its backend
    // transfers the object in the MDS and then in every member.
    co_await rawstd::gather(_uris.size(), [&](size_t i) {
        return transfer_one(queue, _uris[i], account);
    });
}

// Opens the object this target addresses. Only the last chunk is opened
// eagerly -- for the ordinary, single-chunk case that's the only chunk
// there is (and exactly the eagerly-opened Chunk a SingleChunkObject
// needs, so a plain, single-chunk target never pays for a second,
// separate open), and for a genuine multi-chunk target (mds::Backend's
// own internal multi-chunk string -- see the constructor's own comment
// on how it's split back apart, chunk_uris_by_offset() above) its own
// spec().chunk_size is the whole object's chunk-size policy (every chunk
// of one object shares it, persisted verbatim by every chunk's own
// create() -- Target::create()'s own comment), so there's nothing chunk
// 0 could tell this call that the last chunk doesn't already answer
// itself. Every other chunk, index 0 included, stays lazily opened
// (MultiChunkObject::_chunk()). The total size of a multi-chunk target
// is chunk_size times N, every chunk being exactly chunk_size (create()'s
// own size check); a single-chunk target takes that chunk's own
// spec().size instead, whatever its chunk_size. An opaque (mds://)
// target is a single URI whose own Chunk only reports chunk 0's member
// spec, so its size comes from spec() instead, the same whole-object
// derivation rawstor_target_spec() reports.
//
// A bound version is a frozen, immutable copy, so it can only be opened
// RAWSTOR_READONLY (nothing to write, nothing to reconcile); `flags` and
// the bound version id (nil for the live version) then ride down to
// every Chunk::create() below.
rawstd::Task<std::unique_ptr<Object>>
Target::open(rawio::Queue& queue, int flags) const {
    if (is_logical_chunk(_uris)) {
        auto targets = co_await _physical_chunks(queue);
        co_return co_await targets.front().open(queue, flags);
    }
    if (is_opaque(_uris)) {
        co_return co_await (co_await _expand(queue)).open(queue, flags);
    }
    if ((flags & ~(RAWSTOR_READONLY | RAWSTOR_FORCE)) != 0) {
        rawstd_error("Unknown open flags: %x\n", flags);
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    RawstdUUID bound_version_id = version_id();
    if (!rawstd_uuid_is_nil(&bound_version_id) &&
        (flags & RAWSTOR_READONLY) == 0) {
        rawstd_error("A bound version can only be opened RAWSTOR_READONLY\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    if (auto ec = parse_ec_config(_uris)) {
        auto locations = locations_for(_uris, 0, true);
        RawstorObjectSpec sp =
            co_await resolve_ec_spec(queue, locations, _id, _version_id, *ec);
        ec->logical_size = sp.size;
        if (!ec->valid()) {
            rawstd_error(
                "Invalid EC logical size %llu for k=%u strip=%u\n",
                static_cast<unsigned long long>(ec->logical_size), ec->k,
                ec->strip_size
            );
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        const bool readonly = (flags & RAWSTOR_READONLY) != 0 ||
                              !rawstd_uuid_is_nil(&bound_version_id);
        auto chunk =
            std::make_unique<EcChunk>(queue, std::move(locations), _id, *ec);
        co_await chunk->open(1, readonly, bound_version_id);
        co_return std::unique_ptr<Object>(new EcObject(
            queue, _id, _version_id, ec->logical_size, std::move(chunk)
        ));
    }

    std::vector<std::vector<rawstd::URI>> chunks = chunk_uris_by_offset(_uris);

    // One location list per chunk, in the same order as `chunks` --
    // nothing requires two chunks to share a backend (a multi-chunk
    // target may place each chunk on its own backend, e.g. per-chunk
    // tiering), so each chunk's own list is kept apart rather than
    // collapsed into one shared list.
    std::vector<std::vector<rawstd::URI>> chunk_locations;
    chunk_locations.reserve(chunks.size());
    for (const auto& chunk_uris : chunks) {
        std::vector<rawstd::URI> locations;
        locations.reserve(chunk_uris.size());
        for (const auto& uri : chunk_uris) {
            locations.push_back(strip_path(uri));
        }
        chunk_locations.push_back(std::move(locations));
    }

    std::vector<RawstdUUID> revisions;
    revisions.reserve(chunks.size());
    for (const auto& chunk_uris : chunks) {
        revisions.push_back(extract_revision(chunk_uris.front()));
    }

    RawstdUUID last_id = uuid_from_target(chunks.back().front());
    uint64_t last_offset = extract_offset(chunks.back().front());
    RawstdUUID last_version_id = extract_version_id(chunks.back().front());
    std::unique_ptr<Chunk> last = co_await Chunk::create(
        queue, chunk_locations.back(), last_id, last_offset, flags,
        last_version_id, _mds, revisions.back()
    );

    uint64_t chunk_size = last->spec().chunk_size;
    uint64_t size = last->spec().size;
    if (chunks.size() > 1) {
        size = chunk_size * chunks.size();
    }

    // Every check below runs with `last` already open: a failure records
    // its errno and closes `last` before throwing.
    int error = 0;

    // MultiChunkObject routes I/O purely positionally (chunk index =
    // logical offset / chunk_size) -- a real, multi-chunk target's own
    // chunk_size must be a nonzero power of two for that division/shift
    // to mean anything (create()'s own check, this call's own comment
    // there), re-checked here since open() can address a target string
    // create() never validated (e.g. one hand-assembled from raw URIs,
    // or a record a backend fell back to a zero
    // identity for after failing to decode it).
    if (chunks.size() > 1 &&
        (chunk_size == 0 || (chunk_size & (chunk_size - 1)) != 0)) {
        rawstd_error(
            "chunk_size (%llu) is not a nonzero power of two\n",
            (unsigned long long)chunk_size
        );
        error = EINVAL;
    }

    // Verify every chunk of a multi-chunk target actually sits where that
    // scheme expects, before trusting it, so a target string whose own
    // offsets don't land on exact chunk_size multiples fails here instead
    // of silently addressing the wrong physical chunk on the next
    // read/write. A single-chunk target may name one physical chunk
    // directly by its offset.
    for (size_t i = 0; error == 0 && chunks.size() > 1 && i < chunks.size();
         ++i) {
        uint64_t expected = chunk_size * i;
        uint64_t actual = extract_offset(chunks[i].front());
        if (actual != expected) {
            rawstd_error(
                "Chunk %zu offset (%llu) does not match its expected "
                "position (%llu)\n",
                i, (unsigned long long)actual, (unsigned long long)expected
            );
            error = EINVAL;
        }
    }

    if (error != 0) {
        co_await last->close();
        RAWSTD_THROW_SYSTEM_ERROR(error);
    }

    if (chunks.size() == 1) {
        co_return std::unique_ptr<Object>(new SingleChunkObject(
            queue, last_id, last_version_id, size, flags, std::move(last)
        ));
    }

    co_return std::unique_ptr<Object>(new MultiChunkObject(
        queue, last_id, last_version_id, size, chunk_size, flags,
        std::move(chunk_locations), std::move(last), _mds, std::move(revisions)
    ));
}

} // namespace rawstor

int rawstor_target_create(
    RawIOQueue* queue, const char* target, const RawstorObjectSpec* spec,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        // A NULL `spec` becomes a zeroed one, which the width-must-be-
        // stated check every real spec goes through (Target::create()'s
        // own comment) already rejects with -EINVAL, same as an explicit
        // all-zero spec would.
        RawstorObjectSpec sp = spec != nullptr ? *spec : RawstorObjectSpec{};
        launch_create_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), sp, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_remove(
    RawIOQueue* queue, const char* target,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_remove_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_resize(
    RawIOQueue* queue, const char* target, uint64_t new_size,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_resize_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), new_size, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_migrate(
    RawIOQueue* queue, const char* target, const char* from, const char* to,
    int dead, const volatile int* cancel,
    void (*progress)(uint64_t done, uint64_t total, void* data),
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        if (from == nullptr || from[0] == '\0' ||
            (to != nullptr && to[0] == '\0')) {
            return -EINVAL;
        }
        const std::string from_location = from;
        const std::string to_location = to != nullptr ? to : "";
        const unsigned int parallel = rawstor_opts_reconfigure_parallel();
        const unsigned int attempts = rawstor_opts_reconfigure_attempts();
        std::function<bool()> cancelled;
        if (cancel != nullptr) {
            cancelled = [cancel] {
                return __atomic_load_n(cancel, __ATOMIC_RELAXED) != 0;
            };
        }
        std::function<void(uint64_t, uint64_t)> report;
        if (progress != nullptr) {
            report = [progress, data](uint64_t done, uint64_t total) {
                progress(done, total, data);
            };
        }
        rawstor::Target t(rawstd::URI::uriv(target));
        rawio::Queue* q = static_cast<rawio::Queue*>(queue);
        launch_change_op_coro(
            std::move(t),
            [=](const rawstor::Target& target) {
                return target.migrate(
                    *q, from_location, to_location, parallel, attempts,
                    cancelled, report, dead != 0
                );
            },
            cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_mirrors(
    RawIOQueue* queue, const char* target, unsigned int width,
    const volatile int* cancel,
    void (*progress)(uint64_t done, uint64_t total, void* data),
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        if (width == 0 || width > UINT8_MAX) {
            return -EINVAL;
        }
        const unsigned int parallel = rawstor_opts_reconfigure_parallel();
        const unsigned int attempts = rawstor_opts_reconfigure_attempts();
        std::function<bool()> cancelled;
        if (cancel != nullptr) {
            cancelled = [cancel] {
                return __atomic_load_n(cancel, __ATOMIC_RELAXED) != 0;
            };
        }
        std::function<void(uint64_t, uint64_t)> report;
        if (progress != nullptr) {
            report = [progress, data](uint64_t done, uint64_t total) {
                progress(done, total, data);
            };
        }
        rawstor::Target t(rawstd::URI::uriv(target));
        rawio::Queue* q = static_cast<rawio::Queue*>(queue);
        launch_change_op_coro(
            std::move(t),
            [=](const rawstor::Target& target) {
                return target.mirrors(
                    *q, width, parallel, attempts, cancelled, report
                );
            },
            cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_transfer(
    RawIOQueue* queue, const char* target, const char* account,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        RawstdUUID id;
        if (rawstd_uuid_from_string(&id, account) < 0) {
            return -EINVAL;
        }
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_transfer_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), id, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_spec(
    RawIOQueue* queue, const char* target, RawstorObjectSpec* sp,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_spec_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), sp, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_meta(
    RawIOQueue* queue, const char* target, RawstorObjectMeta* metas,
    size_t count, int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_meta_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), metas, count, cb,
            data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_open(
    RawIOQueue* queue, const char* target, int flags, RawstorObject** object,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_open_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), flags, object, cb,
            data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_id(const char* target, char* buf, size_t size) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        RawstdUUID id = t.object_id();
        RawstdUUIDString uuid;
        rawstd_uuid_to_string(&id, &uuid);
        int res = snprintf(buf, size, "%s", uuid);
        if (res < 0) {
            RAWSTD_THROW_ERRNO();
        }
        return res;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_account(
    const char* target, char* buf, size_t size
) noexcept {
    try {
        RawstdUUID owner = rawstor::Target(rawstd::URI::uriv(target)).owner();
        RawstdUUIDString text;
        rawstd_uuid_to_string(&owner, &text);
        int res = snprintf(buf, size, "%s", text);
        if (res < 0) {
            RAWSTD_THROW_ERRNO();
        }
        return res;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_offset(const char* target, uint64_t* offset) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        auto groups = chunk_uris_by_offset(t.uris());
        if ((is_opaque(t.uris()) && !is_logical_chunk(t.uris())) ||
            groups.size() != 1) {
            return -EINVAL;
        }
        *offset = extract_offset(groups.front().front());
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc&) {
        return -ENOMEM;
    } catch (...) {
        return -EINVAL;
    }
}

int rawstor_target_chunks(
    RawIOQueue* queue, const char* target, RawstorStringList** chunks,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_targets_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), chunks,
            &rawstor::Target::chunks, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_slots(
    RawIOQueue* queue, const char* target, RawstorStringList** slots,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_targets_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), slots,
            &rawstor::Target::slots, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_versions(
    RawIOQueue* queue, const char* target, RawstorStringList** versions,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_versions_op_coro(
            std::move(t), static_cast<rawio::Queue*>(queue), versions, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

// Three ways the version id actually used is picked, all resolved
// synchronously (no I/O needed for any of them) before `version_target` is
// written:
// - `target` already names a specific version of its own (its own path
//   carries a trailing version_id, e.g. as printed back by a previous
//   rawstor_target_create_version()/read by rawstor_target_version_id())
//   and `version_id` here is NULL: that bound version IS the one used --
//   `target` itself is already the target to create.
// - `target` names a plain object and `version_id` here is NULL: a fresh
//   id is generated (the single point every version id is generated at,
//   by analogy with how a fresh object id is generated in Location::
//   create()/rawstor_location_create() -- rawstd_uuid7_init(), same
//   function, same reasoning), then spliced onto every one of `target`'s
//   own URIs.
// - `version_id` here is non-NULL: that caller-chosen version id is
//   spliced on the same way -- but only if `target` names a plain object;
//   combining it with a `target` that already carries its own bound
//   version would be ambiguous, so that combination fails with -EINVAL
//   instead.
// Either way, the resulting target string is written into
// `version_target`/`size` synchronously, before any I/O, same convention
// as rawstor_location_create()'s own `target`/`size`.
int rawstor_target_create_version(
    RawIOQueue* queue, const char* target, const char* version_id,
    char* version_target, size_t size, int (*cb)(ssize_t result, void* data),
    void* data
) noexcept {
    try {
        // Validates `target` before resolving/writing anything to
        // `version_target` below -- an immediate failure (malformed
        // target) must leave it untouched, same as every other
        // immediate-failure case here.
        rawstor::Target t(rawstd::URI::uriv(target));

        RawstdUUID id;
        int res;
        bool explicit_id = version_id != nullptr;
        if (explicit_id) {
            res = rawstd_uuid_from_string(&id, version_id);
            if (res < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-res);
            }
            if (!rawstd_uuid_is_nil(&t.version_id())) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
        } else if (!rawstd_uuid_is_nil(&t.version_id())) {
            id = t.version_id();
        } else {
            res = rawstd_uuid7_init(&id);
            if (res < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-res);
            }
        }

        // `t` already bound (its own trailing path names this exact
        // version) means `t` itself is already the target to create;
        // otherwise splice `id` onto every one of `t`'s own URIs to build
        // that target fresh -- the same way rawstor_location_create()
        // below builds a fresh Target under a caller-or-freshly-generated
        // id, rather than going through Location::create().
        rawstor::Target version = t;
        if (rawstd_uuid_is_nil(&t.version_id())) {
            RawstdUUIDString uuid_string;
            rawstd_uuid_to_string(&id, &uuid_string);
            std::vector<rawstd::URI> uris;
            uris.reserve(t.uris().size());
            for (const auto& uri : t.uris()) {
                uris.emplace_back(uri, std::string(uuid_string));
            }
            version = rawstor::Target(uris);
        }

        res = snprintf(
            version_target, size, "%s",
            rawstd::URI::uris(version.uris()).c_str()
        );
        if (res < 0) {
            return res;
        }

        if (static_cast<size_t>(res) >= size) {
            // Buffer too small -- nothing was queued (the target string is
            // fully known without any I/O), same convention as
            // rawstor_location_create()'s own too-small-buffer case.
            int cbres = cb(res, data);
            if (cbres < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-cbres);
            }
            return 0;
        }

        launch_create_version_op_coro(
            std::move(version), static_cast<rawio::Queue*>(queue), res, cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_location(
    const char* target, char* buf, size_t size
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        std::string s = rawstd::URI::uris(t.location().uris());
        int res = snprintf(buf, size, "%s", s.c_str());
        if (res < 0) {
            RAWSTD_THROW_ERRNO();
        }
        return res;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_version_id(
    const char* target, char* buf, size_t size
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        RawstdUUID version_id = t.version_id();
        if (rawstd_uuid_is_nil(&version_id)) {
            // Live: no bound version segment -- an empty string, same
            // as rawstor_target_id()'s own convention has nothing
            // analogous to fall back to (every target always has a real
            // id).
            if (size > 0) {
                buf[0] = '\0';
            }
            return 0;
        }
        RawstdUUIDString uuid_string;
        rawstd_uuid_to_string(&version_id, &uuid_string);
        int res = snprintf(buf, size, "%s", uuid_string);
        if (res < 0) {
            RAWSTD_THROW_ERRNO();
        }
        return res;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_sync_prepare(
    RawIOQueue* queue, const char* target, size_t member_index,
    const RawstorObjectBallot* ballot, RawstorObjectMeta* meta,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_sync_op_coro(
            sync_prepare_coro(
                std::move(t), static_cast<rawio::Queue*>(queue), member_index,
                *ballot, *meta
            ),
            cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

int rawstor_target_sync_accept(
    RawIOQueue* queue, const char* target, size_t member_index,
    const RawstorObjectBallot* ballot, const RawstorObjectBallot* next,
    const RawstorObjectConfig* config, RawstorObjectMeta* meta,
    int (*cb)(ssize_t result, void* data), void* data
) noexcept {
    try {
        rawstor::Target t(rawstd::URI::uriv(target));
        launch_sync_op_coro(
            sync_accept_coro(
                std::move(t), static_cast<rawio::Queue*>(queue), member_index,
                *ballot, *next, *config, *meta
            ),
            cb, data
        );
        rawstd::DetachedTask::rethrow_if_pending();
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::bad_alloc& e) {
        return -ENOMEM;
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}
