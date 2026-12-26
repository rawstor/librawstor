#include "lvm_backend.hpp"

#include "opts.h"
#include "subprocess.hpp"

#include <nlohmann/json.hpp>

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>
#include <rawstd/uuid.h>

#include <rawthread/lock.hpp>

#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_set>

#include <fcntl.h>

namespace {

// --config override passed to every lvcreate/lvremove/lvs/vgs invocation
// below, so this backend's behavior doesn't depend on the host's own
// lvm.conf.
//
// activation/udev_sync forces device-mapper's udev synchronization on
// (regardless of a --noudevsync passed by whoever else might invoke these
// tools) -- lvcreate/lvremove rely on the LV's device node having already
// appeared/disappeared under /dev by the time the command returns, which
// is only guaranteed when this is on.
//
// allocation/wipe_signatures_when_zeroing_new_lvs=0 skips lvcreate's own
// whole-LV scan for leftover filesystem signatures (and the confirmation
// prompt for wiping each one it finds, already answered by --yes below
// regardless) -- pure overhead here, since create() always zero-fills
// the whole LV itself right after (see below), which wipes any such
// signature along with everything else on the volume.
//
// report/time_format="%s" makes every *_time report field (lv_time, used
// by _cleanup_staging_lvs() below) a plain Unix timestamp instead of the
// default locale-formatted string, which is trivial to parse and compare
// against.
const char* const lvm_config =
    "activation{udev_sync=1 udev_rules=1} "
    "allocation{wipe_signatures_when_zeroing_new_lvs=0} "
    "report{time_format=\"%s\"}";

// Prefix of the LVM tag this backend stores native per-copy mirror
// metadata under (see blk::Backend::meta_encode()) -- e.g.
// "rawstor.meta=version=1:state=0:epoch=0:...".
const char* const rawstor_tag_prefix = "rawstor.meta=";
// The mark of a registered version, a tag of its snapshot LV with the size of
// the object the version is of.
const char* const registered_tag_prefix = "rawstor.registered=";

// Prefix of the LVM tag create_version() puts on its snapshot LV, with an
// id unique to the attempt: the rollback of a failed attempt removes an LV
// only if it carries the attempt's own id.
const char* const attempt_tag_prefix = "rawstor.attempt=";

// First character of a version snapshot LV's name:
// "s<version_id>-<offset>". A live chunk's name starts with a UUID hex
// digit, never 's', so list_chunks() already skips a snapshot LV when listing
// live chunks. The object is not part of the name -- it is the snapshot's
// origin -- which keeps the device-mapper name of the snapshot's "-cow"
// device (every '-' doubled, 127 characters at most) within its limit.
const char version_prefix = 's';

// Length of a UUID string without its terminator.
constexpr size_t uuid_string_len = sizeof(RawstdUUIDString) - 1;

// Share of a VG that create() leaves free for version snapshots: a classic
// snapshot preallocates a copy-on-write area as large as its origin.
constexpr uint64_t snapshot_reserve_percent = 20;

// Suffix a staging LV carries between lvcreate and the lvrename that
// reveals it under its real (UUID) name -- see Backend::create()'s own
// doc comment for why. Never a valid UUID string, so list()'s
// rawstd_uuid_from_string() already skips a staging LV on its own, with
// no dedicated filtering needed there.
const char* const staging_suffix = ".creating";

// A "*.creating" LV is abandoned when nothing holds its device open and it
// is at least this old. create() keeps the device open from right after
// lvcreate until the lvrename is done, and lvremove refuses an open LV; the
// age covers the moment between lvcreate and that open.
constexpr long staging_min_age_seconds = 300;

// Guards Backend::_cleanup_staging_lvs() so the orphan sweep for a given
// VG runs at most once per process, regardless of how many Backend
// instances end up connected to it over time (one per Slot,
// plus reconnects) -- listing/removing the same (already-gone,
// after the first sweep) orphans repeatedly would be pure waste.
std::mutex swept_vgs_mutex;
std::unordered_set<std::string> swept_vgs;

// Serializes, per VG, the reserve check and the lvcreate of create(): two
// concurrent creates would otherwise both pass the check against the same
// free space. One lock per VG name for the life of the process; the map only
// grows, so a returned reference stays valid.
std::mutex allocation_locks_mutex;
std::map<std::string, std::unique_ptr<rawthread::Lock>> allocation_locks;

rawthread::Lock& allocation_lock(const std::string& vg_name) {
    std::lock_guard<std::mutex> guard(allocation_locks_mutex);
    std::unique_ptr<rawthread::Lock>& lock = allocation_locks[vg_name];
    if (!lock) {
        lock = std::make_unique<rawthread::Lock>();
    }
    return *lock;
}

// Releases an allocation lock on every way out of a coroutine.
struct AllocationLockGuard {
    rawthread::Lock& lock;
    ~AllocationLockGuard() { lock.unlock(); }
};

std::string trim(const std::string& s) {
    size_t begin = s.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return "";
    }
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(begin, end - begin + 1);
}

// Finds a tag with the given prefix among a comma-separated LVM tag list
// (as returned by `lvs -o lv_tags`) and returns the substring after the
// prefix, up to the next comma or the end of the list. Returns an empty
// string if no tag with that prefix is present.
std::string find_tag(const std::string& tag_list, const std::string& prefix) {
    std::string trimmed = trim(tag_list);

    size_t pos = 0;
    while (pos <= trimmed.size()) {
        size_t comma = trimmed.find(',', pos);
        size_t len =
            comma == std::string::npos ? std::string::npos : comma - pos;
        std::string tag = trim(trimmed.substr(pos, len));

        if (tag.compare(0, prefix.size(), prefix) == 0) {
            return tag.substr(prefix.size());
        }

        if (comma == std::string::npos) {
            break;
        }
        pos = comma + 1;
    }

    return "";
}

std::string parse_vg_name(const rawstd::URI& location) {
    if (location.scheme() != "lvm") {
        rawstd_error("Unexpected URI scheme: %s\n", location.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (location.host().empty()) {
        rawstd_error("VG name is empty in URI: %s\n", location.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const std::string& path = location.path().str();
    if (!path.empty() && path != "/") {
        rawstd_error("Unexpected path in URI: %s\n", location.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return location.host();
}

} // namespace

namespace rawstor {
namespace lvm {

Backend::Backend(Private p, rawio::Queue& queue, const rawstd::URI& location) :
    rawstor::blk::Backend(p, queue, location),
    _vg_name(parse_vg_name(location)) {
}

std::string Backend::_device_path_for_name(const std::string& name) const {
    std::ostringstream oss;
    oss << "/dev/" << _vg_name << "/" << name;
    return oss.str();
}

std::string Backend::_lv_name(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) const {
    RawstdUUIDString uuid_str;
    rawstd_uuid_to_string(&id, &uuid_str);
    // Hex, not decimal -- see parse_target_path()'s own doc comment
    // (target.cpp) for why every physical, offset-carrying name in this
    // codebase agrees on one base.
    char offset_str[17];
    snprintf(offset_str, sizeof(offset_str), "%" PRIx64, offset);
    if (rawstd_uuid_is_nil(&version_id)) {
        return std::string(uuid_str) + "-" + offset_str;
    }
    RawstdUUIDString version_str;
    rawstd_uuid_to_string(&version_id, &version_str);
    return std::string(1, version_prefix) + version_str + "-" + offset_str;
}

std::string Backend::_device_path(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) const {
    return _device_path_for_name(_lv_name(id, offset, version_id));
}

rawstd::Task<int>
Backend::_open_object(const RawstdUUID& id, uint64_t offset, int flags) {
    std::string path = _device_path(id, offset);

    // No O_NONBLOCK: io_uring does not need the fd to be non-blocking --
    // it handles blocking operations internally via io_wq worker threads.
    // O_NONBLOCK on a block device instead surfaces cache-miss reads as
    // -EAGAIN, which the pread/pwrite paths above don't retry. O_CLOEXEC
    // so this fd doesn't leak into the lvcreate/lvremove children forked
    // by create()/remove() below.
    int fd = co_await _queue.open(
        path.c_str(),
        ((flags & RAWSTOR_READONLY) != 0 ? O_RDONLY : O_RDWR) | O_CLOEXEC, 0
    );
    co_return fd;
}

rawstd::Task<void> Backend::_check_version_origin(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    std::string path = _device_path(id, offset, version_id);
    if (!co_await _exists(path)) {
        rawstd_error("lvm: snapshot %s does not exist\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    // See list_chunks()'s own comment on this GCC 13 ICE workaround.
    std::vector<std::string> argv = {"lvs",      "--config",
                                     lvm_config, "--reportformat",
                                     "json",     "-o",
                                     "origin",   path};
    std::string output;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to read the origin of %s: %s\n", path.c_str(), e.what()
        );
        throw;
    }

    std::string origin;
    try {
        origin = nlohmann::json::parse(output)
                     .at("report")
                     .at(0)
                     .at("lv")
                     .at(0)
                     .at("origin")
                     .get<std::string>();
    } catch (const std::exception& e) {
        rawstd_error(
            "lvm: failed to parse lvs JSON output for %s: %s\n", path.c_str(),
            e.what()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (origin != _lv_name(id, offset)) {
        rawstd_error(
            "lvm: snapshot %s is not a version of this object\n", path.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
}

rawstd::Task<int> Backend::_open_version(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    co_await _check_version_origin(id, offset, version_id);
    std::string path = _device_path(id, offset, version_id);

    // O_RDONLY: a version device is read-only at the device level too
    // (docs/mds.md, "Versions"). See _open_object() for O_CLOEXEC.
    int fd = co_await _queue.open(path.c_str(), O_RDONLY | O_CLOEXEC, 0);
    co_return fd;
}

rawstd::Task<void> Backend::list_chunks(
    RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
    RawstdUUID& token, std::optional<RawstdUUID> account, RawstdUUID version_id,
    std::string held_by
) {
    if (!held_by.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    co_await _cleanup_staging_lvs();

    // Filtered by a non-nil `id` (Backend::list_chunks()'s own doc
    // comment): every other uuid's own LVs are skipped while grouping,
    // and `token` plays no part. A non-nil `version_id` lists that
    // version's own snapshot LVs ("s<version_id>-<offset>") instead of
    // the live LVs.
    bool filtered = !rawstd_uuid_is_nil(&id);
    bool version = !rawstd_uuid_is_nil(&version_id);
    if (version && !filtered) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::string version_name_prefix;
    if (version) {
        RawstdUUIDString version_str;
        rawstd_uuid_to_string(&version_id, &version_str);
        version_name_prefix =
            std::string(1, version_prefix) + version_str + "-";
    }
    RawstdUUID input_token = filtered ? RawstdUUID{} : token;
    chunks.clear();

    // Grouped by id as they're read: every "-<offset>" LV sharing one
    // uuid prefix becomes that uuid's own single ChunkGroup entry.
    auto id_less = [](const RawstdUUID& lhs, const RawstdUUID& rhs) -> bool {
        return rawstd_uuid_cmp(&lhs, &rhs) < 0;
    };
    std::map<RawstdUUID, std::vector<uint64_t>, decltype(id_less)> grouped(
        id_less
    );

    // GCC 13 ICEs (is_this_parameter) when a std::vector<std::string>
    // argument is brace-initialized directly at the call site of a nested
    // coroutine that's co_await-ed from within another coroutine -- naming
    // the vector first works around it.
    std::vector<std::string> list_argv = {
        "lvs", "--config",       lvm_config, "--reportformat",     "json",
        "-o",  "lv_name,origin", "--select", "vg_name=" + _vg_name
    };
    std::string output;
    try {
        output =
            co_await rawstor::run_command_capture(_queue, std::move(list_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to list LVs in VG %s: %s\n", _vg_name.c_str(), e.what()
        );
        throw;
    }

    try {
        nlohmann::json parsed = nlohmann::json::parse(output);
        for (const auto& lv : parsed.at("report").at(0).at("lv")) {
            std::string name = lv.at("lv_name").get<std::string>();

            if (version) {
                // The snapshot's name carries only the version and the
                // offset; the object is its origin's "<uuid>-<offset>".
                if (!name.starts_with(version_name_prefix)) {
                    continue;
                }
                std::string origin = lv.at("origin").get<std::string>();
                if (origin.size() <= 37 || origin[36] != '-' ||
                    origin.substr(37) !=
                        name.substr(version_name_prefix.size())) {
                    continue;
                }
                name = origin;
            }

            // A UUID's own string form is always exactly 36 characters
            // (RawstdUUIDString) -- a fixed prefix, since the UUID itself
            // already embeds dashes (8-4-4-4-12), unlike this backend's
            // own "-<offset>" suffix, which can't be told apart
            // from those by splitting on the last '-' alone. The suffix is
            // mandatory: _lv_name() always writes it, so a bare-UUID LV is
            // not one this backend could open.
            if (name.size() <= 37 || name[36] != '-') {
                continue;
            }
            std::string uuid_part = name.substr(0, 36);
            // Anything left over after the hex digits (an LV name this
            // backend never creates itself, but lvs -- reports whatever
            // exists in the VG) is rejected rather than silently
            // truncated to whatever prefix strtoull() did parse.
            char* endptr = nullptr;
            errno = 0;
            uint64_t offset = strtoull(name.c_str() + 37, &endptr, 16);
            if (errno != 0 || endptr == name.c_str() + 37 || *endptr != '\0') {
                errno = 0;
                continue;
            }

            RawstdUUID uuid;
            if (rawstd_uuid_from_string(&uuid, uuid_part.c_str()) < 0) {
                continue;
            }
            if (filtered && rawstd_uuid_cmp(&uuid, &id) != 0) {
                continue;
            }
            grouped[uuid].push_back(offset);
        }
    } catch (const std::exception& e) {
        rawstd_error(
            "lvm: failed to parse lvs JSON output for VG %s: %s\n",
            _vg_name.c_str(), e.what()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    std::vector<ChunkGroup> found;
    found.reserve(grouped.size());
    for (auto& [id, offsets] : grouped) {
        std::sort(offsets.begin(), offsets.end());
        found.push_back(ChunkGroup{id, std::move(offsets), {}});
    }

    found.erase(
        found.begin(), std::upper_bound(
                           found.begin(), found.end(), input_token,
                           [](const RawstdUUID& lhs, const ChunkGroup& rhs) {
                               return rawstd_uuid_cmp(&lhs, &rhs.id) < 0;
                           }
                       )
    );

    co_await _page_owned(id, account, std::move(found), limit, chunks, token);

    co_return;
}

rawstd::Task<void> Backend::_cleanup_staging_lvs() {
    {
        std::lock_guard<std::mutex> lock(swept_vgs_mutex);
        if (!swept_vgs.insert(_vg_name).second) {
            co_return; // Already swept this VG earlier in this process.
        }
    }

    std::vector<std::string> list_argv = {
        "lvs",
        "--config",
        lvm_config,
        "--reportformat",
        "json",
        "-o",
        "lv_name,lv_time,lv_device_open",
        "--binary",
        "--select",
        "vg_name=" + _vg_name
    };
    std::string output;
    try {
        output =
            co_await rawstor::run_command_capture(_queue, std::move(list_argv));
    } catch (const std::system_error& e) {
        rawstd_warning(
            "lvm: failed to list LVs in VG %s while sweeping for orphaned "
            "staging LVs left over from a previous crash: %s\n",
            _vg_name.c_str(), e.what()
        );
        co_return;
    }

    long now = static_cast<long>(::time(nullptr));
    std::vector<std::string> orphans;
    try {
        nlohmann::json parsed = nlohmann::json::parse(output);
        for (const auto& lv : parsed.at("report").at(0).at("lv")) {
            std::string name = lv.at("lv_name").get<std::string>();
            if (!name.ends_with(staging_suffix)) {
                continue;
            }
            long created_at = std::stol(lv.at("lv_time").get<std::string>());
            if (now - created_at < staging_min_age_seconds) {
                continue;
            }
            // "-1" (unknown, an inactive LV) is not open.
            if (lv.at("lv_device_open").get<std::string>() == "1") {
                continue;
            }
            orphans.push_back(std::move(name));
        }
    } catch (const std::exception& e) {
        rawstd_warning(
            "lvm: failed to parse lvs JSON output for VG %s while sweeping "
            "for orphaned staging LVs: %s\n",
            _vg_name.c_str(), e.what()
        );
        co_return;
    }

    for (const std::string& name : orphans) {
        rawstd_warning(
            "lvm: removing orphaned staging LV %s in VG %s, left over from "
            "an interrupted create()\n",
            name.c_str(), _vg_name.c_str()
        );
        std::vector<std::string> remove_argv = {
            "lvremove", "--config", lvm_config, "-f",
            _device_path_for_name(name)
        };
        try {
            co_await rawstor::run_command(_queue, std::move(remove_argv));
        } catch (const std::system_error& e) {
            rawstd_warning(
                "lvm: failed to remove orphaned staging LV %s in VG %s: "
                "%s\n",
                name.c_str(), _vg_name.c_str(), e.what()
            );
        }
    }
}

rawstd::Task<void> Backend::create(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& sp, RawstorMemberRole member_role,
    const RawstdUUID& owner
) {
    if (sp.size == 0 && member_role != RAWSTOR_MEMBER_WITNESS) {
        rawstd_error("lvm: object size must be positive\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    RawstdUUIDString uuid_str;
    rawstd_uuid_to_string(&id, &uuid_str);
    std::string real_name = _lv_name(id, offset);
    std::string real_path = _device_path_for_name(real_name);

    // create() must behave like open(O_EXCL): retrying it against an id
    // a previous, unacknowledged attempt already fully created (lvcreate
    // + zero-fill + lvrename all succeeded, but the response never made
    // it back to the caller) needs to fail fast with EEXIST -- already
    // classified as permanent, never retried, by
    // Slot::_with_retry()'s is_permanent_backend_error(), and the
    // same convention file::Backend's own O_EXCL create() already
    // follows -- instead of redoing the whole lvcreate + zero-fill cycle
    // only to fail later at the rename step with a generic, retried-
    // pointlessly EIO.
    if (co_await _exists(real_path)) {
        rawstd_error(
            "lvm: LV %s already exists in VG %s\n", uuid_str, _vg_name.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }

    co_await _cleanup_staging_lvs();

    // Unique per *attempt*, not derived from `id` -- two concurrent
    // create() calls for the same id (e.g. a client that reconnected and
    // resent ALLOCATE while the server was still processing its first,
    // unacknowledged attempt) must never contend over the same staging
    // name. An earlier version of this derived the staging name from
    // `id` alone and self-healed a same-named leftover on the assumption
    // it could only be this id's own crashed attempt -- provably wrong
    // whenever a sibling attempt for the same id is legitimately still
    // running: each side's own "leftover cleanup" lvremove'd the other's
    // live, still-being-zeroed staging LV out from under it, observed
    // live (loopback lvm2 2.03.16) to cascade into both sides repeatedly
    // clobbering each other's replacement staging LV. A random UUID
    // makes that structurally impossible: nothing else ever guesses or
    // needs to reconstruct this name, since the rename below already has
    // it as a local variable.
    RawstdUUID staging_id;
    if (rawstd_uuid7_init(&staging_id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    RawstdUUIDString staging_uuid_str;
    rawstd_uuid_to_string(&staging_id, &staging_uuid_str);
    std::string staging_name = std::string(staging_uuid_str) + staging_suffix;
    std::string staging_path = _device_path_for_name(staging_name);

    // lvcreate takes a size in bytes only as a multiple of 512, and rounds
    // it up to the VG extent size itself. A witness holds no data, so it
    // asks for the smallest size there is.
    const uint64_t witness_size = 512;
    char size_buf[32];
    snprintf(
        size_buf, sizeof(size_buf), "%" PRIu64 "b",
        member_role == RAWSTOR_MEMBER_WITNESS ? witness_size : sp.size
    );

    // A fresh copy starts with sync_id 0: it has never been part of an
    // established sync set (docs/mirroring.md). Set on the staging LV
    // itself, carried across by lvrename() below, so there is never a
    // window -- staged or revealed -- where the LV exists without one.
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    Backend::ChunkIdentity identity;
    identity.member_role = member_role;
    identity.width = static_cast<uint8_t>(sp.width);
    identity.chunk_size = sp.chunk_size;
    identity.size = sp.size;
    identity.failure_domain = static_cast<uint8_t>(sp.failure_domain);
    identity.stripe_width = sp.stripe_width;
    identity.account = owner;
    std::string tag = std::string(rawstor_tag_prefix) +
                      meta_encode(state, config, promised, accepted, identity);

    rawstd_info(
        "lvm: creating LV %s in VG %s, size %s\n", uuid_str, _vg_name.c_str(),
        size_buf
    );

    // Created under a staging name and only lvrename()d to its real,
    // UUID name once it's fully zeroed below: lvcreate -Z (on by default)
    // only zeroes the first 4KiB of a new LV, for signature safety, not
    // the whole thing -- a thick LV's freshly allocated extents can
    // otherwise still hold whatever a previous LV in this VG left on
    // them. Revealing it under its real name only now means every access
    // path (set_object()/meta()/pread() -- not just list(), which
    // already skips a non-UUID name on its own) sees plain ENOENT until
    // zeroing has actually finished, instead of a still-partially-zeroed
    // device. It also survives this process crashing mid-fill: the LV
    // just sits there under its staging name, invisible and harmless,
    // until _cleanup_staging_lvs() above removes it.
    //
    // GCC 13 ICEs (build_special_member_call) when a std::vector<std::string>
    // argument is brace-initialized directly at the call site of a nested
    // coroutine that's co_await-ed from within another coroutine -- naming
    // the vector first works around it.
    std::vector<std::string> create_argv = {
        "lvcreate", "--config",   lvm_config, "--yes", "-L",    size_buf,
        "-n",       staging_name, "--addtag", tag,     _vg_name
    };
    {
        // The VG's free space is read and spent under one lock (see
        // allocation_lock()). Versions are classic snapshots that each take
        // the origin's full size out of the same VG, so a chunk may not eat
        // into the reserved share.
        rawthread::Lock& vg_lock = allocation_lock(_vg_name);
        co_await vg_lock.lock(_queue);
        AllocationLockGuard vg_guard{vg_lock};

        if (member_role != RAWSTOR_MEMBER_WITNESS) {
            RawstorLocationInfo vg = co_await info();
            uint64_t reserve = vg.total / 100 * snapshot_reserve_percent;
            uint64_t free_bytes = vg.total - vg.used;
            if (free_bytes < sp.size || free_bytes - sp.size < reserve) {
                rawstd_error(
                    "lvm: VG %s has %" PRIu64 " bytes free, %" PRIu64
                    " needed on top of the %" PRIu64
                    "-byte reserve kept for version snapshots\n",
                    _vg_name.c_str(), free_bytes, sp.size, reserve
                );
                RAWSTD_THROW_SYSTEM_ERROR(ENOSPC);
            }
        }

        try {
            co_await rawstor::run_command(_queue, std::move(create_argv));
        } catch (const std::system_error& e) {
            rawstd_error(
                "lvm: failed to create LV %s in VG %s: %s\n", uuid_str,
                _vg_name.c_str(), e.what()
            );
            throw;
        }
    }

    // co_await isn't allowed inside a catch block, so every failure below
    // is only recorded here (as `error`/`eptr`); the rollback itself runs
    // afterwards, outside any handler.
    std::exception_ptr eptr;
    int error = 0;
    try {
        rawstd_info(
            "lvm: zeroing LV %s in VG %s...\n", staging_name.c_str(),
            _vg_name.c_str()
        );
        int fd =
            co_await _queue.open(staging_path.c_str(), O_RDWR | O_CLOEXEC, 0);

        // The device stays open across the lvrename: that is what keeps
        // another process's _cleanup_staging_lvs() off the staging LV.
        std::exception_ptr init_eptr;
        try {
            if (member_role != RAWSTOR_MEMBER_WITNESS) {
                co_await _zero_fill(fd, 0, sp.size, /*unmap=*/false);
            }
            // The zeros must be durable before the LV takes its real name.
            co_await _queue.fsync(fd, /*datasync=*/true);

            std::vector<std::string> rename_argv = {"lvrename",   "--config",
                                                    lvm_config,   _vg_name,
                                                    staging_name, real_name};
            co_await rawstor::run_command(_queue, std::move(rename_argv));
        } catch (...) {
            init_eptr = std::current_exception();
        }
        // Only warned about: after the lvrename the LV is published, and the
        // create() has succeeded whatever close() says.
        try {
            co_await _queue.close(fd);
        } catch (const std::system_error& e) {
            rawstd_warning(
                "lvm: failed to close LV %s in VG %s: %s\n", uuid_str,
                _vg_name.c_str(), e.what()
            );
        }
        if (init_eptr) {
            std::rethrow_exception(init_eptr);
        }
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to initialize LV %s in VG %s: %s\n", uuid_str,
            _vg_name.c_str(), e.what()
        );
        error = e.code().value();
        eptr = std::current_exception();
    }

    if (eptr) {
        // Best-effort rollback: without this, a failure here (zeroing or
        // the rename) leaves the staging LV behind forever, invisible but
        // wasting VG space, until _cleanup_staging_lvs() next runs in some
        // future process (it only runs once per process, already spent
        // for this one at the top of this call).
        std::vector<std::string> rollback_argv = {
            "lvremove", "--config", lvm_config, "-f", staging_path
        };
        try {
            co_await rawstor::run_command(_queue, std::move(rollback_argv));
        } catch (const std::system_error& e2) {
            rawstd_warning(
                "lvm: failed to remove staging LV %s in VG %s after a "
                "failed create() (error %d): %s\n",
                staging_name.c_str(), _vg_name.c_str(), error, e2.what()
            );
        }
        std::rethrow_exception(eptr);
    }

    co_return;
}

rawstd::Task<void>
Backend::remove(const RawstdUUID&, const RawstdUUID& id, uint64_t offset) {
    co_await _cleanup_staging_lvs();

    std::string path = _device_path(id, offset);

    // Matches file::Backend::remove()'s own convention: a nonexistent LV
    // is ENOENT specifically (permanent -- never retried by
    // Slot::_with_retry()'s is_permanent_backend_error()), not the
    // generic, retryable EIO lvremove itself would produce for the same
    // case.
    if (!co_await _exists(path)) {
        rawstd_error("lvm: LV %s does not exist\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    rawstd_info("lvm: removing LV %s\n", path.c_str());

    // -f also removes the snapshots of the LV (an origin can't outlive
    // its snapshots), and removing an object removes every version of it.
    std::vector<std::string> argv = {
        "lvremove", "--config", lvm_config, "-f", path
    };
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to remove LV %s: %s\n", path.c_str(), e.what()
        );
        throw;
    }

    co_return;
}

rawstd::Task<RawstorLocationInfo> Backend::info() {
    co_await _cleanup_staging_lvs();

    // See list()'s own comment on this GCC 13 ICE workaround.
    std::vector<std::string> info_argv = {
        "vgs", "--config",   lvm_config, "--reportformat",  "json",  "--units",
        "b",   "--nosuffix", "-o",       "vg_size,vg_free", _vg_name
    };
    std::string output;
    try {
        output =
            co_await rawstor::run_command_capture(_queue, std::move(info_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to query VG %s: %s\n", _vg_name.c_str(), e.what()
        );
        throw;
    }

    uint64_t total;
    uint64_t free_bytes;
    try {
        nlohmann::json parsed = nlohmann::json::parse(output);
        const nlohmann::json& vg = parsed.at("report").at(0).at("vg").at(0);
        // --nosuffix still leaves vg_size/vg_free as JSON strings (LVM's
        // "json" report format quotes every field, numeric or not) rather
        // than native JSON numbers -- verified against lvm2 2.03.16.
        total = std::stoull(vg.at("vg_size").get<std::string>());
        free_bytes = std::stoull(vg.at("vg_free").get<std::string>());
    } catch (const std::exception& e) {
        rawstd_error(
            "lvm: failed to parse vgs JSON output for VG %s: %s\n",
            _vg_name.c_str(), e.what()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    RawstorLocationInfo ret{
        .used = total - free_bytes,
        .total = total,
    };

    co_return ret;
}

rawstd::Task<bool> Backend::_lv_missing(const std::string& path) {
    const std::string name = path.substr(path.rfind('/') + 1);

    // See list_chunks()'s own comment on this GCC 13 ICE workaround.
    std::vector<std::string> argv = {"lvs",      "--config",
                                     lvm_config, "--reportformat",
                                     "json",     "-o",
                                     "lv_name",  _vg_name};
    std::string output;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to list VG %s: %s\n", _vg_name.c_str(), e.what()
        );
        co_return false;
    }

    try {
        nlohmann::json parsed = nlohmann::json::parse(output);
        for (const auto& lv : parsed.at("report").at(0).at("lv")) {
            if (lv.at("lv_name").get<std::string>() == name) {
                co_return false;
            }
        }
    } catch (const std::exception& e) {
        rawstd_error(
            "lvm: failed to parse lvs JSON output for VG %s: %s\n",
            _vg_name.c_str(), e.what()
        );
        co_return false;
    }
    co_return true;
}

// Shared by meta()/_write_meta() below: the current comma-separated tag
// list on the LV at `path`, as reported by `lvs -o lv_tags`.
rawstd::Task<std::string> Backend::_lv_tags(const std::string& path) {
    std::vector<std::string> argv = {"lvs",      "--config",
                                     lvm_config, "--reportformat",
                                     "json",     "-o",
                                     "lv_tags",  path};
    std::string output;
    std::exception_ptr eptr;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to read tags of %s: %s\n", path.c_str(), e.what()
        );
        eptr = std::current_exception();
    }
    // No co_await inside a catch block, hence the check here.
    if (eptr) {
        if (co_await _lv_missing(path)) {
            rawstd_error("lvm: LV %s does not exist\n", path.c_str());
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        std::rethrow_exception(eptr);
    }

    try {
        nlohmann::json parsed = nlohmann::json::parse(output);
        co_return parsed.at("report")
            .at(0)
            .at("lv")
            .at(0)
            .at("lv_tags")
            .get<std::string>();
    } catch (const std::exception& e) {
        rawstd_error(
            "lvm: failed to parse lvs JSON output for %s: %s\n", path.c_str(),
            e.what()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

rawstd::Task<std::vector<RawstorObjectMeta>> Backend::meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    // A version's own snapshot LV answers the same tag query as the live
    // LV: it carries the record the live LV had when it was taken.
    std::string path = _device_path(id, offset, version_id);
    if (!rawstd_uuid_is_nil(&version_id)) {
        co_await _check_version_origin(id, offset, version_id);
    }
    std::string tags = co_await _lv_tags(path);
    std::string tag = find_tag(tags, rawstor_tag_prefix);

    // An empty/unrecorded tag means one was never recorded: an LV created
    // before this feature, or by something else. Must not be trusted as
    // CLEAN -- the caller treats any error here as "member stale, needs a
    // resync" (docs/mirroring.md, case F10).
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    Backend::ChunkIdentity identity;
    try {
        meta_decode(tag, &state, &config, &promised, &accepted, &identity);
    } catch (const std::system_error&) {
        rawstd_error("lvm: no recorded mirror state on %s\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    RawstorObjectMeta ret{};
    ret.spec.size = identity.size;
    ret.spec.width = identity.width;
    ret.spec.chunk_size = identity.chunk_size;
    ret.spec.failure_domain = identity.failure_domain;
    ret.spec.stripe_width = identity.stripe_width;
    ret.member_role = identity.member_role;

    memcpy(ret.account_id, identity.account.bytes, sizeof(ret.account_id));
    ret.state = state;
    ret.config = config;
    ret.promised = promised;
    ret.accepted = accepted;
    if (!rawstd_uuid_is_nil(&version_id)) {
        // An empty tag, a version that is not marked, reads as 0.
        ret.version_size = strtoull(
            find_tag(tags, registered_tag_prefix).c_str(), nullptr, 10
        );
    }

    co_return std::vector<RawstorObjectMeta>{ret};
}

rawstd::Task<void> Backend::_write_meta(
    const RawstdUUID& id, uint64_t offset, RawstorObjectSyncStateValue state,
    const RawstorObjectConfig& config, const RawstorObjectBallot& promised,
    const RawstorObjectBallot& accepted, const RawstdUUID* owner
) {
    std::string path = _device_path(id, offset);

    std::string tags = co_await _lv_tags(path);
    std::string old_tag = find_tag(tags, rawstor_tag_prefix);

    // Preserve the declared logical size and placement identity.
    // Missing or unreadable metadata is rejected instead of zeroing it.
    Backend::ChunkIdentity identity;
    RawstorObjectSyncStateValue old_record_state{};
    RawstorObjectConfig old_record_config{};
    RawstorObjectBallot old_record_promised{};
    RawstorObjectBallot old_record_accepted{};
    meta_decode(
        old_tag, &old_record_state, &old_record_config, &old_record_promised,
        &old_record_accepted, &identity
    );

    if (owner != nullptr) {
        identity.account = *owner;
    }
    std::string new_tag =
        std::string(rawstor_tag_prefix) +
        meta_encode(state, config, promised, accepted, identity);

    std::vector<std::string> argv = {"lvchange", "--config", lvm_config};
    if (!old_tag.empty()) {
        argv.push_back("--deltag");
        argv.push_back(std::string(rawstor_tag_prefix) + old_tag);
    }
    argv.push_back("--addtag");
    argv.push_back(new_tag);
    argv.push_back(path);

    try {
        co_await rawstor::run_command(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to set mirror state on %s: %s\n", path.c_str(),
            e.what()
        );
        throw;
    }

    co_return;
}

// Every snapshot LV of this chunk's own LV that this backend itself took
// ("s<version_id>-<offset>", _lv_name()'s naming); any other snapshot
// of it (e.g. one taken by hand) is skipped.
rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID& id, uint64_t offset) {
    // Same ENOENT convention as remove(): a nonexistent LV is permanent,
    // not the retryable EIO lvs itself would produce.
    std::string path = _device_path(id, offset);
    if (!co_await _exists(path)) {
        rawstd_error("lvm: LV %s does not exist\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    std::string origin = _lv_name(id, offset);

    // See list_chunks()'s own comment on this GCC 13 ICE workaround.
    std::vector<std::string> argv = {
        "lvs", "--config",       lvm_config, "--reportformat",     "json",
        "-o",  "lv_name,origin", "--select", "vg_name=" + _vg_name
    };
    std::string output;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to list snapshots of %s: %s\n", path.c_str(), e.what()
        );
        throw;
    }

    const std::string prefix(1, version_prefix);
    const std::string suffix = origin.substr(origin.rfind('-'));
    std::vector<RawstdUUID> ret;
    try {
        nlohmann::json parsed = nlohmann::json::parse(output);
        for (const auto& lv : parsed.at("report").at(0).at("lv")) {
            if (lv.at("origin").get<std::string>() != origin) {
                continue;
            }
            std::string name = lv.at("lv_name").get<std::string>();
            if (name.size() != 1 + uuid_string_len + suffix.size() ||
                name.compare(0, prefix.size(), prefix) != 0 ||
                !name.ends_with(suffix)) {
                continue;
            }
            RawstdUUID version_id;
            if (rawstd_uuid_from_string(
                    &version_id, name.substr(1, uuid_string_len).c_str()
                ) < 0) {
                continue;
            }
            ret.push_back(version_id);
        }
    } catch (const std::exception& e) {
        rawstd_error(
            "lvm: failed to parse lvs JSON output for %s: %s\n", path.c_str(),
            e.what()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return ret;
}

rawstd::Task<void> Backend::mark_version(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
    uint64_t size
) {
    if (rawstd_uuid_is_nil(&version_id) || size == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::string path = _device_path(id, offset, version_id);
    co_await _check_version_origin(id, offset, version_id);

    // One mark to a snapshot: every tag takes room in the metadata the whole
    // VG shares. The lock keeps a concurrent request from adding a second.
    rawthread::Lock& vg_lock = allocation_lock(_vg_name);
    co_await vg_lock.lock(_queue);
    AllocationLockGuard vg_guard{vg_lock};
    const std::string marked =
        find_tag(co_await _lv_tags(path), registered_tag_prefix);
    if (marked == std::to_string(size)) {
        co_return;
    }
    if (!marked.empty()) {
        rawstd_error("lvm: %s is marked with another size\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }

    std::vector<std::string> argv = {
        "lvchange",
        "--config",
        lvm_config,
        "--addtag",
        std::string(registered_tag_prefix) + std::to_string(size),
        path
    };
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error("lvm: failed to mark %s: %s\n", path.c_str(), e.what());
        throw;
    }
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&version_id)) {
        /* nil is the live version, never a created one. */
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    std::string origin_path = _device_path(id, offset);
    if (!co_await _exists(origin_path)) {
        rawstd_error("lvm: LV %s does not exist\n", origin_path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    // Same O_EXCL convention as create(): a version a previous,
    // unacknowledged attempt already took is EEXIST (permanent, and what
    // a retried object version counts as already taken), not the
    // generic, pointlessly retried error lvcreate would give.
    std::string name = _lv_name(id, offset, version_id);
    std::string path = _device_path_for_name(name);
    if (co_await _exists(path)) {
        rawstd_error("lvm: snapshot %s already exists\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }

    // lvcreate does not copy tags to a snapshot: the version carries the
    // record the live LV has right now, set by the same lvcreate so the
    // snapshot never exists without one.
    std::string origin_tags = co_await _lv_tags(origin_path);
    std::string tag = find_tag(origin_tags, rawstor_tag_prefix);
    if (tag.empty()) {
        rawstd_error(
            "lvm: no recorded mirror state on %s\n", origin_path.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    rawstd_info("lvm: creating snapshot %s\n", path.c_str());

    // Unique per attempt and set by the same lvcreate, so the rollback below
    // can tell the LV this attempt created from any other LV of that name.
    RawstdUUID attempt_id;
    if (rawstd_uuid7_init(&attempt_id) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    RawstdUUIDString attempt_str;
    rawstd_uuid_to_string(&attempt_id, &attempt_str);
    const std::string attempt_tag =
        std::string(attempt_tag_prefix) + std::string(attempt_str);

    // A classic (non-thin) snapshot has a preallocated copy-on-write area
    // that is invalidated, together with the version, once it fills up.
    // 100%ORIGIN sizes it to hold every block of the origin being
    // rewritten (plus the exception-store metadata), so a version is never
    // lost to overflow. Read-only, like every version device.
    //
    // See create()'s own comment on this GCC 13 ICE workaround.
    std::vector<std::string> argv = {
        "lvcreate",
        "--config",
        lvm_config,
        "--yes",
        "--snapshot",
        "-l",
        "100%ORIGIN",
        "--permission",
        "r",
        "-n",
        name,
        "--addtag",
        std::string(rawstor_tag_prefix) + tag,
        "--addtag",
        attempt_tag,
        origin_path
    };
    std::exception_ptr eptr;
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
        co_return;
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to create snapshot %s: %s\n", path.c_str(), e.what()
        );
        eptr = std::current_exception();
    }

    // lvcreate can fail after it created the LV. Such a leftover is
    // inactive, so it has no device node and the existence check above does
    // not see it, while it still holds its space and makes every retry fail
    // with "already exists". The same failure is what a request that lost a
    // race for this name gets, and an LV of that name may be the winner's,
    // one still being created, or not ours at all. lvremove selects by this
    // attempt's own tag, so only the LV this attempt created is removed, with
    // no name looked up and then reused in between; it succeeds without
    // removing anything when lvcreate failed before creating the LV. The tag
    // is the only target: the VG is a selection that narrows it, never a
    // target, because a VG named as a target stands for every LV in it. No
    // co_await inside a catch block, hence the rollback here.
    std::vector<std::string> remove_argv = {"lvremove",
                                            "--config",
                                            lvm_config,
                                            "-f",
                                            "-S",
                                            "vg_name=" + _vg_name,
                                            "@" + attempt_tag};
    try {
        co_await rawstor::run_command(_queue, std::move(remove_argv));
    } catch (const std::system_error& e) {
        rawstd_warning(
            "lvm: failed to remove the snapshot %s left by a failed attempt: "
            "%s\n",
            path.c_str(), e.what()
        );
    }
    std::rethrow_exception(eptr);
}

rawstd::Task<void> Backend::remove_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    std::string path = _device_path(id, offset, version_id);

    // Same ENOENT convention as remove(): a nonexistent version is
    // permanent, not the retryable EIO lvremove would produce.
    if (rawstd_uuid_is_nil(&version_id)) {
        rawstd_error("lvm: snapshot %s does not exist\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    co_await _check_version_origin(id, offset, version_id);

    rawstd_info("lvm: removing snapshot %s\n", path.c_str());

    std::vector<std::string> argv = {
        "lvremove", "--config", lvm_config, "-f", path
    };
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "lvm: failed to remove snapshot %s: %s\n", path.c_str(), e.what()
        );
        throw;
    }
}

} // namespace lvm
} // namespace rawstor
