#include "zfs_backend.hpp"

#include "opts.h"
#include "subprocess.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>
#include <rawstd/uuid.h>

#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <sstream>
#include <string>

#include <fcntl.h>

namespace {

const char* const rawstor_property = "rawstor:meta";
// The mark of a registered version, set on its snapshot only: the size of the
// object the version is of.
const char* const registered_property = "rawstor:registered";

std::string parse_parent_dataset(const rawstd::URI& location) {
    if (location.scheme() != "zfs") {
        rawstd_error("Unexpected URI scheme: %s\n", location.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (location.host().empty()) {
        rawstd_error("Pool name is empty in URI: %s\n", location.str().c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    // location.host() is the pool (a URI host can't itself contain '/');
    // any nested dataset comes back as location.path(), e.g.
    // zfs://tank/rawstor -> host "tank", path "/rawstor".
    return location.host() + location.path().str();
}

} // namespace

namespace rawstor {
namespace zfs {

Backend::Backend(Private p, rawio::Queue& queue, const rawstd::URI& location) :
    rawstor::blk::Backend(p, queue, location),
    _parent_dataset(parse_parent_dataset(location)) {
}

std::string Backend::_dataset(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) const {
    RawstdUUIDString uuid_str;
    rawstd_uuid_to_string(&id, &uuid_str);

    // Hex, not decimal -- see parse_target_path()'s own doc comment
    // (target.cpp) for why every physical, offset-carrying name in this
    // codebase agrees on one base.
    std::ostringstream oss;
    oss << _parent_dataset << "/" << uuid_str << ":" << std::hex << offset;
    if (!rawstd_uuid_is_nil(&version_id)) {
        RawstdUUIDString version_str;
        rawstd_uuid_to_string(&version_id, &version_str);
        oss << "@s" << version_str;
    }
    return oss.str();
}

std::string Backend::_device_path(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) const {
    return "/dev/zvol/" + _dataset(id, offset, version_id);
}

rawstd::Task<void> Backend::_wait_for_blockdev(
    const std::string& path, bool want_present, int timeout_ms
) {
    const int interval_ms = 50;

    for (int elapsed = 0; elapsed < timeout_ms; elapsed += interval_ms) {
        struct stat st;
        bool is_blockdev = false;
        try {
            co_await _queue.stat(path.c_str(), &st);
            is_blockdev = S_ISBLK(st.st_mode);
        } catch (const std::system_error&) {
            // Not there -- ENOENT is the expected case, both while
            // waiting for it to appear and once it's finally gone.
        }
        if (is_blockdev == want_present) {
            co_return;
        }
        co_await _queue.timeout(static_cast<unsigned int>(interval_ms) * 1000);
    }

    rawstd_error(
        "Timed out waiting for device %s to %s\n", path.c_str(),
        want_present ? "appear" : "disappear"
    );
    RAWSTD_THROW_SYSTEM_ERROR(ETIMEDOUT);
}

rawstd::Task<int>
Backend::_open_object(const RawstdUUID& id, uint64_t offset, int flags) {
    std::string path = _device_path(id, offset);

    // No O_NONBLOCK: opening a ZFS zvol with it caused cache-miss reads to
    // return -EAGAIN, which io_uring could not properly handle for
    // buffered block device I/O, resulting in -EPROTO propagated to the
    // caller -- io_uring handles blocking operations internally via its
    // io_wq worker threads and does not need the fd to be non-blocking.
    // O_CLOEXEC so this fd doesn't leak into the zfs create/destroy
    // children forked by create()/remove() below.
    int fd = co_await _queue.open(
        path.c_str(),
        ((flags & RAWSTOR_READONLY) != 0 ? O_RDONLY : O_RDWR) | O_CLOEXEC, 0
    );
    co_return fd;
}

rawstd::Task<int> Backend::_open_version(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    std::string path = _device_path(id, offset, version_id);

    // O_RDONLY, not O_RDWR: a version device is read-only at the device
    // level too (docs/mds.md, "Versions"), so a write against one fails
    // as soon as the fd itself is wrong, before ever reaching pwrite().
    // See _open_object() above for O_NONBLOCK/O_CLOEXEC's own reasoning,
    // unchanged here.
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
    // Filtered by a non-nil `id` (Backend::list_chunks()'s own doc
    // comment): every other uuid's own zvols are skipped while grouping,
    // and `token` plays no part. A non-nil `version_id` lists that
    // version's own snapshot datasets ("<zvol>@s<version_id>") instead of
    // the live zvols.
    bool filtered = !rawstd_uuid_is_nil(&id);
    bool version = !rawstd_uuid_is_nil(&version_id);
    if (version && !filtered) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::string version_suffix;
    if (version) {
        RawstdUUIDString version_str;
        rawstd_uuid_to_string(&version_id, &version_str);
        version_suffix = std::string("s") + version_str;
    }
    RawstdUUID input_token = filtered ? RawstdUUID{} : token;
    chunks.clear();

    // Grouped by id as they're read: every ":<offset>" zvol sharing one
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
        "zfs",
        "list",
        "-H",
        "-o",
        "name",
        "-t",
        version ? "snapshot" : "volume",
        "-r",
        _parent_dataset
    };
    std::string output;
    try {
        output =
            co_await rawstor::run_command_capture(_queue, std::move(list_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to list volumes under %s: %s\n",
            _parent_dataset.c_str(), e.what()
        );
        throw;
    }

    std::string prefix = _parent_dataset + "/";

    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.compare(0, prefix.size(), prefix) != 0) {
            continue;
        }
        std::string name = line.substr(prefix.size());
        if (name.find('/') != std::string::npos) {
            continue; // Not a direct child of the parent dataset.
        }
        size_t at = name.find('@');
        if (version) {
            if (at == std::string::npos ||
                name.compare(at + 1, std::string::npos, version_suffix) != 0) {
                continue;
            }
            name.resize(at);
        } else if (at != std::string::npos) {
            continue;
        }

        // A UUID's own string form is always exactly 36 characters
        // (RawstdUUIDString) -- a fixed prefix, since the UUID itself
        // already embeds dashes (8-4-4-4-12), unlike this backend's own
        // ":<offset>" suffix. The suffix is mandatory: _dataset() always
        // writes it, so a bare-UUID dataset is not one this backend could
        // open.
        if (name.size() <= 37 || name[36] != ':') {
            continue;
        }
        std::string uuid_part = name.substr(0, 36);
        // Anything left over after the hex digits is rejected instead of
        // silently truncated to whatever prefix strtoull() did parse.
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

rawstd::Task<void> Backend::create(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& sp, RawstorMemberRole member_role,
    const RawstdUUID& owner
) {
    // zfs-create(8) rejects volume sizes that are not a multiple of
    // volblocksize (16 KiB by default, 8 KiB on older OpenZFS), so round
    // the requested size up front.
    const uint64_t volblocksize = 16384;

    if (member_role != RAWSTOR_MEMBER_WITNESS &&
        (sp.size == 0 || sp.size > UINT64_MAX - (volblocksize - 1))) {
        rawstd_error("zfs: invalid object size: %" PRIu64 "\n", sp.size);
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    uint64_t size =
        member_role == RAWSTOR_MEMBER_WITNESS
            ? volblocksize
            : (sp.size + volblocksize - 1) / volblocksize * volblocksize;
    if (member_role != RAWSTOR_MEMBER_WITNESS && size != sp.size) {
        rawstd_info(
            "zfs: rounding volume size up from %" PRIu64 " to %" PRIu64
            " bytes\n",
            sp.size, size
        );
    }

    std::string device_path = _device_path(id, offset);

    // create() must behave like open(O_EXCL): retrying it against an id
    // a previous, unacknowledged attempt already fully created needs to
    // fail fast with EEXIST -- already classified as permanent, never
    // retried, by Slot::_with_retry()'s is_permanent_backend_error(),
    // and the same convention file::Backend's own O_EXCL create() already
    // follows -- instead of "zfs create" rejecting an already-existing
    // dataset with a generic, retried-pointlessly EIO.
    if (co_await _exists(device_path)) {
        rawstd_error("zfs: zvol %s already exists\n", device_path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }

    std::string dataset = _dataset(id, offset);

    char size_buf[32];
    snprintf(size_buf, sizeof(size_buf), "%" PRIu64, size);

    // A fresh copy starts with sync_id 0: it has never been part of an
    // established sync set (docs/mirroring.md). Setting the property in
    // the same command as creation means there is never a window where
    // the zvol exists without one.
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
    std::string prop = std::string(rawstor_property) + "=" +
                       meta_encode(state, config, promised, accepted, identity);

    rawstd_info(
        "zfs: creating zvol %s, size %s bytes\n", dataset.c_str(), size_buf
    );

    // GCC 13 ICEs (build_special_member_call) when a std::vector<std::string>
    // argument is brace-initialized directly at the call site of a nested
    // coroutine that's co_await-ed from within another coroutine -- naming
    // the vector first works around it.
    std::vector<std::string> argv = {"zfs", "create", "-V",   size_buf,
                                     "-o",  prop,     dataset};
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
        co_await _wait_for_blockdev(
            _device_path(id, offset), /*want_present=*/true
        );
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to create zvol %s: %s\n", dataset.c_str(), e.what()
        );
        throw;
    }

    co_return;
}

rawstd::Task<void>
Backend::remove(const RawstdUUID&, const RawstdUUID& id, uint64_t offset) {
    // Matches file::Backend::remove()'s own convention: a nonexistent
    // zvol is ENOENT specifically (permanent -- never retried by
    // Slot::_with_retry()'s is_permanent_backend_error()), not the
    // generic, retryable EIO "zfs destroy" itself would produce for the
    // same case.
    std::string device_path = _device_path(id, offset);
    if (!co_await _exists(device_path)) {
        rawstd_error("zfs: zvol %s does not exist\n", device_path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    std::string dataset = _dataset(id, offset);

    rawstd_info("zfs: destroying zvol %s\n", dataset.c_str());

    // -r: a zvol that has snapshots can't be destroyed without also
    // destroying them, and removing an object removes every version of it.
    std::vector<std::string> argv = {"zfs", "destroy", "-r", dataset};
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
        co_await _wait_for_blockdev(
            _device_path(id, offset), /*want_present=*/false
        );
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to destroy zvol %s: %s\n", dataset.c_str(), e.what()
        );
        throw;
    }

    co_return;
}

rawstd::Task<RawstorLocationInfo> Backend::info() {
    // See list()'s own comment on this GCC 13 ICE workaround.
    std::vector<std::string> info_argv = {
        "zfs", "list", "-H", "-p", "-o", "used,available", _parent_dataset
    };
    std::string output;
    try {
        output =
            co_await rawstor::run_command_capture(_queue, std::move(info_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to query dataset %s: %s\n", _parent_dataset.c_str(),
            e.what()
        );
        throw;
    }

    uint64_t used = 0;
    uint64_t available = 0;
    if (sscanf(output.c_str(), " %" SCNu64 " %" SCNu64, &used, &available) !=
        2) {
        rawstd_error(
            "zfs: unexpected zfs-list output for %s\n", _parent_dataset.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    RawstorLocationInfo ret{
        .used = used,
        .total = used + available,
    };

    co_return ret;
}

rawstd::Task<bool> Backend::_dataset_missing(const std::string& dataset) {
    // Depth 2 reaches the zvols under the parent and their snapshots.
    std::vector<std::string> argv = {
        "zfs", "list", "-H",           "-o", "name", "-t", "volume,snapshot",
        "-d",  "2",    _parent_dataset
    };
    std::string output;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to list %s: %s\n", _parent_dataset.c_str(), e.what()
        );
        co_return false;
    }

    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line == dataset) {
            co_return false;
        }
    }
    co_return true;
}

// Shared by meta()/_write_meta() below.
rawstd::Task<std::string> Backend::_read_property(const std::string& dataset) {
    std::vector<std::string> argv = {"zfs",  "get",   "-H",
                                     "-o",   "value", rawstor_property,
                                     dataset};
    std::string output;
    std::exception_ptr eptr;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to read mirror state of %s: %s\n", dataset.c_str(),
            e.what()
        );
        eptr = std::current_exception();
    }
    // No co_await inside a catch block, hence the check here.
    if (eptr) {
        if (co_await _dataset_missing(dataset)) {
            rawstd_error("zfs: %s does not exist\n", dataset.c_str());
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        std::rethrow_exception(eptr);
    }

    while (!output.empty() &&
           (output.back() == '\n' || output.back() == '\r')) {
        output.pop_back();
    }
    co_return output;
}

rawstd::Task<std::vector<RawstorObjectMeta>> Backend::meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    // A version's own dataset (`<zvol>@s<version_id>`) answers the same
    // property query, and its device the same size query, as the live
    // zvol's.
    std::string dataset = _dataset(id, offset, version_id);

    std::string output = co_await _read_property(dataset);

    // "-" (or an empty value) means the property was never set: a zvol
    // created before this feature, or by something else. Must not be
    // trusted as CLEAN -- the caller treats any error here as "member
    // stale, needs a resync" (docs/mirroring.md, case F10).
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    Backend::ChunkIdentity identity;
    try {
        meta_decode(output, &state, &config, &promised, &accepted, &identity);
    } catch (const std::system_error&) {
        rawstd_error("zfs: no recorded mirror state on %s\n", dataset.c_str());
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
        std::vector<std::string> argv = {"zfs",  "get",   "-H",
                                         "-o",   "value", registered_property,
                                         dataset};
        std::string value =
            co_await rawstor::run_command_capture(_queue, std::move(argv));
        // "-" for a property that is not set, which reads as 0.
        ret.version_size = strtoull(value.c_str(), nullptr, 10);
    }

    co_return std::vector<RawstorObjectMeta>{ret};
}

// Every snapshot dataset of this chunk's own zvol that this backend
// itself took ("<zvol>@s<version_id>", _dataset()'s naming); any other
// snapshot of it (e.g. one taken by hand) is skipped.
rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID& id, uint64_t offset) {
    // Same ENOENT convention as remove(): a nonexistent zvol is permanent,
    // not the retryable EIO "zfs list" itself would produce.
    std::string device_path = _device_path(id, offset);
    if (!co_await _exists(device_path)) {
        rawstd_error("zfs: zvol %s does not exist\n", device_path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    std::string dataset = _dataset(id, offset);

    // GCC 13 ICEs when a std::vector<std::string> argument is
    // brace-initialized directly at the call site of a nested coroutine
    // that's co_await-ed from within another coroutine -- naming the vector
    // first works around it (see list_chunks()'s own comment).
    std::vector<std::string> argv = {"zfs", "list",     "-H", "-o", "name",
                                     "-t",  "snapshot", "-d", "1",  dataset};
    std::string output;
    try {
        output = co_await rawstor::run_command_capture(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to list snapshots of %s: %s\n", dataset.c_str(),
            e.what()
        );
        throw;
    }

    std::string prefix = dataset + "@s";
    std::vector<RawstdUUID> ret;
    std::istringstream iss(output);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.compare(0, prefix.size(), prefix) != 0) {
            continue;
        }
        RawstdUUID version_id;
        if (rawstd_uuid_from_string(&version_id, line.c_str() + prefix.size()) <
            0) {
            continue;
        }
        ret.push_back(version_id);
    }
    co_return ret;
}

rawstd::Task<void> Backend::_write_meta(
    const RawstdUUID& id, uint64_t offset, RawstorObjectSyncStateValue state,
    const RawstorObjectConfig& config, const RawstorObjectBallot& promised,
    const RawstorObjectBallot& accepted, const RawstdUUID* owner
) {
    std::string dataset = _dataset(id, offset);

    // Preserve the declared logical size and placement identity.
    // Missing or unreadable metadata is rejected instead of zeroing it.
    Backend::ChunkIdentity identity;
    std::string old_output = co_await _read_property(dataset);
    RawstorObjectSyncStateValue old_record_state{};
    RawstorObjectConfig old_record_config{};
    RawstorObjectBallot old_record_promised{};
    RawstorObjectBallot old_record_accepted{};
    meta_decode(
        old_output, &old_record_state, &old_record_config, &old_record_promised,
        &old_record_accepted, &identity
    );

    if (owner != nullptr) {
        identity.account = *owner;
    }
    std::string prop = std::string(rawstor_property) + "=" +
                       meta_encode(state, config, promised, accepted, identity);

    std::vector<std::string> argv = {"zfs", "set", prop, dataset};
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to set mirror state on %s: %s\n", dataset.c_str(),
            e.what()
        );
        throw;
    }

    co_return;
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&version_id)) {
        /* nil is the live version, never a created one. */
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    std::string dataset = _dataset(id, offset);
    std::string snapshot = _dataset(id, offset, version_id);

    rawstd_info("zfs: creating snapshot %s\n", snapshot.c_str());

    // The version read path opens /dev/zvol/.../<uuid>@s<id>, which
    // exists only with snapdev=visible on the origin. Set it with every
    // version, so every one that exists is also openable -- one
    // mechanism, old zvols included, rather than a per-version property.
    // It goes first and is idempotent, so "zfs snapshot" is the only step
    // that can leave state behind: a retry after a failure of either step
    // never trips over an already-existing snapshot.
    //
    // GCC 13 ICEs (build_special_member_call) when a std::vector<std::
    // string> argument is brace-initialized directly at the call site of
    // a nested coroutine that's co_await-ed from within another coroutine
    // -- naming the vector first works around it (see Backend::create()'s
    // own comment on this file).
    std::vector<std::string> property_argv = {
        "zfs", "set", "snapdev=visible", dataset
    };
    try {
        co_await rawstor::run_command(_queue, std::move(property_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to set snapdev=visible on %s: %s\n", dataset.c_str(),
            e.what()
        );
        throw;
    }

    // Same O_EXCL convention as create(): a version a previous,
    // unacknowledged attempt already took is EEXIST (permanent, and what
    // a retried object version counts as already taken), not the
    // generic, pointlessly retried error "zfs snapshot" would give.
    if (co_await _exists(_device_path(id, offset, version_id))) {
        rawstd_error("zfs: snapshot %s already exists\n", snapshot.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
    }

    std::vector<std::string> snapshot_argv = {"zfs", "snapshot", snapshot};
    try {
        co_await rawstor::run_command(_queue, std::move(snapshot_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to create snapshot %s: %s\n", snapshot.c_str(),
            e.what()
        );
        throw;
    }
}

rawstd::Task<void> Backend::mark_version(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id,
    uint64_t size
) {
    if (rawstd_uuid_is_nil(&version_id) || size == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    std::string snapshot = _dataset(id, offset, version_id);
    if (!co_await _exists(_device_path(id, offset, version_id))) {
        rawstd_error("zfs: snapshot %s does not exist\n", snapshot.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    std::string prop =
        std::string(registered_property) + "=" + std::to_string(size);
    std::vector<std::string> argv = {"zfs", "set", prop, snapshot};
    try {
        co_await rawstor::run_command(_queue, std::move(argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to mark %s: %s\n", snapshot.c_str(), e.what()
        );
        throw;
    }
}

rawstd::Task<void> Backend::remove_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    std::string snapshot = _dataset(id, offset, version_id);

    // Same ENOENT convention as remove(): a nonexistent version is
    // permanent, not the retryable EIO "zfs destroy" would produce.
    std::vector<std::string> probe_argv = {"zfs",  "list",     "-H",
                                           "-t",   "snapshot", "-o",
                                           "name", snapshot};
    try {
        co_await rawstor::run_command(_queue, std::move(probe_argv));
    } catch (const std::system_error&) {
        rawstd_error("zfs: snapshot %s does not exist\n", snapshot.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }

    rawstd_info("zfs: destroying snapshot %s\n", snapshot.c_str());

    std::vector<std::string> destroy_argv = {"zfs", "destroy", snapshot};
    try {
        co_await rawstor::run_command(_queue, std::move(destroy_argv));
    } catch (const std::system_error& e) {
        rawstd_error(
            "zfs: failed to destroy snapshot %s: %s\n", snapshot.c_str(),
            e.what()
        );
        throw;
    }
}

} // namespace zfs
} // namespace rawstor
