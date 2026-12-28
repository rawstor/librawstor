#include "blk_backend.hpp"

#include "opts.h"

#include <rawio/awaitable.hpp>

#include <rawstd/gcc.h>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>
#include <rawstd/uuid.h>

#include <unistd.h>

#include <algorithm>
#include <stdexcept>
#include <vector>

#include <cerrno>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(RAWSTD_ON_LINUX)
#include <linux/falloc.h>
#endif

namespace {

std::string trim(const std::string& s) {
    size_t begin = s.find_first_not_of(" \t\r\n");
    if (begin == std::string::npos) {
        return "";
    }
    size_t end = s.find_last_not_of(" \t\r\n");
    return s.substr(begin, end - begin + 1);
}

void uuid_text(const uint8_t bytes[16], RawstdUUIDString& out) {
    RawstdUUID id;
    memcpy(id.bytes, bytes, sizeof(id.bytes));
    rawstd_uuid_to_string(&id, &out);
}

bool uuid_parse(const char* text, uint8_t bytes[16]) {
    RawstdUUID id;
    if (rawstd_uuid_from_string(&id, text) < 0) {
        return false;
    }
    memcpy(bytes, id.bytes, sizeof(id.bytes));
    return true;
}

// The record carries the user data as a trailing field, only when it is set:
// a record without it holds none.
const char* const user_data_field = ":user_data=";

bool user_data_is_zero(const RawstorObjectConfig& config) noexcept {
    for (uint8_t byte : config.user_data) {
        if (byte != 0) {
            return false;
        }
    }
    return true;
}

// Base64 (RFC 4648), whose alphabet and padding an LVM tag and a ZFS property
// both take; hex would not fit META_MAX_SIZE.
const char base64_digits[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const uint8_t* data, size_t size) {
    std::string ret;
    ret.reserve((size + 2) / 3 * 4);
    for (size_t i = 0; i < size; i += 3) {
        const size_t n = std::min<size_t>(size - i, 3);
        uint32_t group = 0;
        for (size_t j = 0; j < 3; ++j) {
            group = group << 8 | (j < n ? data[i + j] : 0);
        }
        for (size_t j = 0; j < 4; ++j) {
            ret += j <= n ? base64_digits[group >> (18 - 6 * j) & 0x3f] : '=';
        }
    }
    return ret;
}

// Fills `data` with the `size` bytes `text` encodes; false unless `text` is
// exactly their encoding.
bool base64_decode(const std::string& text, uint8_t* data, size_t size) {
    if (text.size() != (size + 2) / 3 * 4) {
        return false;
    }
    uint32_t bits = 0;
    unsigned int count = 0;
    size_t filled = 0;
    for (char c : text) {
        const char* digit = c == '\0' ? nullptr : strchr(base64_digits, c);
        if (digit == nullptr) {
            break;
        }
        bits = bits << 6 | static_cast<uint32_t>(digit - base64_digits);
        count += 6;
        if (count >= 8 && filled < size) {
            count -= 8;
            data[filled++] = static_cast<uint8_t>(bits >> count);
        }
    }
    // Rejects what the loop let through: padding and stray low bits.
    return filled == size && base64_encode(data, size) == text;
}

#if defined(RAWSTD_ON_LINUX)
// Either errno a fallocate() mode can fail with when the underlying
// filesystem/backing store just doesn't implement it -- distinct from a
// real failure (e.g. EIO, EINVAL for an out-of-range request), which
// callers below still propagate. ENOSYS is what rawio::libc::Queue's own
// fallocate() (librawio/src/libc_queue.cpp) reports on macOS, which has no
// equivalent syscall at all; EOPNOTSUPP is what Linux itself reports for a
// mode a given filesystem doesn't support.
bool fallocate_not_supported(int error) noexcept {
    return error == EOPNOTSUPP || error == ENOSYS;
}
#endif

} // namespace

namespace rawstor {
namespace blk {

Backend::Backend(Private p, rawio::Queue& queue, const rawstd::URI& location) :
    rawstor::Backend(p, queue, location),
    _writes_in_flight(0),
    _next_ticket(0),
    _pending_writes_bytes(0) {
}

rawstd::Task<void> Backend::leave() {
    co_return;
}

rawstd::Task<void> Backend::_throttle_acquire(size_t size) {
    unsigned int limit = rawstor_opts_write_throttle_limit();

    if (_writes_in_flight >= limit) {
        // Recv/whatever else feeds writes into this Backend keeps running
        // regardless of this suspension, so nothing else caps how much an
        // already-throttled caller could pile up waiting -- reject
        // outright once queuing this one would push the backlog over the
        // cap, rather than let it grow without bound while storage
        // catches up.
        if (_pending_writes_bytes + size >
            rawstor_opts_write_backlog_capacity()) {
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }

        _pending_writes_bytes += size;
        unsigned int ticket = _next_ticket++;
        co_await _release_barrier.at_least(ticket - limit + 1);
        _pending_writes_bytes -= size;
    } else {
        ++_next_ticket;
    }

    ++_writes_in_flight;
}

void Backend::_throttle_release() noexcept {
    --_writes_in_flight;
    _release_barrier.advance();
}

rawstd::Task<void> Backend::_connect() {
    // The fd is opened lazily, by _open_object()/_open_version(), once
    // set_object()/set_version() knows which object id to open --
    // nothing to do upfront.
    co_return;
}

rawstd::Task<int>
Backend::_open_version(const RawstdUUID&, uint64_t, const RawstdUUID&) {
    RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
}

rawstd::Task<void>
Backend::_zero_fill(int target_fd, uint64_t offset, size_t size, bool unmap) {
#if defined(RAWSTD_ON_LINUX)
    // FALLOC_FL_PUNCH_HOLE additionally deallocates the range (what
    // `unmap` asks for) while still guaranteeing zero readback, same as
    // FALLOC_FL_ZERO_RANGE alone -- see fallocate(2).
    int mode = unmap ? (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)
                     : FALLOC_FL_ZERO_RANGE;
    try {
        co_await _queue.fallocate(
            target_fd, mode, static_cast<off_t>(offset),
            static_cast<off_t>(size)
        );
        co_return;
    } catch (const std::system_error& e) {
        if (!fallocate_not_supported(e.code().value())) {
            throw;
        }
        // Falls through to the portable zero-fill path below.
        rawstd_warning(
            "fd %d: fallocate() zero-range not supported by this backing "
            "store -- falling back to an explicit zero-fill write loop "
            "(size = %zu, much slower)\n",
            target_fd, size
        );
    }
#else
    (void)unmap;
#endif

    static constexpr size_t chunk_size = 1u << 20; // 1MB
    std::vector<unsigned char> zeros(std::min(size, chunk_size), 0);
    size_t remaining = size;
    off_t at = static_cast<off_t>(offset);
    while (remaining > 0) {
        size_t chunk = std::min(remaining, zeros.size());
        size_t written =
            co_await _queue.pwrite(target_fd, zeros.data(), chunk, at, false);
        if (written == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        remaining -= written;
        at += static_cast<off_t>(written);
    }
}

rawstd::Task<bool> Backend::_exists(const std::string& path) {
    struct stat st;
    try {
        co_await _queue.stat(path.c_str(), &st);
    } catch (const std::system_error& e) {
        if (e.code().value() == ENOENT) {
            co_return false;
        }
        throw;
    }
    co_return true;
}

rawstd::Task<void> Backend::close() {
    int f = fd();
    if (f == -1) {
        co_return;
    }
    set_fd(-1);
    co_await _queue.close(f);
}

rawstd::Task<void> Backend::set_object(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset, int flags
) {
    if (fd() != -1) {
        throw std::runtime_error("Object already set");
    }
    co_await _bind_object(id, offset, flags, RawstdUUID{});
}

rawstd::Task<void> Backend::set_state(
    const RawstdUUID& id, uint64_t offset, RawstorObjectSyncStateValue expected,
    RawstorObjectSyncStateValue state
) {
    RawstorObjectMeta meta =
        (co_await this->meta(id, offset, RawstdUUID{})).front();
    if (meta.state == expected) {
        meta.state = state;
        co_await _write_meta(
            id, offset, meta.state, meta.config, meta.promised, meta.accepted
        );
    }
}

rawstd::Task<void> Backend::set_owner(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& owner
) {
    RawstorObjectMeta meta =
        (co_await this->meta(id, offset, RawstdUUID{})).front();
    co_await _write_meta(
        id, offset, meta.state, meta.config, meta.promised, meta.accepted,
        &owner
    );
}

rawstd::Task<bool> Backend::sync_prepare(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot&,
    bool proposed, RawstorObjectMeta& meta
) {
    if (proposed) {
        co_await _write_meta(
            id, offset, meta.state, meta.config, meta.promised, meta.accepted
        );
    }
    co_return proposed;
}

rawstd::Task<bool> Backend::sync_accept(
    const RawstdUUID& id, uint64_t offset, uint8_t, const RawstorObjectBallot&,
    const RawstorObjectBallot&, const RawstorObjectConfig&, bool proposed,
    RawstorObjectMeta& meta
) {
    if (proposed) {
        co_await _write_meta(
            id, offset, meta.state, meta.config, meta.promised, meta.accepted
        );
    }
    co_return proposed;
}

rawstd::Task<void> Backend::set_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    co_await _bind_object(id, offset, RAWSTOR_READONLY, version_id);
}

rawstd::Task<void> Backend::_bind_object(
    const RawstdUUID& id, uint64_t offset, int flags,
    const RawstdUUID& version_id
) {
    if (fd() != -1) {
        throw std::runtime_error("Object already set");
    }
    auto records = co_await meta(id, offset, version_id);
    if (records.size() != 1) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    const auto& record = records.front();
    if (record.member_role == RAWSTOR_MEMBER_WITNESS) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    int opened = rawstd_uuid_is_nil(&version_id)
                     ? co_await _open_object(id, offset, flags)
                     : co_await _open_version(id, offset, version_id);
    set_fd(opened);
}

rawstd::Task<void> Backend::_page_owned(
    const RawstdUUID& id, const std::optional<RawstdUUID>& account,
    std::vector<ChunkGroup> found, unsigned int limit,
    std::vector<ChunkGroup>& chunks, RawstdUUID& token
) {
    if (limit == 0) {
        limit = rawstor_opts_list_limit();
    } else {
        limit = std::min(limit, rawstor_opts_list_limit());
    }

    chunks.clear();
    RawstdUUID next{};
    for (size_t i = 0; i < found.size(); ++i) {
        if (chunks.size() == limit) {
            next = chunks.back().id;
            break;
        }
        ChunkGroup& group = found[i];
        if (!rawstd_uuid_is_nil(&id)) {
            chunks.push_back(std::move(group));
            continue;
        }
        std::vector<RawstorObjectMeta> metas;
        try {
            metas = co_await meta(
                group.id, group.offsets.empty() ? 0 : group.offsets.front()
            );
        } catch (const std::system_error& e) {
            // Removed since it was listed.
            if (e.code().value() == ENOENT) {
                continue;
            }
            throw;
        }
        if (metas.empty()) {
            continue;
        }
        memcpy(
            group.account.bytes, metas.front().account_id,
            sizeof(group.account.bytes)
        );
        if (!account || rawstd_uuid_cmp(&group.account, &*account) == 0) {
            chunks.push_back(std::move(group));
        }
    }
    token = next;
}

std::string Backend::meta_encode(
    RawstorObjectSyncStateValue state, const RawstorObjectConfig& config,
    const RawstorObjectBallot& promised, const RawstorObjectBallot& accepted,
    const ChunkIdentity& identity
) {
    const RawstorObjectConfig& c = config;
    RawstdUUIDString account_text;
    rawstd_uuid_to_string(&identity.account, &account_text);

    if (!rawstor_object_membership_valid(&c)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    RawstdUUIDString revision_text;
    RawstdUUIDString plan_text;
    RawstdUUIDString source_text;
    RawstdUUIDString target_text;
    uuid_text(c.revision, revision_text);
    uuid_text(c.plan_id, plan_text);
    uuid_text(c.source.revision, source_text);
    uuid_text(c.target.revision, target_text);

    char buf[META_MAX_SIZE];
    int n = snprintf(
        buf, sizeof(buf),
        "version=%u:state=%u:epoch=%" PRIx64 ":h0=%" PRIx64 ":h1=%" PRIx64
        ":h2=%" PRIx64 ":h3=%" PRIx64 ":h4=%" PRIx64 ":resync_owner=%" PRIx64
        ":promised=%" PRIx64 ".%" PRIx64 ":accepted=%" PRIx64 ".%" PRIx64
        ":role=%u:member_role=%u:width=%u:chunk_size=%" PRIx64 ":size=%" PRIx64
        ":failure_domain=%u:stripe_width=%" PRIx64
        ":account=%s:revision=%s:phase=%u:plan_id=%s:plan_gen=%" PRIx64
        ":source=%s.%x.%x.%x:target=%s.%x.%x.%x",
        META_FORMAT_VERSION, (unsigned int)state, c.epoch, c.sync_history[0],
        c.sync_history[1], c.sync_history[2], c.sync_history[3],
        c.sync_history[4], c.resync_owner, promised.counter, promised.proposer,
        accepted.counter, accepted.proposer, (unsigned int)c.role,
        (unsigned int)identity.member_role, (unsigned int)identity.width,
        identity.chunk_size, identity.size,
        (unsigned int)identity.failure_domain, identity.stripe_width,
        account_text, revision_text, (unsigned int)c.phase, plan_text,
        c.plan_gen, source_text, (unsigned int)c.source.data,
        (unsigned int)c.source.witnesses, (unsigned int)c.source.member,
        target_text, (unsigned int)c.target.data,
        (unsigned int)c.target.witnesses, (unsigned int)c.target.member
    );
    if (n < 0 || static_cast<size_t>(n) >= sizeof(buf)) {
        RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
    }
    std::string ret(buf, static_cast<size_t>(n));
    if (identity.version_size != 0) {
        char field[sizeof(":version_size=") + 16];
        snprintf(
            field, sizeof(field), ":version_size=%" PRIx64,
            identity.version_size
        );
        ret += field;
    }
    if (!user_data_is_zero(c)) {
        ret += user_data_field;
        ret += base64_encode(c.user_data, sizeof(c.user_data));
    }
    if (ret.size() >= META_MAX_SIZE) {
        RAWSTD_THROW_SYSTEM_ERROR(EOVERFLOW);
    }
    return ret;
}

std::string Backend::meta_commit(const std::string& value, uint64_t size) {
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    ChunkIdentity identity{};
    meta_decode(value, &state, &config, &promised, &accepted, &identity);
    identity.version_size = size;
    return meta_encode(state, config, promised, accepted, identity);
}

void Backend::meta_decode(
    const std::string& value, RawstorObjectSyncStateValue* state,
    RawstorObjectConfig* config, RawstorObjectBallot* promised,
    RawstorObjectBallot* accepted, ChunkIdentity* identity
) {
    *state = RawstorObjectSyncStateValue{};
    *config = RawstorObjectConfig{};
    *promised = RawstorObjectBallot{};
    *accepted = RawstorObjectBallot{};
    *identity = ChunkIdentity{};
    RawstorObjectConfig& c = *config;
    unsigned int version = 0;
    unsigned int parsed_state = 0;
    unsigned int member_role = 0;
    unsigned int role = 0;
    unsigned int width = 0;
    unsigned int failure_domain = 0;
    char account_text[sizeof(RawstdUUIDString)] = {};
    int consumed = 0;

    std::string v = trim(value);
    int n = sscanf(
        v.c_str(),
        "version=%u:state=%u:epoch=%" SCNx64 ":h0=%" SCNx64 ":h1=%" SCNx64
        ":h2=%" SCNx64 ":h3=%" SCNx64 ":h4=%" SCNx64 ":resync_owner=%" SCNx64
        ":promised=%" SCNx64 ".%" SCNx64 ":accepted=%" SCNx64 ".%" SCNx64
        ":role=%u:member_role=%u:width=%u:chunk_size=%" SCNx64 ":size=%" SCNx64
        ":failure_domain=%u:stripe_width=%" SCNx64 ":account=%36[0-9a-fA-F-]%n",
        &version, &parsed_state, &c.epoch, &c.sync_history[0],
        &c.sync_history[1], &c.sync_history[2], &c.sync_history[3],
        &c.sync_history[4], &c.resync_owner, &(*promised).counter,
        &(*promised).proposer, &(*accepted).counter, &(*accepted).proposer,
        &role, &member_role, &width, &identity->chunk_size, &identity->size,
        &failure_domain, &identity->stripe_width, account_text, &consumed
    );
    if (n != 21 || role > RAWSTOR_OBJECT_MEMBER_HEALING ||
        rawstd_uuid_from_string(&identity->account, account_text) < 0 ||
        version != META_FORMAT_VERSION ||
        parsed_state > RAWSTOR_OBJECT_SYNC_STATE_LOST || width == 0 ||
        width > UINT8_MAX || failure_domain > UINT8_MAX ||
        (member_role != RAWSTOR_MEMBER_DATA &&
         member_role != RAWSTOR_MEMBER_WITNESS)) {
        RAWSTD_THROW_SYSTEM_ERROR(EILSEQ);
    }

    unsigned int phase = 0;
    unsigned int source[3] = {};
    unsigned int target[3] = {};
    char revision_text[sizeof(RawstdUUIDString)] = {};
    char plan_text[sizeof(RawstdUUIDString)] = {};
    char source_text[sizeof(RawstdUUIDString)] = {};
    char target_text[sizeof(RawstdUUIDString)] = {};
    int rest = 0;
    int m = sscanf(
        v.c_str() + consumed,
        ":revision=%36[0-9a-fA-F-]:phase=%u:plan_id=%36[0-9a-fA-F-]"
        ":plan_gen=%" SCNx64 ":source=%36[0-9a-fA-F-].%x.%x.%x"
        ":target=%36[0-9a-fA-F-].%x.%x.%x%n",
        revision_text, &phase, plan_text, &c.plan_gen, source_text, &source[0],
        &source[1], &source[2], target_text, &target[0], &target[1], &target[2],
        &rest
    );
    if (m == 12 && static_cast<size_t>(consumed + rest) != v.size()) {
        int tail = 0;
        if (sscanf(
                v.c_str() + consumed + rest, ":version_size=%" SCNx64 "%n",
                &identity->version_size, &tail
            ) == 1) {
            rest += tail;
        }
    }
    if (m != 12 || phase > RAWSTOR_OBJECT_PHASE_JOINT ||
        !uuid_parse(revision_text, c.revision) ||
        !uuid_parse(plan_text, c.plan_id) ||
        !uuid_parse(source_text, c.source.revision) ||
        !uuid_parse(target_text, c.target.revision)) {
        RAWSTD_THROW_SYSTEM_ERROR(EILSEQ);
    }
    // What follows is nothing, or the user data: written only when set (after
    // a version_size, if there is one).
    if (static_cast<size_t>(consumed + rest) != v.size()) {
        const std::string tail = v.substr(consumed + rest);
        const size_t prefix = strlen(user_data_field);
        if (tail.compare(0, prefix, user_data_field) != 0 ||
            !base64_decode(
                tail.substr(prefix), c.user_data, sizeof(c.user_data)
            )) {
            RAWSTD_THROW_SYSTEM_ERROR(EILSEQ);
        }
    }

    for (unsigned int field :
         {source[0], source[1], source[2], target[0], target[1], target[2]}) {
        if (field > UINT8_MAX) {
            RAWSTD_THROW_SYSTEM_ERROR(EILSEQ);
        }
    }
    c.phase = static_cast<RawstorObjectMembershipPhase>(phase);
    c.source.data = static_cast<uint8_t>(source[0]);
    c.source.witnesses = static_cast<uint8_t>(source[1]);
    c.source.member = static_cast<uint8_t>(source[2]);
    c.target.data = static_cast<uint8_t>(target[0]);
    c.target.witnesses = static_cast<uint8_t>(target[1]);
    c.target.member = static_cast<uint8_t>(target[2]);

    *state = static_cast<RawstorObjectSyncStateValue>(parsed_state);
    identity->member_role = static_cast<RawstorMemberRole>(member_role);
    c.role = static_cast<RawstorObjectMemberRole>(role);
    identity->width = static_cast<uint8_t>(width);
    identity->failure_domain = static_cast<uint8_t>(failure_domain);

    if (!rawstor_object_membership_valid(&c)) {
        RAWSTD_THROW_SYSTEM_ERROR(EILSEQ);
    }
}

rawstd::Task<size_t>
Backend::pread(void* buf, size_t size, uint64_t offset, uint64_t) {
    rawstd_debug(
        "%s(): fd = %d, size = %zu, offset = %" PRIu64 "\n", __FUNCTION__, fd(),
        size, offset
    );

    size_t result =
        co_await _queue.pread(fd(), buf, size, static_cast<off_t>(offset));
    if (result != size) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return result;
}

rawstd::Task<size_t> Backend::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset, uint64_t
) {
    rawstd_debug(
        "%s(): fd = %d, size = %zu, offset = %" PRIu64 "\n", __FUNCTION__, fd(),
        size, offset
    );

    size_t result =
        co_await _queue.preadv(fd(), iov, niov, static_cast<off_t>(offset));
    if (result != size) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    co_return result;
}

rawstd::Task<size_t> Backend::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t
) {

    rawstd_debug(
        "%s(): fd = %d, size = %zu, offset = %" PRIu64 ", sync = %d\n",
        __FUNCTION__, fd(), size, offset, sync
    );

    co_await _throttle_acquire(size);
    size_t result;
    try {
        result = co_await _queue.pwrite(
            fd(), buf, size, static_cast<off_t>(offset), sync
        );
    } catch (...) {
        _throttle_release();
        throw;
    }
    _throttle_release();

    co_return result;
}

rawstd::Task<size_t> Backend::resync_pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t epoch
) {
    co_return co_await pwrite(buf, size, offset, sync, epoch);
}

rawstd::Task<size_t> Backend::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset,
    bool sync, uint64_t epoch
) {
    (void)epoch;
    rawstd_debug(
        "%s(): fd = %d, size = %zu, offset = %" PRIu64 ", sync = %d\n",
        __FUNCTION__, fd(), size, offset, sync
    );

    co_await _throttle_acquire(size);
    size_t result;
    try {
        result = co_await _queue.pwritev(
            fd(), iov, niov, static_cast<off_t>(offset), sync
        );
    } catch (...) {
        _throttle_release();
        throw;
    }
    _throttle_release();

    co_return result;
}

rawstd::Task<size_t> Backend::discard(size_t size, uint64_t offset, uint64_t) {

    rawstd_debug(
        "%s(): fd = %d, size = %zu, offset = %" PRIu64 "\n", __FUNCTION__, fd(),
        size, offset
    );

#if defined(RAWSTD_ON_LINUX)
    try {
        co_await _queue.fallocate(
            fd(), FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
            static_cast<off_t>(offset), static_cast<off_t>(size)
        );
    } catch (const std::system_error& e) {
        // discard() is purely advisory (see its own doc comment on
        // rawstor::Backend) -- a backing store that can't reclaim the
        // range just means nothing was reclaimed, not that the call
        // failed.
        if (!fallocate_not_supported(e.code().value())) {
            throw;
        }
    }
#endif

    co_return size;
}

rawstd::Task<size_t> Backend::write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t
) {

    rawstd_debug(
        "%s(): fd = %d, size = %zu, offset = %" PRIu64
        ", unmap = %d, sync = %d\n",
        __FUNCTION__, fd(), size, offset, unmap, sync
    );

    co_await _throttle_acquire(size);
    try {
        co_await _zero_fill(fd(), offset, size, unmap);

        // Neither fallocate() (metadata + any data it touches) nor the
        // zero-fill loop above (each individual pwrite() issued with
        // sync=false, since there's no point paying for a durable write
        // per chunk when one fsync() covers the whole range at the end)
        // has a per-call durability flag the way pwrite()'s own RWF_DSYNC
        // does -- a single fdatasync() after the fact is this function's
        // only way to honor `sync`.
        if (sync) {
            co_await _queue.fsync(fd(), /*datasync=*/true);
        }
    } catch (...) {
        _throttle_release();
        throw;
    }
    _throttle_release();

    co_return size;
}

rawstd::Task<size_t> Backend::resync_write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
) {
    co_return co_await write_zeroes(size, offset, unmap, sync, epoch);
}

rawstd::Task<void> Backend::flush(uint64_t) {

    rawstd_debug("%s(): fd = %d\n", __FUNCTION__, fd());

    co_await _queue.fsync(fd(), /*datasync=*/true);
}

} // namespace blk
} // namespace rawstor
