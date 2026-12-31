#include "raw_backend.hpp"

#include "3rdparty/nlohmann/json.hpp"
#include "blk_backend.hpp"
#include "opts.h"

#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include <rawstd/caspaxos.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>
#include <rawstd/uuid.h>

#include <rawthread/lock.hpp>
#include <rawthread/wake.hpp>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <coroutine>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <filesystem>
#include <map>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

namespace rawstor {
namespace raw {

namespace {

static constexpr uint64_t kDefaultFileBytes =
    64ULL << 20; // 64 MiB default for fresh regular file
static constexpr uint32_t kDefaultAuSize = 4096;

struct ChunkKey {
    RawstdUUID id;
    uint64_t offset;

    bool operator<(const ChunkKey& o) const noexcept {
        int c = rawstd_uuid_cmp(&id, &o.id);
        if (c != 0)
            return c < 0;
        return offset < o.offset;
    }
};

struct VersionEntry {
    RawstdUUID version_id;
    uint64_t snap_gen = 0;
    std::string meta_str;
    bool removing = false;
};

struct ChunkEntry {
    uint32_t obj_id = 0;
    uint64_t size = 0;
    std::string meta_str;
    RawstdUUID create_idem_key{};
    std::shared_ptr<rawthread::Wake> create_wake;
    // A retry can finish only the exact prepare or accept still pending.
    std::string pending_vote;
    std::vector<VersionEntry> versions;
};

std::string uuid_to_str(const RawstdUUID& u) {
    RawstdUUIDString s;
    rawstd_uuid_to_string(&u, &s);
    return std::string(s);
}

RawstdUUID str_to_uuid(const std::string& s) {
    RawstdUUID u{};
    if (rawstd_uuid_from_string(&u, s.c_str()) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return u;
}

} // namespace

struct StoreHandle {
    std::string path;
    bool registered = false;
    uint64_t boot_id = []() {
        static std::atomic<uint64_t> counter{1};
        uint64_t ts = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()
        );
        uint64_t id =
            (ts << 16) ^ counter.fetch_add(1, std::memory_order_relaxed);
        return id ? id : 1;
    }();
    std::unique_ptr<rawlog::RawDevice> dev;
    std::unique_ptr<rawlog::Store> store;

    // Snapshot operations may pump the IO queue. Serialize them with chunk
    // removal without holding catalog_mu across store calls or suspension.
    rawthread::Lock versions_lock;
    mutable std::mutex catalog_mu;
    uint32_t next_obj_id = 1;
    std::map<ChunkKey, ChunkEntry> chunks;
    std::map<ChunkKey, ChunkEntry> pending_creates;
    std::set<ChunkKey> pending_removes;
    std::unordered_map<uint32_t, uint32_t> ec_fenced_epoch;

    // Check before catalog lookups: an uncommitted removal can already
    // be absent from the in-memory catalog.
    void require_healthy() const {
        if (store->faulted())
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    rawstd::Task<void> load_catalog(rawio::Queue& q) {
        bool repaired = false;
        {
            std::lock_guard<std::mutex> clk(catalog_mu);
            chunks.clear();
            next_obj_id = 1;
            // Lifecycle records precede OBJ_META. Reconcile a recovered prefix
            // before publishing the handle, even if a previous repair was torn.
            std::vector<uint32_t> ids;
            if (!store->list_objects(ids))
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            for (uint32_t obj_id : ids) {
                if (obj_id >= next_obj_id)
                    next_obj_id = obj_id + 1;
                std::vector<uint8_t> blob;
                if (!store->get_object_meta(obj_id, blob))
                    RAWSTD_THROW_SYSTEM_ERROR(EIO);
                if (blob.empty()) {
                    if (store->try_delete_object(
                            obj_id, /*require_pristine=*/true
                        ) != rawlog::TryStatus::Ok)
                        RAWSTD_THROW_SYSTEM_ERROR(EIO);
                    repaired = true;
                    continue;
                }
                auto item = nlohmann::json::parse(blob.begin(), blob.end());
                ChunkKey key{
                    str_to_uuid(item["id"].get<std::string>()),
                    item["offset"].get<uint64_t>()
                };
                ChunkEntry ce;
                ce.obj_id = obj_id;
                ce.size = item["size"].get<uint64_t>();
                ce.meta_str = item["meta"].get<std::string>();
                if (item.contains("idem")) {
                    ce.create_idem_key =
                        str_to_uuid(item["idem"].get<std::string>());
                }
                auto alive = store->list_snapshots(obj_id);
                std::unordered_set<uint64_t> unlisted(
                    alive.begin(), alive.end()
                );
                if (item.contains("versions")) {
                    for (const auto& v : item["versions"]) {
                        VersionEntry ve;
                        ve.version_id =
                            str_to_uuid(v["version_id"].get<std::string>());
                        ve.snap_gen = v["snap_gen"].get<uint64_t>();
                        ve.meta_str = v["meta"].get<std::string>();
                        if (unlisted.erase(ve.snap_gen))
                            ce.versions.push_back(std::move(ve));
                    }
                    if (ce.versions.size() != item["versions"].size()) {
                        if (try_stage_chunk_meta_locked(key, ce) !=
                            rawlog::TryStatus::Ok)
                            RAWSTD_THROW_SYSTEM_ERROR(EIO);
                        repaired = true;
                    }
                }
                for (auto gen : unlisted) {
                    if (store->try_delete_snapshot(obj_id, gen) !=
                        rawlog::TryStatus::Ok)
                        RAWSTD_THROW_SYSTEM_ERROR(EIO);
                    repaired = true;
                }
                chunks.emplace(key, std::move(ce));
            }
        }
        if (repaired && !co_await store->flush(q))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        co_return;
    }

    // Serialize a chunk's ~200 B OBJ_META JSON blob.
    std::string
    encode_chunk_meta_locked(const ChunkKey& key, const ChunkEntry& ce) const {
        nlohmann::json item;
        item["id"] = uuid_to_str(key.id);
        item["offset"] = key.offset;
        item["size"] = ce.size;
        item["meta"] = ce.meta_str;
        if (!rawstd_uuid_is_nil(&ce.create_idem_key)) {
            item["idem"] = uuid_to_str(ce.create_idem_key);
        }
        if (!ce.versions.empty()) {
            nlohmann::json versions = nlohmann::json::array();
            for (const auto& ve : ce.versions) {
                if (ve.removing)
                    continue;
                nlohmann::json vj;
                vj["version_id"] = uuid_to_str(ve.version_id);
                vj["snap_gen"] = ve.snap_gen;
                vj["meta"] = ve.meta_str;
                versions.push_back(std::move(vj));
            }
            if (!versions.empty())
                item["versions"] = std::move(versions);
        }
        return item.dump();
    }

    // Non-blocking per-chunk metadata staging for event-loop callers.
    // Returns TryStatus::Busy if compaction is quiescing writers; caller must
    // release catalog_mu, wait via _wait_writable(), and retry.
    rawlog::TryStatus try_stage_chunk_meta_locked(
        const ChunkKey& key, const ChunkEntry& ce, uint64_t* sequence = nullptr
    ) {
        std::string s = encode_chunk_meta_locked(key, ce);
        return store->try_set_object_meta(
            ce.obj_id, s.data(), static_cast<uint32_t>(s.size()), sequence
        );
    }
};

namespace {

struct RawOpenOpts {
    uint64_t req_size = 0;
    uint32_t au_size = kDefaultAuSize;
    uint32_t seg_aus = 0;
    bool direct_io = true;
    bool format = false;
};

uint64_t parse_size_str(const std::string& val) {
    if (val.empty() || !std::isdigit(static_cast<unsigned char>(val[0])))
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    size_t idx = 0;
    uint64_t num = 0;
    try {
        num = std::stoull(val, &idx);
    } catch (...) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (idx < val.size()) {
        if (idx + 1 != val.size())
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        char suf = static_cast<char>(
            std::tolower(static_cast<unsigned char>(val[idx]))
        );
        unsigned int shift = 0;
        if (suf == 'k')
            shift = 10;
        else if (suf == 'm')
            shift = 20;
        else if (suf == 'g')
            shift = 30;
        else if (suf == 't')
            shift = 40;
        else
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        if (num > (UINT64_MAX >> shift))
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        num <<= shift;
    }
    return num;
}

RawOpenOpts parse_query_opts(const std::string& query) {
    RawOpenOpts opts;
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        std::string kv = (amp == std::string::npos)
                             ? query.substr(pos)
                             : query.substr(pos, amp - pos);
        size_t eq = kv.find('=');
        if (eq != std::string::npos) {
            std::string k = kv.substr(0, eq);
            std::string v = kv.substr(eq + 1);
            if (k == "size") {
                opts.req_size = parse_size_str(v);
            } else if (k == "au_size") {
                uint64_t au = parse_size_str(v);
                if (au < rawlog::block_align || (au & (au - 1)) != 0 ||
                    au > (1ULL << 20)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                opts.au_size = static_cast<uint32_t>(au);
            } else if (k == "seg_aus") {
                if (v.empty() ||
                    !std::isdigit(static_cast<unsigned char>(v[0])))
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                size_t idx = 0;
                uint64_t sa = 0;
                try {
                    sa = std::stoull(v, &idx);
                } catch (...) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                if (idx != v.size() || sa == 0 || sa > 65536 || sa % 64 != 0)
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                opts.seg_aus = static_cast<uint32_t>(sa);
            } else if (k == "direct") {
                opts.direct_io = (v != "0" && v != "false");
            } else if (k == "format") {
                if (v == "1" || v == "true")
                    opts.format = true;
                else if (v == "0" || v == "false")
                    opts.format = false;
                else
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
        }
        if (amp == std::string::npos)
            break;
        pos = amp + 1;
    }
    return opts;
}

std::mutex g_registry_mu;
std::unordered_map<std::string, std::weak_ptr<StoreHandle>> g_registry;
std::unordered_map<std::string, std::shared_ptr<rawthread::Wake>> g_opening;

std::string canonical_registry_key(const std::string& path) {
    std::error_code ec;
    auto canon = std::filesystem::weakly_canonical(path, ec);
    return ec ? path : canon.string();
}

void validate_regular_file_security(int fd) {
    struct stat st{};
    if (::fstat(fd, &st) != 0)
        RAWSTD_THROW_SYSTEM_ERROR(errno);
    if (!S_ISREG(st.st_mode))
        return;
    if (st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0)
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    ssize_t acl_len = ::fgetxattr(fd, "system.posix_acl_access", nullptr, 0);
    if (acl_len > 0 || (acl_len < 0 && errno != ENODATA && errno != ENOTSUP &&
                        errno != EOPNOTSUPP)) {
        RAWSTD_THROW_SYSTEM_ERROR(EACCES);
    }
}

int open_existing_no_symlinks(const std::string& path) {
#ifdef O_PATH
    constexpr int parent_flags = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    constexpr int leaf_flags = O_PATH | O_NOFOLLOW | O_CLOEXEC;
#else
    constexpr int parent_flags =
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    constexpr int leaf_flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC;
#endif
    if (path.empty()) {
        errno = ENOENT;
        return -1;
    }

    std::string component;
    component.reserve(path.size());
    int dir_fd = AT_FDCWD;
    size_t pos = 0;
    if (path.front() == '/') {
        dir_fd = ::open("/", parent_flags);
        if (dir_fd < 0)
            return -1;
        pos = 1;
    }

    for (;;) {
        while (pos < path.size() && path[pos] == '/')
            ++pos;
        if (pos == path.size()) {
            errno = EISDIR;
            break;
        }
        size_t end = path.find('/', pos);
        bool last = end == std::string::npos;
        component.assign(path, pos, end - pos);
        int fd = ::openat(
            dir_fd, component.c_str(), last ? leaf_flags : parent_flags
        );
        if (fd < 0) {
            if (!last && errno == ENOTDIR) {
                struct stat st{};
                if (::fstatat(
                        dir_fd, component.c_str(), &st, AT_SYMLINK_NOFOLLOW
                    ) == 0 &&
                    S_ISLNK(st.st_mode)) {
                    errno = ELOOP;
                }
            }
            break;
        }
        if (dir_fd != AT_FDCWD)
            ::close(dir_fd);
        dir_fd = fd;
        if (last)
            return dir_fd;
        pos = end + 1;
    }

    int err = errno;
    if (dir_fd != AT_FDCWD)
        ::close(dir_fd);
    errno = err;
    return -1;
}

bool same_file_identity(int cached_fd, const struct stat& path_st) {
    struct stat cached_st{};
    if (::fstat(cached_fd, &cached_st) != 0)
        return false;
    if (cached_st.st_dev != path_st.st_dev ||
        cached_st.st_ino != path_st.st_ino ||
        (cached_st.st_mode & S_IFMT) != (path_st.st_mode & S_IFMT)) {
        return false;
    }
    if ((S_ISBLK(path_st.st_mode) || S_ISCHR(path_st.st_mode)) &&
        cached_st.st_rdev != path_st.st_rdev) {
        return false;
    }
    return true;
}

rawstd::Task<std::shared_ptr<StoreHandle>> open_or_format_handle(
    rawio::Queue& queue, const std::string& path, const RawOpenOpts& opts
) {
    for (;;) {
        struct stat path_st{};
        bool has_existing = false;
        int probe_fd = open_existing_no_symlinks(path);
        if (probe_fd >= 0) {
            int stat_rc = ::fstat(probe_fd, &path_st);
            ::close(probe_fd);
            if (stat_rc == 0) {
                if (S_ISLNK(path_st.st_mode))
                    RAWSTD_THROW_SYSTEM_ERROR(ELOOP);
                has_existing = true;
            }
        } else if (errno == ELOOP) {
            RAWSTD_THROW_SYSTEM_ERROR(ELOOP);
        }

        const std::string reg_key = canonical_registry_key(path);
        std::shared_ptr<StoreHandle> cached;
        std::shared_ptr<rawthread::Wake> pending_wake;
        std::shared_ptr<rawthread::Wake> my_wake;
        {
            std::lock_guard<std::mutex> lk(g_registry_mu);
            auto it = g_registry.find(reg_key);
            if (it != g_registry.end()) {
                auto candidate = it->second.lock();
                if (!candidate) {
                    g_registry.erase(it);
                } else if (has_existing &&
                           same_file_identity(candidate->dev->fd(), path_st)) {
                    cached = std::move(candidate);
                } else {
                    g_registry.erase(it);
                }
            }
            if (!cached) {
                auto oit = g_opening.find(reg_key);
                if (oit != g_opening.end()) {
                    pending_wake = oit->second;
                } else {
                    my_wake = std::make_shared<rawthread::Wake>();
                    g_opening.emplace(reg_key, my_wake);
                }
            }
        }
        if (cached) {
            validate_regular_file_security(cached->dev->fd());
            cached->require_healthy();
            co_return cached;
        }
        if (pending_wake) {
            co_await pending_wake->wait(queue);
            continue;
        }

        struct OpeningGuard {
            std::string key;
            std::shared_ptr<rawthread::Wake> wake;
            bool active = true;
            ~OpeningGuard() {
                if (!active)
                    return;
                {
                    std::lock_guard<std::mutex> lk(g_registry_mu);
                    g_opening.erase(key);
                }
                if (wake) {
                    try {
                        wake->signal();
                    } catch (...) {
                    }
                }
            }
        } opening_guard{reg_key, my_wake, true};

        auto raw = std::make_unique<StoreHandle>();
        raw->path = reg_key;
        raw->dev = std::make_unique<rawlog::RawDevice>(path, 0, opts.direct_io);
        validate_regular_file_security(raw->dev->fd());

        auto open_status = rawlog::OpenStatus::Unformatted;
        if (raw->dev->size() || !raw->dev->regular_file())
            raw->store =
                co_await rawlog::Store::open(queue, *raw->dev, &open_status);
        if (!raw->store) {
            if (open_status != rawlog::OpenStatus::Unformatted) {
                RAWSTD_THROW_SYSTEM_ERROR(
                    open_status == rawlog::OpenStatus::InvalidDevice ? EINVAL
                                                                     : EIO
                );
            }
            const bool is_empty_file =
                raw->dev->regular_file() && raw->dev->size() == 0;
            if (!is_empty_file && !opts.format) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            rawlog::StoreFormatConfig cfg;
            cfg.au_size = opts.au_size;
            cfg.seg_aus = opts.seg_aus
                              ? opts.seg_aus
                              : std::max(64u, (4u << 20) / cfg.au_size);
            cfg.total_bytes = raw->dev->size();
            if (raw->dev->regular_file()) {
                if (opts.req_size)
                    cfg.total_bytes = opts.req_size;
                else if (!cfg.total_bytes)
                    cfg.total_bytes = kDefaultFileBytes;
            } else if (opts.req_size) {
                cfg.total_bytes = std::min(cfg.total_bytes, opts.req_size);
            }
            if (!cfg.valid())
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            if (cfg.total_bytes > raw->dev->size())
                raw->dev->grow_for_format(cfg.total_bytes);
            raw->store = co_await rawlog::Store::format(queue, *raw->dev, cfg);
            if (!raw->store) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
        }
        co_await raw->load_catalog(queue);

        std::shared_ptr<StoreHandle> h(
            raw.release(), [reg_key](StoreHandle* p) {
                if (!p->registered) {
                    delete p;
                    return;
                }
                std::lock_guard<std::mutex> dlk(g_registry_mu);
                delete p;
                auto dit = g_registry.find(reg_key);
                if (dit != g_registry.end() && dit->second.expired())
                    g_registry.erase(dit);
            }
        );
        {
            std::lock_guard<std::mutex> lk(g_registry_mu);
            auto [ins_it, _] =
                g_registry.emplace(reg_key, std::weak_ptr<StoreHandle>{});
            h->registered = true;
            ins_it->second = h;
            g_opening.erase(reg_key);
            opening_guard.active = false;
        }
        try {
            my_wake->signal();
        } catch (...) {
        }
        co_return h;
    }
}

rawstd::caspaxos::Ballot ballot_from(const RawstorObjectBallot& b) noexcept {
    return rawstd::caspaxos::Ballot{b.counter, b.proposer};
}

RawstorObjectBallot ballot_to(const rawstd::caspaxos::Ballot& b) noexcept {
    return RawstorObjectBallot{b.counter, b.proposer};
}

RawstorObjectMeta decode_to_object_meta(const std::string& meta_str) {
    RawstorObjectMeta m{};
    rawstor::blk::Backend::ChunkIdentity identity{};
    rawstor::blk::Backend::meta_decode(
        meta_str, &m.state, &m.config, &m.promised, &m.accepted, &identity
    );
    m.spec.size = identity.size;
    m.spec.width = identity.width;
    m.spec.chunk_size = identity.chunk_size;
    m.member_role = identity.member_role;
    m.writers = 0;
    std::memcpy(m.account_id, identity.account.bytes, sizeof(m.account_id));
    return m;
}

} // namespace

Backend::Backend(Private p, rawio::Queue& queue, const rawstd::URI& location) :
    rawstor::Backend(p, queue, location) {
    if (location.scheme() != "raw") {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
}

Backend::~Backend() = default;

std::shared_ptr<StoreHandle> Backend::_require_handle() const {
    auto h = _handle;
    if (!h) {
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    }
    return h;
}

rawstd::Task<void> Backend::_connect() {
    if (!location().host().empty() || location().port() != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const auto& path = location().path().str();
    if (path.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    _handle = co_await open_or_format_handle(
        _queue, path, parse_query_opts(location().query().str())
    );
    co_return;
}

rawstd::Task<void> Backend::_flush_async() {
    auto h = _require_handle();
    if (!co_await h->store->flush(_queue))
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    h->require_healthy();
    co_return;
}

rawstd::Task<void> Backend::_wait_writable() {
    auto h = _require_handle();
    co_await h->store->wait_writable(_queue);
    co_return;
}

rawstd::Task<uint64_t> Backend::_create_snapshot_async(uint32_t obj_id) {
    auto h = _require_handle();
    uint64_t snap_gen = 0;
    if (!co_await h->store->create_snapshot(_queue, obj_id, snap_gen))
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    co_return snap_gen;
}

rawstd::Task<void> Backend::_delete_object_async(uint32_t obj_id) {
    auto h = _require_handle();
    if (!co_await h->store->delete_object(_queue, obj_id))
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    co_return;
}

rawstd::Task<void>
Backend::_delete_snapshot_async(uint32_t obj_id, uint64_t snap_gen) {
    auto h = _require_handle();
    if (!co_await h->store->delete_snapshot(_queue, obj_id, snap_gen))
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    co_return;
}

rawstd::Task<void> Backend::_read_bytes_async(
    uint64_t offset, void* buf, size_t len, uint64_t snap_gen
) {
    auto h = _require_handle();
    if (auto result = co_await h->store->read_bytes(
            _queue, _bound_obj_id, offset, buf, len, snap_gen
        );
        !result) {
        RAWSTD_THROW_SYSTEM_ERROR(result.error);
    }
    co_return;
}

bool Backend::device_faulted() const noexcept {
    return _handle && _handle->store->faulted();
}

rawstd::Task<void> Backend::close() {
    _bound = false;
    _handle.reset();
    co_return;
}

rawstd::Task<void> Backend::leave() {
    co_return;
}

rawstd::Task<void> Backend::_write_meta(
    const RawstdUUID& id, uint64_t offset, RawstorObjectSyncStateValue state,
    const RawstorObjectConfig& config, const RawstorObjectBallot& promised,
    const RawstorObjectBallot& accepted, const RawstdUUID* owner,
    const RawstorObjectSyncStateValue* expected_state
) {
    auto h = _require_handle();
    for (;;) {
        rawlog::TryStatus st = rawlog::TryStatus::Ok;
        {
            std::lock_guard<std::mutex> lk(h->catalog_mu);
            h->require_healthy();
            auto it = h->chunks.find(ChunkKey{id, offset});
            if (it == h->chunks.end()) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
            }

            RawstorObjectSyncStateValue old_state{};
            RawstorObjectConfig old_cfg{};
            RawstorObjectBallot old_prom{}, old_acc{};
            rawstor::blk::Backend::ChunkIdentity identity{};
            rawstor::blk::Backend::meta_decode(
                it->second.meta_str, &old_state, &old_cfg, &old_prom, &old_acc,
                &identity
            );
            if (!expected_state || old_state == *expected_state) {
                if (owner) {
                    identity.account = *owner;
                }
                const auto& new_config =
                    (owner || expected_state) ? old_cfg : config;
                const auto& new_promised =
                    (owner || expected_state) ? old_prom : promised;
                const auto& new_accepted =
                    (owner || expected_state) ? old_acc : accepted;

                auto encoded = rawstor::blk::Backend::meta_encode(
                    expected_state ? state : old_state, new_config,
                    new_promised, new_accepted, identity
                );
                encoded.swap(it->second.meta_str);
                st = h->try_stage_chunk_meta_locked(it->first, it->second);
                if (st != rawlog::TryStatus::Ok) {
                    encoded.swap(it->second.meta_str);
                }
            }
        }
        if (st == rawlog::TryStatus::Busy) {
            co_await _wait_writable();
            continue;
        }
        if (st == rawlog::TryStatus::Error) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        break;
    }
    co_await _flush_async();
    co_return;
}

rawstd::Task<void> Backend::set_state(
    const RawstdUUID& id, uint64_t offset, RawstorObjectSyncStateValue expected,
    RawstorObjectSyncStateValue state
) {
    RawstorObjectConfig cfg{};
    RawstorObjectBallot zero_ballot{};
    co_await _write_meta(
        id, offset, state, cfg, zero_ballot, zero_ballot, nullptr, &expected
    );
    co_return;
}

rawstd::Task<void> Backend::set_owner(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& owner
) {
    RawstorObjectConfig cfg{};
    RawstorObjectBallot zero_ballot{};
    co_await _write_meta(
        id, offset, RAWSTOR_OBJECT_SYNC_STATE_CLEAN, cfg, zero_ballot,
        zero_ballot, &owner
    );
    co_return;
}

rawstd::Task<void> Backend::list_chunks(
    RawstdUUID id, unsigned int limit, std::vector<ChunkGroup>& chunks,
    RawstdUUID& token, std::optional<RawstdUUID> account, RawstdUUID version_id,
    std::string held_by
) {
    if (!held_by.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    if (limit == 0) {
        limit = rawstor_opts_list_limit();
    } else {
        limit = std::min(limit, rawstor_opts_list_limit());
    }
    chunks.clear();

    auto h = _require_handle();
    std::lock_guard<std::mutex> lk(h->catalog_mu);
    h->require_healthy();

    // Group offsets by UUID (catalog map is already sorted by (id, offset))
    std::vector<ChunkGroup> all;
    for (const auto& [key, ce] : h->chunks) {
        if (!rawstd_uuid_is_nil(&id) && rawstd_uuid_cmp(&key.id, &id) != 0) {
            continue;
        }
        if (!rawstd_uuid_is_nil(&version_id)) {
            bool has_ver = false;
            for (const auto& ve : ce.versions) {
                if (!ve.removing &&
                    rawstd_uuid_cmp(&ve.version_id, &version_id) == 0) {
                    has_ver = true;
                    break;
                }
            }
            if (!has_ver)
                continue;
        }

        RawstorObjectMeta m = decode_to_object_meta(ce.meta_str);
        RawstdUUID acc{};
        std::memcpy(acc.bytes, m.account_id, sizeof(acc.bytes));
        if (rawstd_uuid_is_nil(&id) && account &&
            rawstd_uuid_cmp(&acc, &*account) != 0) {
            continue;
        }

        if (all.empty() || rawstd_uuid_cmp(&all.back().id, &key.id) != 0) {
            ChunkGroup g{};
            g.id = key.id;
            g.account = rawstd_uuid_is_nil(&id) ? acc : RawstdUUID{};
            g.offsets.push_back(key.offset);
            all.push_back(std::move(g));
        } else {
            all.back().offsets.push_back(key.offset);
        }
    }

    size_t start = 0;
    if (!rawstd_uuid_is_nil(&token)) {
        while (start < all.size() &&
               rawstd_uuid_cmp(&all[start].id, &token) <= 0) {
            ++start;
        }
    }

    unsigned int cap = limit;
    RawstdUUID next_token{};
    for (size_t i = start; i < all.size(); ++i) {
        if (chunks.size() >= cap) {
            next_token = chunks.back().id;
            break;
        }
        chunks.push_back(std::move(all[i]));
    }
    token = next_token;
    co_return;
}

rawstd::Task<void> Backend::create(
    const RawstdUUID& idempotency_key, const RawstdUUID& id, uint64_t offset,
    const RawstorObjectSpec& sp, RawstorMemberRole member_role,
    const RawstdUUID& owner
) {
    uint64_t chunk_bytes = (sp.chunk_size != 0) ? sp.chunk_size : sp.size;
    if (chunk_bytes == 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    auto h = _require_handle();
    uint32_t au_size = h->store->config().au_size;
    const uint64_t size_aus =
        chunk_bytes / au_size + (chunk_bytes % au_size != 0 ? 1 : 0);
    if (member_role != RAWSTOR_MEMBER_WITNESS && size_aus > UINT32_MAX) {
        RAWSTD_THROW_SYSTEM_ERROR(EFBIG);
    }
    uint32_t stored_size_aus = member_role == RAWSTOR_MEMBER_WITNESS
                                   ? 1
                                   : static_cast<uint32_t>(size_aus);

    ChunkKey key{id, offset};
    uint32_t obj_id = 0;
    std::shared_ptr<rawthread::Wake> create_wake;
    uint64_t create_seq = 0;
    uint32_t retry_obj_id = 0;
    bool retry_pending = false;
    for (;;) {
        rawlog::TryStatus st = rawlog::TryStatus::Ok;
        {
            std::lock_guard<std::mutex> lk(h->catalog_mu);
            h->require_healthy();
            if (h->pending_removes.contains(key)) {
                RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
            }
            auto existing = h->chunks.find(key);
            if (existing != h->chunks.end()) {
                if (rawstd_uuid_is_nil(&idempotency_key) ||
                    rawstd_uuid_cmp(
                        &existing->second.create_idem_key, &idempotency_key
                    ) != 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
                }
                co_return;
            }
            auto pending = h->pending_creates.find(key);
            if (pending != h->pending_creates.end()) {
                if (rawstd_uuid_is_nil(&idempotency_key) ||
                    rawstd_uuid_cmp(
                        &pending->second.create_idem_key, &idempotency_key
                    ) != 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
                }
                create_wake = pending->second.create_wake;
                retry_obj_id = pending->second.obj_id;
                retry_pending = true;
            } else {
                obj_id = h->next_obj_id;

                rawstor::blk::Backend::ChunkIdentity identity{};
                identity.member_role = member_role;
                identity.width = sp.width;
                identity.chunk_size = sp.chunk_size;
                identity.size = sp.size;
                identity.account = owner;

                RawstorObjectConfig cfg{};
                RawstorObjectBallot zero_ballot{};

                ChunkEntry ce;
                ce.obj_id = obj_id;
                ce.size = chunk_bytes;
                ce.create_idem_key = idempotency_key;
                ce.create_wake = std::make_shared<rawthread::Wake>();
                ce.meta_str = rawstor::blk::Backend::meta_encode(
                    RAWSTOR_OBJECT_SYNC_STATE_CLEAN, cfg, zero_ballot,
                    zero_ballot, identity
                );

                std::string meta_json = h->encode_chunk_meta_locked(key, ce);
                st = h->store->try_create_object_with_meta(
                    obj_id, stored_size_aus, meta_json.data(),
                    static_cast<uint32_t>(meta_json.size()), &create_seq
                );
                if (st == rawlog::TryStatus::Ok) {
                    h->next_obj_id = obj_id + 1;
                    create_wake = ce.create_wake;
                    h->pending_creates.emplace(key, std::move(ce));
                }
            }
        }
        if (st == rawlog::TryStatus::Busy) {
            co_await _wait_writable();
            continue;
        }
        if (st == rawlog::TryStatus::Error) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        break;
    }
    if (retry_pending) {
        co_await create_wake->wait(_queue);
        h->require_healthy();
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto it = h->chunks.find(key);
        if (it == h->chunks.end() || it->second.obj_id != retry_obj_id ||
            rawstd_uuid_cmp(&it->second.create_idem_key, &idempotency_key) !=
                0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        co_return;
    }
    std::exception_ptr flush_ex;
    try {
        co_await _flush_async();
    } catch (...) {
        flush_ex = std::current_exception();
    }
    if (flush_ex) {
        // A post-fsync compaction error cannot undo a durable catalog entry.
        if (!h->store->is_flushed(create_seq)) {
            {
                std::lock_guard<std::mutex> lk(h->catalog_mu);
                auto it = h->pending_creates.find(key);
                if (it != h->pending_creates.end() &&
                    it->second.obj_id == obj_id) {
                    h->pending_creates.erase(it);
                }
            }
            try {
                co_await _delete_object_async(obj_id);
            } catch (...) {
            }
            try {
                create_wake->signal();
            } catch (...) {
            }
            std::rethrow_exception(flush_ex);
        }
    }
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto it = h->pending_creates.find(key);
        if (it != h->pending_creates.end() && it->second.obj_id == obj_id) {
            auto node = h->pending_creates.extract(it);
            node.mapped().create_wake.reset();
            h->chunks.insert(std::move(node));
        }
    }
    create_wake->signal();
    h->require_healthy();
    co_return;
}

rawstd::Task<void>
Backend::remove(const RawstdUUID&, const RawstdUUID& id, uint64_t offset) {
    auto h = _require_handle();
    co_await h->versions_lock.lock(_queue);
    std::lock_guard guard(h->versions_lock, std::adopt_lock);
    ChunkKey key{id, offset};
    uint32_t obj_id = 0;
    bool flush_only = false;
    std::map<ChunkKey, ChunkEntry>::node_type removed_node;
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        h->require_healthy();
        if (h->pending_removes.contains(key)) {
            flush_only = true;
        } else {
            auto it = h->chunks.find(key);
            if (it == h->chunks.end()) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
            }
            obj_id = it->second.obj_id;
            // Extract from catalog before deleting in Store so concurrent
            // metadata or bind operations see ENOENT instead of hitting a
            // deleted obj_id. Deleting the Store object also removes all its
            // versions (matching file, LVM and ZFS backends).
            removed_node = h->chunks.extract(it);
        }
    }
    if (!flush_only) {
        try {
            co_await _delete_object_async(obj_id);
        } catch (...) {
            std::lock_guard<std::mutex> lk(h->catalog_mu);
            h->chunks.insert(std::move(removed_node));
            throw;
        }
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        h->pending_removes.insert(key);
    }
    co_await _flush_async();
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        h->pending_removes.erase(key);
    }
    co_return;
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    auto h = _require_handle();
    co_await h->versions_lock.lock(_queue);
    std::lock_guard guard(h->versions_lock, std::adopt_lock);
    uint32_t obj_id = 0;
    bool create = false;
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        h->require_healthy();
        auto it = h->chunks.find(ChunkKey{id, offset});
        if (it == h->chunks.end()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        auto vit = std::find_if(
            it->second.versions.begin(), it->second.versions.end(),
            [&](const VersionEntry& ve) {
                return !ve.removing &&
                       rawstd_uuid_cmp(&ve.version_id, &version_id) == 0;
            }
        );
        create = vit == it->second.versions.end();
        obj_id = it->second.obj_id;
    }
    if (create) {
        uint64_t snap_gen = co_await _create_snapshot_async(obj_id);
        std::exception_ptr stage_ex;
        try {
            // versions_lock still excludes removal and duplicate creates.
            for (;;) {
                rawlog::TryStatus st = rawlog::TryStatus::Ok;
                {
                    std::lock_guard<std::mutex> lk(h->catalog_mu);
                    auto it = h->chunks.find(ChunkKey{id, offset});
                    if (it == h->chunks.end() || it->second.obj_id != obj_id) {
                        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
                    }
                    auto& ce = it->second;
                    ce.versions.push_back({version_id, snap_gen, ce.meta_str});
                    st = h->try_stage_chunk_meta_locked(it->first, ce);
                    if (st != rawlog::TryStatus::Ok) {
                        // A retry must not acknowledge an unstaged catalog
                        // entry.
                        ce.versions.pop_back();
                    }
                }
                if (st == rawlog::TryStatus::Busy) {
                    co_await _wait_writable();
                    continue;
                }
                if (st == rawlog::TryStatus::Error) {
                    RAWSTD_THROW_SYSTEM_ERROR(EIO);
                }
                break;
            }
        } catch (...) {
            stage_ex = std::current_exception();
        }
        if (stage_ex) {
            try {
                co_await _delete_snapshot_async(obj_id, snap_gen);
            } catch (...) {
            }
            std::rethrow_exception(stage_ex);
        }
    }
    co_await _flush_async();
    co_return;
}

rawstd::Task<void> Backend::remove_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    auto h = _require_handle();
    co_await h->versions_lock.lock(_queue);
    std::lock_guard guard(h->versions_lock, std::adopt_lock);
    uint32_t obj_id = 0;
    uint64_t snap_gen = 0;
    bool flush_only = false;
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        h->require_healthy();
        auto it = h->chunks.find(ChunkKey{id, offset});
        if (it == h->chunks.end()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        auto& vers = it->second.versions;
        auto vit =
            std::find_if(vers.begin(), vers.end(), [&](const VersionEntry& ve) {
                return rawstd_uuid_cmp(&ve.version_id, &version_id) == 0;
            });
        if (vit == vers.end()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        obj_id = it->second.obj_id;
        snap_gen = vit->snap_gen;
        flush_only = vit->removing;
    }
    if (!flush_only) {
        co_await _delete_snapshot_async(obj_id, snap_gen);
        for (;;) {
            rawlog::TryStatus st = rawlog::TryStatus::Ok;
            {
                std::lock_guard<std::mutex> lk(h->catalog_mu);
                auto it = h->chunks.find(ChunkKey{id, offset});
                if (it != h->chunks.end() && it->second.obj_id == obj_id) {
                    auto& vers = it->second.versions;
                    auto vit = std::find_if(
                        vers.begin(), vers.end(), [&](const VersionEntry& ve) {
                            return rawstd_uuid_cmp(
                                       &ve.version_id, &version_id
                                   ) == 0 &&
                                   ve.snap_gen == snap_gen;
                        }
                    );
                    if (vit != vers.end()) {
                        vit->removing = true;
                        st = h->try_stage_chunk_meta_locked(
                            it->first, it->second
                        );
                        if (st != rawlog::TryStatus::Ok) {
                            vit->removing = false;
                        }
                    }
                }
            }
            if (st == rawlog::TryStatus::Busy) {
                co_await _wait_writable();
                continue;
            }
            if (st == rawlog::TryStatus::Error) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            break;
        }
    }
    co_await _flush_async();
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto it = h->chunks.find(ChunkKey{id, offset});
        if (it != h->chunks.end() && it->second.obj_id == obj_id) {
            auto& vers = it->second.versions;
            vers.erase(
                std::remove_if(
                    vers.begin(), vers.end(),
                    [&](const VersionEntry& ve) {
                        return ve.removing &&
                               rawstd_uuid_cmp(&ve.version_id, &version_id) ==
                                   0 &&
                               ve.snap_gen == snap_gen;
                    }
                ),
                vers.end()
            );
        }
    }
    co_return;
}

rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID& id, uint64_t offset) {
    auto h = _require_handle();
    std::lock_guard<std::mutex> lk(h->catalog_mu);
    h->require_healthy();
    auto it = h->chunks.find(ChunkKey{id, offset});
    if (it == h->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    std::vector<RawstdUUID> out;
    out.reserve(it->second.versions.size());
    for (const auto& ve : it->second.versions) {
        if (!ve.removing)
            out.push_back(ve.version_id);
    }
    co_return out;
}

rawstd::Task<std::vector<RawstorObjectMeta>> Backend::meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    auto h = _require_handle();
    std::lock_guard<std::mutex> lk(h->catalog_mu);
    h->require_healthy();
    auto it = h->chunks.find(ChunkKey{id, offset});
    if (it == h->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (rawstd_uuid_is_nil(&version_id)) {
        co_return std::vector<RawstorObjectMeta>{
            decode_to_object_meta(it->second.meta_str)
        };
    }
    for (const auto& ve : it->second.versions) {
        if (!ve.removing && rawstd_uuid_cmp(&ve.version_id, &version_id) == 0) {
            co_return std::vector<RawstorObjectMeta>{
                decode_to_object_meta(ve.meta_str)
            };
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
}

rawstd::Task<bool> Backend::sync_prepare(
    const RawstdUUID& id, uint64_t offset, const RawstorObjectBallot& ballot,
    bool proposed, RawstorObjectMeta& m
) {
    auto h = _require_handle();
    auto vote = "prepare/" + std::to_string(ballot.counter) + "/" +
                std::to_string(ballot.proposer);
    uint32_t obj_id = 0;
    for (;;) {
        rawlog::TryStatus st = rawlog::TryStatus::Ok;
        {
            std::lock_guard<std::mutex> lk(h->catalog_mu);
            h->require_healthy();
            auto it = h->chunks.find(ChunkKey{id, offset});
            if (it == h->chunks.end()) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
            }
            obj_id = it->second.obj_id;
            if (!proposed) {
                if (it->second.pending_vote != vote)
                    co_return false;
            } else {
                RawstorObjectSyncStateValue old_state{};
                RawstorObjectConfig old_cfg{};
                RawstorObjectBallot old_prom{}, old_acc{};
                rawstor::blk::Backend::ChunkIdentity identity{};
                rawstor::blk::Backend::meta_decode(
                    it->second.meta_str, &old_state, &old_cfg, &old_prom,
                    &old_acc, &identity
                );
                rawstd::caspaxos::Acceptor<RawstorObjectConfig> state{
                    ballot_from(old_prom), ballot_from(old_acc), old_cfg
                };
                if (!state.within_jump(ballot_from(ballot))) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                if (!state.prepare(ballot_from(ballot))) {
                    if (it->second.pending_vote != vote) {
                        auto writers = m.writers;
                        m = decode_to_object_meta(it->second.meta_str);
                        m.writers = writers;
                        co_return false;
                    }
                } else {
                    RawstorObjectBallot new_prom = ballot_to(state.promised());
                    auto encoded = rawstor::blk::Backend::meta_encode(
                        old_state, old_cfg, new_prom, old_acc, identity
                    );
                    encoded.swap(it->second.meta_str);
                    st = h->try_stage_chunk_meta_locked(it->first, it->second);
                    if (st != rawlog::TryStatus::Ok) {
                        encoded.swap(it->second.meta_str);
                    } else {
                        it->second.pending_vote = vote;
                        m.promised = new_prom;
                        m.accepted = old_acc;
                        m.config = old_cfg;
                    }
                }
            }
        }
        if (st == rawlog::TryStatus::Busy) {
            co_await _wait_writable();
            continue;
        }
        if (st == rawlog::TryStatus::Error) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        break;
    }
    co_await _flush_async();
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto it = h->chunks.find(ChunkKey{id, offset});
        if (it != h->chunks.end() && it->second.obj_id == obj_id &&
            it->second.pending_vote == vote) {
            it->second.pending_vote.clear();
        }
    }
    co_return true;
}

rawstd::Task<bool> Backend::sync_accept(
    const RawstdUUID& id, uint64_t offset, uint8_t member_index,
    const RawstorObjectBallot& ballot, const RawstorObjectBallot& next,
    const RawstorObjectConfig& config, bool proposed, RawstorObjectMeta& m
) {
    auto h = _require_handle();
    // Compare the entire request, including the next promise and value.
    auto vote = "accept/" + std::to_string(member_index) + "/" +
                rawstor::blk::Backend::meta_encode(
                    RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, next, ballot, {}
                );
    uint32_t obj_id = 0;
    for (;;) {
        rawlog::TryStatus st = rawlog::TryStatus::Ok;
        {
            std::lock_guard<std::mutex> lk(h->catalog_mu);
            h->require_healthy();
            auto it = h->chunks.find(ChunkKey{id, offset});
            if (it == h->chunks.end()) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
            }
            obj_id = it->second.obj_id;
            if (!proposed) {
                if (it->second.pending_vote != vote)
                    co_return false;
            } else {
                RawstorObjectSyncStateValue old_state{};
                RawstorObjectConfig old_cfg{};
                RawstorObjectBallot old_prom{}, old_acc{};
                rawstor::blk::Backend::ChunkIdentity identity{};
                rawstor::blk::Backend::meta_decode(
                    it->second.meta_str, &old_state, &old_cfg, &old_prom,
                    &old_acc, &identity
                );
                rawstd::caspaxos::Acceptor<RawstorObjectConfig> state{
                    ballot_from(old_prom), ballot_from(old_acc), old_cfg
                };
                if (!state.within_jump(ballot_from(ballot)) ||
                    !state.within_jump(ballot_from(next))) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                const bool same =
                    config.role == old_cfg.role &&
                    rawstor_object_same_membership(&config, &old_cfg, 1);
                const bool ok =
                    config.epoch >= old_cfg.epoch &&
                    (same || config.epoch > old_cfg.epoch) &&
                    state.accept(
                        ballot_from(ballot), config, ballot_from(next)
                    );
                if (!ok) {
                    if (it->second.pending_vote != vote) {
                        auto writers = m.writers;
                        m = decode_to_object_meta(it->second.meta_str);
                        m.writers = writers;
                        co_return false;
                    }
                } else {
                    RawstorObjectBallot new_prom = ballot_to(state.promised());
                    RawstorObjectBallot new_acc = ballot_to(state.accepted());
                    RawstorObjectConfig new_cfg = state.value();
                    auto encoded = rawstor::blk::Backend::meta_encode(
                        old_state, new_cfg, new_prom, new_acc, identity
                    );
                    encoded.swap(it->second.meta_str);
                    st = h->try_stage_chunk_meta_locked(it->first, it->second);
                    if (st != rawlog::TryStatus::Ok) {
                        encoded.swap(it->second.meta_str);
                    } else {
                        it->second.pending_vote = vote;
                        m.promised = new_prom;
                        m.accepted = new_acc;
                        m.config = new_cfg;
                    }
                }
            }
        }
        if (st == rawlog::TryStatus::Busy) {
            co_await _wait_writable();
            continue;
        }
        if (st == rawlog::TryStatus::Error) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        break;
    }
    co_await _flush_async();
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto it = h->chunks.find(ChunkKey{id, offset});
        if (it != h->chunks.end() && it->second.obj_id == obj_id &&
            it->second.pending_vote == vote) {
            it->second.pending_vote.clear();
        }
    }
    co_return true;
}

rawstd::Task<RawstorLocationInfo> Backend::info() {
    auto h = _require_handle();
    h->require_healthy();
    auto st = h->store->stats();
    uint64_t au = h->store->config().au_size;
    uint64_t used = st.data_used_aus * au;
    uint64_t available = st.avail_data_aus * au;
    RawstorLocationInfo li{};
    li.used = used;
    li.total = used + available;
    co_return li;
}

rawstd::Task<void> Backend::set_object(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset, int flags
) {
    if (_bound) {
        throw std::runtime_error("Object already set");
    }
    auto h = _require_handle();
    std::lock_guard<std::mutex> lk(h->catalog_mu);
    h->require_healthy();
    auto it = h->chunks.find(ChunkKey{id, offset});
    if (it == h->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (decode_to_object_meta(it->second.meta_str).member_role ==
        RAWSTOR_MEMBER_WITNESS) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    _bound_obj_id = it->second.obj_id;
    _bound_snap_gen = rawlog::gen_infinity;
    _bound_size = it->second.size;
    _readonly = (flags & RAWSTOR_READONLY) != 0;
    _bound = true;
    co_return;
}

rawstd::Task<void> Backend::set_version(
    const RawstdUUID&, const RawstdUUID& object_id, uint64_t offset,
    const RawstdUUID& version_id
) {
    if (_bound) {
        throw std::runtime_error("Object already set");
    }
    auto h = _require_handle();
    std::lock_guard<std::mutex> lk(h->catalog_mu);
    h->require_healthy();
    auto it = h->chunks.find(ChunkKey{object_id, offset});
    if (it == h->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (decode_to_object_meta(it->second.meta_str).member_role ==
        RAWSTOR_MEMBER_WITNESS) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    for (const auto& ve : it->second.versions) {
        if (!ve.removing && rawstd_uuid_cmp(&ve.version_id, &version_id) == 0) {
            _bound_obj_id = it->second.obj_id;
            _bound_snap_gen = ve.snap_gen;
            _bound_size = it->second.size;
            _readonly = true;
            _bound = true;
            co_return;
        }
    }
    RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
}

rawstd::Task<size_t>
Backend::pread(void* buf, size_t size, uint64_t offset, uint64_t) {
    if (!_bound)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (offset >= _bound_size)
        co_return 0;
    size_t to_read = std::min<size_t>(size, _bound_size - offset);
    if (to_read == 0)
        co_return 0;

    if ((offset % rawlog::block_align) == 0 &&
        (to_read % rawlog::block_align) == 0) {
        if (auto result = co_await h->store->read_bytes(
                _queue, _bound_obj_id, offset, buf, to_read, _bound_snap_gen
            );
            !result) {
            RAWSTD_THROW_SYSTEM_ERROR(result.error);
        }
        co_return to_read;
    }

    uint64_t a_start = (offset / rawlog::block_align) * rawlog::block_align;
    uint64_t a_end =
        ((offset + to_read + rawlog::block_align - 1) / rawlog::block_align) *
        rawlog::block_align;
    rawlog::AlignedBuffer tmp(a_end - a_start, rawlog::block_align);
    co_await _read_bytes_async(
        a_start, tmp.ptr, a_end - a_start, _bound_snap_gen
    );
    std::memcpy(buf, tmp.bytes() + (offset - a_start), to_read);
    co_return to_read;
}

rawstd::Task<size_t> Backend::preadv(
    iovec* iov, unsigned int niov, size_t size, uint64_t offset, uint64_t epoch
) {
    if (!_bound)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    size_t done = 0;
    for (unsigned int i = 0; i < niov && done < size; ++i) {
        size_t chunk = std::min(iov[i].iov_len, size - done);
        if (chunk == 0)
            continue;
        size_t n = co_await pread(iov[i].iov_base, chunk, offset + done, epoch);
        done += n;
        if (n < chunk)
            break;
    }
    co_return done;
}

rawstd::Task<size_t> Backend::pwrite(
    const void* buf, size_t size, uint64_t offset, bool sync, uint64_t
) {
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    if (size == 0)
        co_return 0;

    rawlog::WriteResult result;
    const bool aligned = (offset % rawlog::block_align) == 0 &&
                         (size % rawlog::block_align) == 0;
    if (aligned) {
        if (auto fast =
                h->store->try_write_bytes(_bound_obj_id, offset, buf, size)) {
            result = *fast;
            goto write_done;
        }
    }
    result = co_await h->store->write_bytes(
        _queue, _bound_obj_id, offset, buf, size
    );
write_done:
    if (!result)
        RAWSTD_THROW_SYSTEM_ERROR(result.error);

    if (sync) {
        co_await _flush_async();
    }
    co_return size;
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
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    if (size == 0)
        co_return 0;

    // Preserve multi-block write atomicity when a block-aligned scatter-gather
    // request fits within the store's atomic write limit.
    constexpr size_t block = rawlog::block_align;
    if ((offset % block) == 0 && (size % block) == 0 &&
        size <= h->store->atomic_write_max_bytes()) {
        const void* single_base = nullptr;
        size_t non_empty = 0;
        size_t seen = 0;
        for (unsigned int i = 0; i < niov && seen < size; ++i) {
            size_t take = std::min(iov[i].iov_len, size - seen);
            if (take == 0)
                continue;
            single_base = iov[i].iov_base;
            ++non_empty;
            seen += take;
        }
        if (non_empty == 1 && seen == size) {
            co_return co_await pwrite(single_base, size, offset, sync, epoch);
        }
        if (seen == size) {
            rawlog::AlignedBuffer gathered(
                size, block, rawlog::AlignedBuffer::Init::Overwrite
            );
            size_t dst_off = 0;
            for (unsigned int i = 0; i < niov && dst_off < size; ++i) {
                size_t take = std::min(iov[i].iov_len, size - dst_off);
                if (take == 0)
                    continue;
                std::memcpy(gathered.bytes() + dst_off, iov[i].iov_base, take);
                dst_off += take;
            }
            co_return co_await pwrite(gathered.ptr, size, offset, sync, epoch);
        }
    }

    // Keep every logical block in a single write even if an iovec ends
    // inside it. Only copy blocks that cross vector boundaries.
    std::vector<uint8_t> split;
    size_t done = 0;
    for (unsigned int i = 0; i < niov && done < size; ++i) {
        auto* src = static_cast<const uint8_t*>(iov[i].iov_base);
        size_t left = std::min(iov[i].iov_len, size - done - split.size());
        while (left) {
            const size_t in_block = (offset + done) % block;
            const size_t target = std::min(block - in_block, size - done);
            if (split.empty() && left >= target) {
                size_t n = left;
                if (left < size - done)
                    n -= (in_block + left) % block;
                co_await pwrite(src, n, offset + done, false, epoch);
                done += n;
                src += n;
                left -= n;
                continue;
            }
            const size_t n = std::min(left, target - split.size());
            split.insert(split.end(), src, src + n);
            src += n;
            left -= n;
            if (split.size() == target) {
                co_await pwrite(
                    split.data(), target, offset + done, false, epoch
                );
                done += target;
                split.clear();
            }
        }
    }
    if (!split.empty()) {
        co_await pwrite(
            split.data(), split.size(), offset + done, false, epoch
        );
        done += split.size();
    }
    if (sync) {
        co_await _flush_async();
    }
    co_return done;
}

rawstd::Task<size_t> Backend::discard(size_t size, uint64_t offset, uint64_t) {
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    uint32_t au_size = h->store->config().au_size;
    uint64_t a_start = ((offset + au_size - 1) / au_size) * au_size;
    uint64_t a_end = ((offset + size) / au_size) * au_size;
    if (a_end > a_start) {
        uint32_t lba_au = static_cast<uint32_t>(a_start / au_size);
        uint32_t rem_aus = static_cast<uint32_t>((a_end - a_start) / au_size);
        while (rem_aus > 0) {
            uint16_t chunk =
                static_cast<uint16_t>(std::min<uint32_t>(rem_aus, 65000));
            for (;;) {
                auto st = h->store->try_discard(_bound_obj_id, lba_au, chunk);
                if (st == rawlog::TryStatus::Ok)
                    break;
                if (st == rawlog::TryStatus::Error)
                    RAWSTD_THROW_SYSTEM_ERROR(EIO);
                co_await _wait_writable();
            }
            lba_au += chunk;
            rem_aus -= chunk;
        }
    }
    co_return size;
}

rawstd::Task<size_t> Backend::write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
) {
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    if (!unmap) {
        // Keep physical space allocated even for whole AUs.
        const std::vector<uint8_t> zeroes(std::min<size_t>(size, 1u << 20), 0);
        for (size_t pos = 0; pos < size;) {
            size_t n = std::min(size - pos, zeroes.size());
            if (n < size - pos)
                n -= (offset + pos + n) % rawlog::block_align;
            co_await pwrite(zeroes.data(), n, offset + pos, false, epoch);
            pos += n;
        }
        if (sync)
            co_await _flush_async();
        co_return size;
    }

    uint32_t au_size = h->store->config().au_size;
    if ((offset % au_size) == 0 && (size % au_size) == 0) {
        // Our logstore guarantees discarded AUs read back as zero!
        co_await discard(size, offset, epoch);
        if (sync)
            co_await _flush_async();
        co_return size;
    }

    // Zero partial edge AUs and discard the aligned middle without allocating
    // a buffer proportional to the request.
    uint64_t end = offset + size;
    uint64_t head_end = ((offset + au_size - 1) / au_size) * au_size;
    head_end = std::min(head_end, end);
    uint64_t tail_start = (end / au_size) * au_size;
    tail_start = std::max(tail_start, head_end);
    size_t max_partial =
        static_cast<size_t>(std::max(head_end - offset, end - tail_start));
    std::vector<uint8_t> zeros(max_partial, 0);
    if (head_end > offset) {
        size_t len = static_cast<size_t>(head_end - offset);
        co_await pwrite(zeros.data(), len, offset, false, epoch);
    }
    if (tail_start > head_end)
        co_await discard(tail_start - head_end, head_end, epoch);
    if (end > tail_start) {
        size_t len = static_cast<size_t>(end - tail_start);
        co_await pwrite(zeros.data(), len, tail_start, false, epoch);
    }
    if (sync)
        co_await _flush_async();
    co_return size;
}

rawstd::Task<size_t> Backend::resync_write_zeroes(
    size_t size, uint64_t offset, bool unmap, bool sync, uint64_t epoch
) {
    co_return co_await write_zeroes(size, offset, unmap, sync, epoch);
}

rawstd::Task<void> Backend::flush(uint64_t) {
    if (!_bound)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    co_await _flush_async();
    co_return;
}

rawstd::Task<size_t> Backend::ec_write(
    const void* buf, size_t size, uint64_t offset, uint32_t epoch, uint64_t seq,
    uint32_t write_set, uint64_t trimmed_seq, uint64_t boot_id, bool sync,
    bool zero_data, void* out_delta_buf
) {
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (boot_id != 0 && boot_id != h->boot_id)
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    if (epoch == 0 || seq == 0)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto fit = h->ec_fenced_epoch.find(_bound_obj_id);
        if (fit != h->ec_fenced_epoch.end() && epoch < fit->second)
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    const uint32_t au_size = h->store->config().au_size;
    if (size == 0 || (offset % au_size) != 0 || (size % au_size) != 0)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    const uint64_t lba_au64 = offset / au_size;
    const uint64_t len_aus64 = size / au_size;
    if (lba_au64 > UINT32_MAX || len_aus64 > UINT16_MAX)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    bool ok = false;
    if (out_delta_buf) {
        ok = co_await h->store->ec_put_swap_delta(
            _queue, _bound_obj_id, static_cast<uint32_t>(lba_au64), buf,
            out_delta_buf, static_cast<uint16_t>(len_aus64), epoch, seq,
            write_set, zero_data
        );
    } else {
        ok = co_await h->store->ec_put(
            _queue, _bound_obj_id, static_cast<uint32_t>(lba_au64), buf,
            static_cast<uint16_t>(len_aus64), epoch, seq, write_set, zero_data
        );
    }
    if (!ok)
        RAWSTD_THROW_SYSTEM_ERROR(h->store->faulted() ? EIO : ENOSPC);
    if (trimmed_seq > 0) {
        if (!co_await h->store->ec_trim_undo(
                _queue, _bound_obj_id, epoch, trimmed_seq
            ))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (sync) {
        co_await _flush_async();
    }
    co_return size;
}

rawstd::Task<size_t> Backend::ec_write_xor(
    const void* delta_buf, size_t size, uint64_t offset, uint32_t epoch,
    uint64_t seq, uint32_t write_set, uint64_t trimmed_seq, uint64_t boot_id,
    bool sync
) {
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (boot_id != 0 && boot_id != h->boot_id)
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    if (epoch == 0 || seq == 0 || !delta_buf)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto fit = h->ec_fenced_epoch.find(_bound_obj_id);
        if (fit != h->ec_fenced_epoch.end() && epoch < fit->second)
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    }
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    const uint32_t au_size = h->store->config().au_size;
    if (size == 0 || (offset % au_size) != 0 || (size % au_size) != 0)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    const uint64_t lba_au64 = offset / au_size;
    const uint64_t len_aus64 = size / au_size;
    if (lba_au64 > UINT32_MAX || len_aus64 > UINT16_MAX)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    bool ok = co_await h->store->ec_put_xor(
        _queue, _bound_obj_id, static_cast<uint32_t>(lba_au64), delta_buf,
        static_cast<uint16_t>(len_aus64), epoch, seq, write_set
    );
    if (!ok)
        RAWSTD_THROW_SYSTEM_ERROR(h->store->faulted() ? EIO : ENOSPC);
    if (trimmed_seq > 0) {
        if (!co_await h->store->ec_trim_undo(
                _queue, _bound_obj_id, epoch, trimmed_seq
            ))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (sync) {
        co_await _flush_async();
    }
    co_return size;
}

rawstd::Task<EcUndoReport> Backend::ec_undo_query(uint32_t epoch) {
    if (!_bound)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    uint32_t fenced = 0;
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto& f = h->ec_fenced_epoch[_bound_obj_id];
        if (epoch > f)
            f = epoch;
        fenced = f;
    }
    rawlog::EcUndoState st;
    if (!h->store->ec_list_undo(_bound_obj_id, st))
        RAWSTD_THROW_SYSTEM_ERROR(EIO);

    EcUndoReport rep;
    rep.boot_id = h->boot_id;
    rep.trimmed_seq = st.trimmed_seq;
    rep.fenced_epoch = fenced;
    rep.entries.reserve(st.entries.size());
    for (const auto& e : st.entries) {
        rep.entries.push_back(
            {e.seq, e.epoch, e.write_set, e.lba_au, e.len_aus, e.zero}
        );
    }
    co_return rep;
}

rawstd::Task<void> Backend::ec_rollback(
    uint32_t epoch, uint64_t seq, uint64_t trimmed_seq, bool sync
) {
    if (!_bound || _readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    auto h = _require_handle();
    h->require_healthy();
    if (epoch == 0)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    {
        std::lock_guard<std::mutex> lk(h->catalog_mu);
        auto& f = h->ec_fenced_epoch[_bound_obj_id];
        if (epoch < f)
            RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
        if (epoch > f)
            f = epoch;
    }
    if (seq > 0) {
        if (!co_await h->store->ec_rollback(_queue, _bound_obj_id, epoch, seq))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (trimmed_seq > 0) {
        if (!co_await h->store->ec_trim_undo(
                _queue, _bound_obj_id, epoch, trimmed_seq
            ))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    if (sync) {
        co_await _flush_async();
    }
    co_return;
}

} // namespace raw
} // namespace rawstor
