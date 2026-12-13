#include "raw_backend.hpp"

#include "3rdparty/nlohmann/json.hpp"
#include "blk_backend.hpp"
#include "opts.h"

#include <rawlogstore/block_device.hpp>
#include <rawlogstore/rawio_adapter.hpp>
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
#include <coroutine>
#include <cstring>
#include <exception>
#include <map>
#include <mutex>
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
    std::unique_ptr<rawlog::IoUringDevice> dev;
    std::unique_ptr<rawlog::Store> store;

    // Snapshot operations may pump the IO queue. Serialize them with chunk
    // removal without holding catalog_mu across store calls or suspension.
    rawthread::Lock versions_lock;
    mutable std::mutex catalog_mu;
    uint32_t next_obj_id = 1;
    std::map<ChunkKey, ChunkEntry> chunks;
    std::map<ChunkKey, ChunkEntry> pending_creates;

    // Check before catalog lookups: an uncommitted removal can already
    // be absent from the in-memory catalog.
    void require_healthy() const {
        if (store->faulted())
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    void load_catalog_locked() {
        chunks.clear();
        next_obj_id = 1;
        // Lifecycle records precede OBJ_META. Reconcile a recovered prefix
        // before publishing the handle, even if a previous repair was torn.
        bool repaired = false;
        auto ids = store->list_objects();
        for (uint32_t obj_id : ids) {
            if (obj_id >= next_obj_id)
                next_obj_id = obj_id + 1;
            std::vector<uint8_t> blob;
            if (!store->get_object_meta(obj_id, blob))
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            if (blob.empty()) {
                if (!store->delete_object(obj_id, /*require_pristine=*/true))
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
            std::unordered_set<uint64_t> unlisted(alive.begin(), alive.end());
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
                    stage_chunk_meta_locked(key, ce);
                    repaired = true;
                }
            }
            for (auto gen : unlisted) {
                if (!store->delete_snapshot(obj_id, gen))
                    RAWSTD_THROW_SYSTEM_ERROR(EIO);
                repaired = true;
            }
            chunks.emplace(key, std::move(ce));
        }
        if (repaired && !store->flush())
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    // O(1) per-chunk metadata staging: appends ONLY this chunk's ~200 B
    // OBJ_META blob! Caller must flush asynchronously via _flush_async() AFTER
    // releasing catalog_mu.
    void stage_chunk_meta_locked(
        const ChunkKey& key, const ChunkEntry& ce, uint64_t* sequence = nullptr
    ) {
        nlohmann::json item;
        item["id"] = uuid_to_str(key.id);
        item["offset"] = key.offset;
        item["size"] = ce.size;
        item["meta"] = ce.meta_str;
        if (!rawstd_uuid_is_nil(&ce.create_idem_key)) {
            item["idem"] = uuid_to_str(ce.create_idem_key);
        }
        if (!ce.versions.empty()) {
            item["versions"] = nlohmann::json::array();
            for (const auto& ve : ce.versions) {
                nlohmann::json vj;
                vj["version_id"] = uuid_to_str(ve.version_id);
                vj["snap_gen"] = ve.snap_gen;
                vj["meta"] = ve.meta_str;
                item["versions"].push_back(std::move(vj));
            }
        }
        std::string s = item.dump();
        if (!store->set_object_meta(
                ce.obj_id, s.data(), static_cast<uint32_t>(s.size()), sequence
            )) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
    }
};

namespace {

struct RawOpenOpts {
    uint64_t req_size = 0;
    uint32_t au_size = kDefaultAuSize;
    uint32_t seg_aus = 0;
    bool direct_io = true;
};

uint64_t parse_size_str(const std::string& val) {
    if (val.empty())
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    size_t idx = 0;
    uint64_t num = std::stoull(val, &idx);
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
                if (au < rawlog::kBlockAlign || (au & (au - 1)) != 0 ||
                    au > (1ULL << 20)) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                opts.au_size = static_cast<uint32_t>(au);
            } else if (k == "seg_aus") {
                size_t idx = 0;
                uint64_t sa = std::stoull(v, &idx);
                if (idx != v.size() || sa == 0 || sa > 65536 || sa % 64 != 0)
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                opts.seg_aus = static_cast<uint32_t>(sa);
            } else if (k == "direct") {
                opts.direct_io = (v != "0" && v != "false");
            }
        }
        if (amp == std::string::npos)
            break;
        pos = amp + 1;
    }
    return opts;
}

// Lock-free C++20 awaitable bridging callback-based rawlog::Store async ops
// onto rawio::Queue without heap-allocating the starter functor.
template <class Result, class Starter>
struct CallbackAwaitable {
    Starter starter;
    Result result{};
    std::atomic<int> state{0};

    bool await_ready() const noexcept { return false; }

    bool await_suspend(std::coroutine_handle<> h) {
        starter([this, h](Result res) {
            result = res;
            if (state.exchange(1, std::memory_order_acq_rel) == 1) {
                h.resume();
            }
        });
        return state.exchange(1, std::memory_order_acq_rel) == 0;
    }

    Result await_resume() const noexcept { return result; }
};

template <class Result, class Starter>
CallbackAwaitable<Result, Starter> make_callback_awaitable(Starter starter) {
    return {std::move(starter), Result{}, {0}};
}

std::mutex g_registry_mu;
std::unordered_map<std::string, std::weak_ptr<StoreHandle>> g_registry;

std::shared_ptr<StoreHandle>
open_or_format_handle(const std::string& path, const RawOpenOpts& opts) {
    std::lock_guard<std::mutex> lk(g_registry_mu);
    auto it = g_registry.find(path);
    if (it != g_registry.end()) {
        if (auto sp = it->second.lock()) {
            sp->require_healthy();
            return sp;
        }
    }

    auto h = std::make_shared<StoreHandle>();
    h->path = path;
    h->dev =
        std::make_unique<rawlog::IoUringDevice>(path, 0, opts.direct_io, 256);

    auto open_status = rawlog::OpenStatus::Unformatted;
    if (h->dev->size() || !h->dev->regular_file())
        h->store = rawlog::Store::open(h->dev.get(), &open_status);
    if (!h->store) {
        if (open_status != rawlog::OpenStatus::Unformatted) {
            RAWSTD_THROW_SYSTEM_ERROR(
                open_status == rawlog::OpenStatus::InvalidDevice ? EINVAL : EIO
            );
        }
        rawlog::StoreFormatConfig cfg;
        cfg.au_size = opts.au_size;
        cfg.seg_aus = opts.seg_aus ? opts.seg_aus
                                   : std::max(64u, (4u << 20) / cfg.au_size);
        cfg.total_bytes = h->dev->size();
        if (h->dev->regular_file()) {
            if (opts.req_size)
                cfg.total_bytes = opts.req_size;
            else if (!cfg.total_bytes)
                cfg.total_bytes = kDefaultFileBytes;
        } else if (opts.req_size) {
            cfg.total_bytes = std::min(cfg.total_bytes, opts.req_size);
        }
        if (!cfg.valid())
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        if (cfg.total_bytes > h->dev->size())
            h->dev->grow_for_format(cfg.total_bytes);
        h->store = rawlog::Store::format(h->dev.get(), cfg);
        if (!h->store) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
    }
    {
        std::lock_guard<std::mutex> clk(h->catalog_mu);
        h->load_catalog_locked();
    }

    g_registry[path] = h;
    return h;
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

rawstd::Task<void> Backend::_connect() {
    if (!location().authority().empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    const auto& path = location().path().str();
    if (path.empty()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    _handle =
        open_or_format_handle(path, parse_query_opts(location().query().str()));
    _io_adapter = std::make_unique<rawlog::RawioQueueAdapter>(
        &_queue, _handle->dev->fd()
    );
    co_return;
}

rawstd::Task<void> Backend::_flush_async() {
    auto aw = make_callback_awaitable<int>([this](std::function<void(int)> cb) {
        auto completion = _io_adapter->make_completion(std::move(cb));
        try {
            _handle->store->flush_async(
                _io_adapter.get(),
                [completion](bool ok) { completion->complete(ok ? 0 : -EIO); }
            );
        } catch (...) {
            // Retire the registered poll through its normal completion path.
            completion->complete(-EIO);
        }
    });
    if (int err = co_await aw)
        RAWSTD_THROW_SYSTEM_ERROR(-err);
    _handle->require_healthy();
    co_return;
}

rawstd::Task<void> Backend::_read_bytes_async(
    uint64_t offset, void* buf, size_t len, uint64_t snap_gen
) {
    auto aw = make_callback_awaitable<rawlog::IoResult>(
        [this, offset, buf, len,
         snap_gen](std::function<void(rawlog::IoResult)> cb) {
            _handle->store->read_bytes_async(
                _io_adapter.get(), _bound_obj_id, offset, buf, len,
                std::move(cb), snap_gen
            );
        }
    );
    if (auto result = co_await aw; !result) {
        RAWSTD_THROW_SYSTEM_ERROR(result.error);
    }
    co_return;
}

bool Backend::device_faulted() const noexcept {
    return _handle && _handle->store->faulted();
}

rawstd::Task<void> Backend::close() {
    _bound = false;
    _io_adapter.reset();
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
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it == _handle->chunks.end()) {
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
                expected_state ? state : old_state, new_config, new_promised,
                new_accepted, identity
            );
            encoded.swap(it->second.meta_str);
            try {
                _handle->stage_chunk_meta_locked(it->first, it->second);
            } catch (...) {
                encoded.swap(it->second.meta_str);
                throw;
            }
        }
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

    std::lock_guard<std::mutex> lk(_handle->catalog_mu);
    _handle->require_healthy();

    // Group offsets by UUID (catalog map is already sorted by (id, offset))
    std::vector<ChunkGroup> all;
    for (const auto& [key, ce] : _handle->chunks) {
        if (!rawstd_uuid_is_nil(&id) && rawstd_uuid_cmp(&key.id, &id) != 0) {
            continue;
        }
        if (!rawstd_uuid_is_nil(&version_id)) {
            bool has_ver = false;
            for (const auto& ve : ce.versions) {
                if (rawstd_uuid_cmp(&ve.version_id, &version_id) == 0) {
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

    uint32_t au_size = _handle->store->config().au_size;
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
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto existing = _handle->chunks.find(key);
        if (existing != _handle->chunks.end()) {
            if (rawstd_uuid_is_nil(&idempotency_key) ||
                rawstd_uuid_cmp(
                    &existing->second.create_idem_key, &idempotency_key
                ) != 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EEXIST);
            }
            co_return;
        }
        auto pending = _handle->pending_creates.find(key);
        if (pending != _handle->pending_creates.end()) {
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
            obj_id = _handle->next_obj_id++;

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
            create_wake = ce.create_wake;
            ce.meta_str = rawstor::blk::Backend::meta_encode(
                RAWSTOR_OBJECT_SYNC_STATE_CLEAN, cfg, zero_ballot, zero_ballot,
                identity
            );

            if (!_handle->store->create_object(obj_id, stored_size_aus)) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            try {
                _handle->stage_chunk_meta_locked(key, ce, &create_seq);
                _handle->pending_creates.emplace(key, std::move(ce));
            } catch (...) {
                (void)_handle->store->delete_object(obj_id);
                throw;
            }
        }
    }
    if (retry_pending) {
        co_await create_wake->wait(_queue);
        _handle->require_healthy();
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        auto it = _handle->chunks.find(key);
        if (it == _handle->chunks.end() || it->second.obj_id != retry_obj_id ||
            rawstd_uuid_cmp(&it->second.create_idem_key, &idempotency_key) !=
                0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        co_return;
    }
    try {
        co_await _flush_async();
    } catch (...) {
        // A post-fsync compaction error cannot undo a durable catalog entry.
        if (!_handle->store->is_flushed(create_seq)) {
            {
                std::lock_guard<std::mutex> lk(_handle->catalog_mu);
                auto it = _handle->pending_creates.find(key);
                if (it != _handle->pending_creates.end() &&
                    it->second.obj_id == obj_id) {
                    _handle->pending_creates.erase(it);
                }
                (void)_handle->store->delete_object(obj_id);
            }
            try {
                create_wake->signal();
            } catch (...) {
            }
            throw;
        }
    }
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        auto it = _handle->pending_creates.find(key);
        if (it != _handle->pending_creates.end() &&
            it->second.obj_id == obj_id) {
            auto node = _handle->pending_creates.extract(it);
            node.mapped().create_wake.reset();
            _handle->chunks.insert(std::move(node));
        }
    }
    create_wake->signal();
    _handle->require_healthy();
    co_return;
}

rawstd::Task<void>
Backend::remove(const RawstdUUID&, const RawstdUUID& id, uint64_t offset) {
    co_await _handle->versions_lock.lock(_queue);
    std::lock_guard guard(_handle->versions_lock, std::adopt_lock);
    uint32_t obj_id = 0;
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it == _handle->chunks.end()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        if (!it->second.versions.empty()) {
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        }
        obj_id = it->second.obj_id;
    }
    if (!_handle->store->delete_object(obj_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it != _handle->chunks.end() && it->second.obj_id == obj_id)
            _handle->chunks.erase(it);
    }
    co_await _flush_async();
    co_return;
}

rawstd::Task<void> Backend::create_version(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset,
    const RawstdUUID& version_id
) {
    if (rawstd_uuid_is_nil(&version_id)) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    co_await _handle->versions_lock.lock(_queue);
    std::lock_guard guard(_handle->versions_lock, std::adopt_lock);
    uint32_t obj_id = 0;
    bool create = false;
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it == _handle->chunks.end()) {
            RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
        }
        auto vit = std::find_if(
            it->second.versions.begin(), it->second.versions.end(),
            [&](const VersionEntry& ve) {
                return rawstd_uuid_cmp(&ve.version_id, &version_id) == 0;
            }
        );
        create = vit == it->second.versions.end();
        obj_id = it->second.obj_id;
    }
    if (create) {
        uint64_t snap_gen = 0;
        if (!_handle->store->create_snapshot(obj_id, snap_gen)) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
        try {
            // versions_lock still excludes removal and duplicate creates.
            std::lock_guard<std::mutex> lk(_handle->catalog_mu);
            auto it = _handle->chunks.find(ChunkKey{id, offset});
            if (it == _handle->chunks.end() || it->second.obj_id != obj_id) {
                RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
            }
            auto& ce = it->second;
            ce.versions.push_back({version_id, snap_gen, ce.meta_str});
            try {
                _handle->stage_chunk_meta_locked(it->first, ce);
            } catch (...) {
                // A retry must not acknowledge an unstaged catalog entry.
                ce.versions.pop_back();
                throw;
            }
        } catch (...) {
            (void)_handle->store->delete_snapshot(obj_id, snap_gen);
            throw;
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
    co_await _handle->versions_lock.lock(_queue);
    std::lock_guard guard(_handle->versions_lock, std::adopt_lock);
    uint32_t obj_id = 0;
    uint64_t snap_gen = 0;
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it == _handle->chunks.end()) {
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
    }
    if (!_handle->store->delete_snapshot(obj_id, snap_gen)) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it != _handle->chunks.end() && it->second.obj_id == obj_id) {
            auto& vers = it->second.versions;
            auto vit = std::find_if(
                vers.begin(), vers.end(), [&](const VersionEntry& ve) {
                    return rawstd_uuid_cmp(&ve.version_id, &version_id) == 0 &&
                           ve.snap_gen == snap_gen;
                }
            );
            if (vit != vers.end()) {
                vers.erase(vit);
                _handle->stage_chunk_meta_locked(it->first, it->second);
            }
        }
    }
    co_await _flush_async();
    co_return;
}

rawstd::Task<std::vector<RawstdUUID>>
Backend::list_versions(const RawstdUUID& id, uint64_t offset) {
    std::lock_guard<std::mutex> lk(_handle->catalog_mu);
    _handle->require_healthy();
    auto it = _handle->chunks.find(ChunkKey{id, offset});
    if (it == _handle->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    std::vector<RawstdUUID> out;
    out.reserve(it->second.versions.size());
    for (const auto& ve : it->second.versions) {
        out.push_back(ve.version_id);
    }
    co_return out;
}

rawstd::Task<std::vector<RawstorObjectMeta>> Backend::meta(
    const RawstdUUID& id, uint64_t offset, const RawstdUUID& version_id
) {
    std::lock_guard<std::mutex> lk(_handle->catalog_mu);
    _handle->require_healthy();
    auto it = _handle->chunks.find(ChunkKey{id, offset});
    if (it == _handle->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (rawstd_uuid_is_nil(&version_id)) {
        co_return std::vector<RawstorObjectMeta>{
            decode_to_object_meta(it->second.meta_str)
        };
    }
    for (const auto& ve : it->second.versions) {
        if (rawstd_uuid_cmp(&ve.version_id, &version_id) == 0) {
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
    auto vote = "prepare/" + std::to_string(ballot.counter) + "/" +
                std::to_string(ballot.proposer);
    uint32_t obj_id = 0;
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it == _handle->chunks.end()) {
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
                it->second.meta_str, &old_state, &old_cfg, &old_prom, &old_acc,
                &identity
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
                try {
                    _handle->stage_chunk_meta_locked(it->first, it->second);
                } catch (...) {
                    encoded.swap(it->second.meta_str);
                    throw;
                }
                it->second.pending_vote = vote;
                m.promised = new_prom;
                m.accepted = old_acc;
                m.config = old_cfg;
            }
        }
    }
    co_await _flush_async();
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it != _handle->chunks.end() && it->second.obj_id == obj_id &&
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
    // Compare the entire request, including the next promise and value.
    auto vote = "accept/" + std::to_string(member_index) + "/" +
                rawstor::blk::Backend::meta_encode(
                    RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, next, ballot, {}
                );
    uint32_t obj_id = 0;
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        _handle->require_healthy();
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it == _handle->chunks.end()) {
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
                it->second.meta_str, &old_state, &old_cfg, &old_prom, &old_acc,
                &identity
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
                state.accept(ballot_from(ballot), config, ballot_from(next));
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
                try {
                    _handle->stage_chunk_meta_locked(it->first, it->second);
                } catch (...) {
                    encoded.swap(it->second.meta_str);
                    throw;
                }
                it->second.pending_vote = vote;
                m.promised = new_prom;
                m.accepted = new_acc;
                m.config = new_cfg;
            }
        }
    }
    co_await _flush_async();
    {
        std::lock_guard<std::mutex> lk(_handle->catalog_mu);
        auto it = _handle->chunks.find(ChunkKey{id, offset});
        if (it != _handle->chunks.end() && it->second.obj_id == obj_id &&
            it->second.pending_vote == vote) {
            it->second.pending_vote.clear();
        }
    }
    co_return true;
}

rawstd::Task<RawstorLocationInfo> Backend::info() {
    _handle->require_healthy();
    auto st = _handle->store->stats();
    uint64_t au = _handle->store->config().au_size;
    uint64_t total = _handle->store->config().total_bytes;
    uint64_t used = st.live_aus * au;
    RawstorLocationInfo li{};
    li.used = used;
    li.total = total;
    co_return li;
}

rawstd::Task<void> Backend::set_object(
    const RawstdUUID&, const RawstdUUID& id, uint64_t offset, int flags
) {
    if (_bound) {
        throw std::runtime_error("Object already set");
    }
    std::lock_guard<std::mutex> lk(_handle->catalog_mu);
    _handle->require_healthy();
    auto it = _handle->chunks.find(ChunkKey{id, offset});
    if (it == _handle->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (decode_to_object_meta(it->second.meta_str).member_role ==
        RAWSTOR_MEMBER_WITNESS) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    _bound_obj_id = it->second.obj_id;
    _bound_snap_gen = rawlog::kGenInfinity;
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
    std::lock_guard<std::mutex> lk(_handle->catalog_mu);
    _handle->require_healthy();
    auto it = _handle->chunks.find(ChunkKey{object_id, offset});
    if (it == _handle->chunks.end()) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    if (decode_to_object_meta(it->second.meta_str).member_role ==
        RAWSTOR_MEMBER_WITNESS) {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    for (const auto& ve : it->second.versions) {
        if (rawstd_uuid_cmp(&ve.version_id, &version_id) == 0) {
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

rawstd::Task<size_t> Backend::pread(void* buf, size_t size, uint64_t offset) {
    if (!_bound)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    _handle->require_healthy();
    if (offset >= _bound_size)
        co_return 0;
    size_t to_read = std::min<size_t>(size, _bound_size - offset);
    if (to_read == 0)
        co_return 0;

    if ((offset % rawlog::kBlockAlign) == 0 &&
        (to_read % rawlog::kBlockAlign) == 0) {
        auto plan = _handle->store->begin_direct_read(
            _bound_obj_id, offset, buf, to_read, _bound_snap_gen
        );
        using Status = rawlog::Store::DirectReadPlan::Status;
        if (plan.status == Status::Done) {
            co_return to_read;
        }
        if (plan.status == Status::Error) {
            RAWSTD_THROW_SYSTEM_ERROR(plan.error);
        }
        if (plan.status == Status::DiskRead) {
            bool io_ok = false;
            try {
                size_t n = co_await _queue.pread(
                    _handle->dev->fd(), buf, plan.bytes,
                    static_cast<off_t>(plan.disk_off)
                );
                io_ok = (n == plan.bytes);
            } catch (const std::system_error& e) {
                if (e.code().value() == ECANCELED) {
                    (void)plan.finish(false);
                    throw;
                }
                io_ok = false;
            }
            if (auto res = plan.finish(io_ok); !res) {
                RAWSTD_THROW_SYSTEM_ERROR(res.error);
            }
            co_return to_read;
        }
        co_await _read_bytes_async(offset, buf, to_read, _bound_snap_gen);
        co_return to_read;
    }

    uint64_t a_start = (offset / rawlog::kBlockAlign) * rawlog::kBlockAlign;
    uint64_t a_end =
        ((offset + to_read + rawlog::kBlockAlign - 1) / rawlog::kBlockAlign) *
        rawlog::kBlockAlign;
    rawlog::AlignedBuffer tmp(a_end - a_start, rawlog::kBlockAlign);
    co_await _read_bytes_async(
        a_start, tmp.ptr, a_end - a_start, _bound_snap_gen
    );
    std::memcpy(buf, tmp.bytes() + (offset - a_start), to_read);
    co_return to_read;
}

rawstd::Task<size_t>
Backend::preadv(iovec* iov, unsigned int niov, size_t size, uint64_t offset) {
    if (!_bound)
        RAWSTD_THROW_SYSTEM_ERROR(EBADF);
    _handle->require_healthy();
    size_t done = 0;
    for (unsigned int i = 0; i < niov && done < size; ++i) {
        size_t chunk = std::min(iov[i].iov_len, size - done);
        if (chunk == 0)
            continue;
        size_t n = co_await pread(iov[i].iov_base, chunk, offset + done);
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
    _handle->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    if (size == 0)
        co_return 0;

    rawlog::WriteResult result;
    if ((offset % rawlog::kBlockAlign) == 0 &&
        (size % rawlog::kBlockAlign) == 0) {
        if (auto fast = _handle->store->try_write_bytes(
                _bound_obj_id, offset, buf, size
            )) {
            result = *fast;
        } else {
            auto aw = make_callback_awaitable<rawlog::WriteResult>(
                [this, offset, buf,
                 size](std::function<void(rawlog::WriteResult)> cb) {
                    _handle->store->write_bytes_async(
                        _io_adapter.get(), _bound_obj_id, offset, buf, size,
                        std::move(cb)
                    );
                }
            );
            result = co_await aw;
        }
    } else {
        result = _handle->store->write_bytes(_bound_obj_id, offset, buf, size);
    }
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
    _handle->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    // Keep every logical block in a single write even if an iovec ends
    // inside it. Only copy blocks that cross vector boundaries.
    constexpr size_t block = rawlog::kBlockAlign;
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
    _handle->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    uint32_t au_size = _handle->store->config().au_size;
    uint64_t a_start = ((offset + au_size - 1) / au_size) * au_size;
    uint64_t a_end = ((offset + size) / au_size) * au_size;
    if (a_end > a_start) {
        uint32_t lba_au = static_cast<uint32_t>(a_start / au_size);
        uint32_t rem_aus = static_cast<uint32_t>((a_end - a_start) / au_size);
        while (rem_aus > 0) {
            uint16_t chunk =
                static_cast<uint16_t>(std::min<uint32_t>(rem_aus, 65000));
            if (!_handle->store->discard(_bound_obj_id, lba_au, chunk)) {
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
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
    _handle->require_healthy();
    if (offset > _bound_size || size > _bound_size - offset)
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);

    if (!unmap) {
        // Keep physical space allocated even for whole AUs.
        const std::vector<uint8_t> zeroes(std::min<size_t>(size, 1u << 20), 0);
        for (size_t pos = 0; pos < size;) {
            size_t n = std::min(size - pos, zeroes.size());
            if (n < size - pos)
                n -= (offset + pos + n) % rawlog::kBlockAlign;
            co_await pwrite(zeroes.data(), n, offset + pos, false, epoch);
            pos += n;
        }
        if (sync)
            co_await _flush_async();
        co_return size;
    }

    uint32_t au_size = _handle->store->config().au_size;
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

} // namespace raw
} // namespace rawstor
