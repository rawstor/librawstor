#include "ec_chunk.hpp"

#include <rawstd/endian.h>
#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>
#include <rawstd/iovec.h>
#include <rawstd/logging.h>
#include <rawstd/zero.h>

#include <algorithm>
#include <bit>
#include <cerrno>
#include <cstring>
#include <map>
#include <unordered_set>

namespace rawstor {

namespace {

constexpr uint32_t kBlockAlign = 4096;

// The final allocation unit belongs to the membership protocol. Keep it
// outside the stripe address space so undo, trim and rebuild never touch it.
struct Footer {
    uint64_t magic;
    uint64_t size;
    uint64_t generation;
    uint32_t members;
    uint32_t strip;
    uint32_t rotation;
    uint8_t k, m, index, clean;
    uint64_t checksum;
    uint8_t padding[EcConfig::footer_size - 48];
};
static_assert(sizeof(Footer) == EcConfig::footer_size);

Footer footer(
    const EcConfig& cfg, size_t i, uint64_t generation, uint32_t members,
    bool clean
) {
    Footer f{};
    f.magic = RAWSTD_LE64TOH(0x31524554534f4345ULL);
    f.size = RAWSTD_LE64TOH(cfg.logical_size);
    f.generation = RAWSTD_LE64TOH(generation);
    f.members = RAWSTD_LE32TOH(members);
    f.strip = RAWSTD_LE32TOH(cfg.strip_size);
    f.rotation = RAWSTD_LE32TOH(cfg.rotation_stripes);
    f.k = cfg.k;
    f.m = cfg.m;
    f.index = i;
    f.clean = clean;
    f.checksum =
        RAWSTD_LE64TOH(rawstd_hash_scalar(&f, offsetof(Footer, checksum)));
    return f;
}

rawstd::Task<void> write_footer(
    Backend& be, const EcConfig& cfg, size_t i, uint64_t generation,
    uint32_t members, bool clean
) {
    auto f = footer(cfg, i, generation, members, clean);
    if (co_await be.pwrite(&f, sizeof(f), cfg.shard_size(), true, 0) !=
        sizeof(f))
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

struct StripeLockGuard {
    rawstd::Gate* gate = nullptr;

    ~StripeLockGuard() {
        if (gate) {
            gate->end();
        }
    }
};

struct MultiStripeLockGuard {
    rawstd::Gate* gates[16] = {};
    size_t count = 0;

    ~MultiStripeLockGuard() {
        for (size_t i = count; i > 0; --i) {
            gates[i - 1]->end();
        }
    }
};

struct EcScratchBuf {
    std::unique_ptr<uint8_t[]> ptr;
    size_t cap = 0;

    static std::vector<std::pair<std::unique_ptr<uint8_t[]>, size_t>>& pool() {
        static thread_local std::vector<
            std::pair<std::unique_ptr<uint8_t[]>, size_t>>
            p;
        return p;
    }

    explicit EcScratchBuf(size_t need) {
        auto& p = pool();
        for (size_t i = p.size(); i > 0; --i) {
            if (p[i - 1].second >= need) {
                ptr = std::move(p[i - 1].first);
                cap = p[i - 1].second;
                p.erase(p.begin() + static_cast<ptrdiff_t>(i - 1));
                return;
            }
        }
        cap = std::max<size_t>(need, 262144);
        ptr = std::make_unique_for_overwrite<uint8_t[]>(cap);
    }

    ~EcScratchBuf() {
        if (!ptr || cap > 4 * 1024 * 1024)
            return;
        auto& p = pool();
        if (p.size() < 32) {
            p.emplace_back(std::move(ptr), cap);
        }
    }

    EcScratchBuf(const EcScratchBuf&) = delete;
    EcScratchBuf& operator=(const EcScratchBuf&) = delete;
};

} // namespace

EcChunk::EcChunk(
    rawio::Queue& queue, std::vector<rawstd::URI> uris, RawstdUUID id,
    EcConfig cfg
) :
    _queue(queue),
    _id(id),
    _cfg(cfg),
    _rs(cfg.k, cfg.m) {
    if (!_cfg.valid() || uris.size() != _cfg.total_shards()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    rawstd_uuid7_init(&_session_id);
    _shards.reserve(uris.size());
    for (auto& u : uris) {
        _shards.push_back({std::move(u), nullptr, 0, 0, false});
    }
}

uint8_t
EcChunk::_shard_for_slot(uint64_t stripe_idx, uint8_t slot) const noexcept {
    const uint8_t n = _cfg.total_shards();
    const uint64_t rot = (stripe_idx / _cfg.rotation_stripes) % n;
    return static_cast<uint8_t>((slot + rot) % n);
}

uint32_t EcChunk::alive_mask() const noexcept {
    uint32_t mask = 0;
    for (size_t i = 0; i < _shards.size(); ++i) {
        if (_shards[i].alive && _shards[i].backend) {
            mask |= (1u << i);
        }
    }
    return mask;
}

rawstd::Task<void> EcChunk::create(
    rawio::Queue& queue, const std::vector<rawstd::URI>& uris,
    const RawstdUUID& id, const EcConfig& cfg, const RawstdUUID& owner
) {
    if (!cfg.valid() || uris.size() != cfg.total_shards()) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    RawstdUUID eff_owner = owner;
    if (rawstd_uuid_is_nil(&eff_owner)) {
        rawstd_uuid7_init(&eff_owner);
    }
    RawstorObjectSpec sp{};
    sp.size = cfg.shard_size() + cfg.footer_size;
    sp.width = 1;
    sp.chunk_size = 0;

    co_await rawstd::gather(uris.size(), [&](size_t i) -> rawstd::Task<void> {
        auto be = co_await Backend::create(queue, uris[i], /*try_rdma=*/false);
        std::exception_ptr err;
        try {
            RawstdUUID idem{};
            rawstd_uuid7_init(&idem);
            co_await be->create(
                idem, id, static_cast<uint64_t>(i), sp, RAWSTOR_MEMBER_DATA,
                eff_owner
            );
            co_await be->set_object(idem, id, i, 0);
            co_await write_footer(
                *be, cfg, i, 1, UINT32_MAX >> (32 - cfg.total_shards()), true
            );
        } catch (...) {
            err = std::current_exception();
        }
        try {
            co_await be->close();
        } catch (...) {
        }
        if (err)
            std::rethrow_exception(err);
    });
}

rawstd::Task<void> EcChunk::_connect_shard(size_t idx) {
    auto& s = _shards[idx];
    if (s.backend) {
        co_return;
    }
    auto be = co_await Backend::create(_queue, s.uri, /*try_rdma=*/false);
    std::exception_ptr err;
    try {
        if (!rawstd_uuid_is_nil(&_version_id)) {
            co_await be->set_version(
                _session_id, _id, static_cast<uint64_t>(idx), _version_id
            );
        } else {
            co_await be->set_object(
                _session_id, _id, static_cast<uint64_t>(idx),
                _readonly ? RAWSTOR_READONLY : 0
            );
        }
    } catch (...) {
        err = std::current_exception();
    }
    if (err) {
        try {
            co_await be->close();
        } catch (...) {
        }
        std::rethrow_exception(err);
    }
    s.backend = std::move(be);
}

rawstd::Task<void> EcChunk::_close_shard(size_t idx) {
    auto& s = _shards[idx];
    s.alive = false;
    s.boot_id = 0;
    if (auto be = std::move(s.backend)) {
        try {
            co_await be->close();
        } catch (...) {
        }
    }
}

rawstd::Task<void> EcChunk::disconnect_shard(size_t shard_idx) {
    if (shard_idx >= _shards.size())
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    co_await _close_shard(shard_idx);
}

rawstd::Task<void> EcChunk::open(
    uint32_t initial_epoch, bool readonly, const RawstdUUID& version_id
) {
    _version_id = version_id;
    _readonly = readonly || !rawstd_uuid_is_nil(&version_id);
    _epoch = initial_epoch > 0 ? initial_epoch - 1 : 0;
    std::exception_ptr error;
    try {
        if (_readonly)
            co_await _load_members();
        else
            co_await recover();
    } catch (...) {
        error = std::current_exception();
    }
    if (error) {
        co_await close(false);
        std::rethrow_exception(error);
    }
}

rawstd::Task<void> EcChunk::close(bool clean) {
    std::exception_ptr error;
    if (clean && !_readonly && _members && !_needs_recover) {
        try {
            co_await flush();
            co_await _publish_members(alive_mask(), true);
        } catch (...) {
            error = std::current_exception();
        }
    }
    _members = 0;
    for (size_t i = 0; i < _shards.size(); ++i)
        co_await _close_shard(i);
    if (error)
        std::rethrow_exception(error);
}

rawstd::Task<void> EcChunk::_load_members() {
    const size_t n = _shards.size();
    std::vector<Footer> records(n);
    co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
        auto& s = _shards[i];
        auto& f = records[i];
        bool failed = false;
        try {
            co_await _connect_shard(i);
            if (co_await s.backend->pread(
                    &f, sizeof(f), _cfg.shard_size(), 0
                ) != sizeof(f))
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
        } catch (...) {
            failed = true;
        }
        if (failed) {
            co_await _close_shard(i);
            f = {};
        }
    });

    // Every admitted writer synchronously publishes on at least k members
    // before modifying stripes. Since k > m, every read quorum intersects it.
    _generation = 0;
    for (size_t i = 0; i < n; ++i) {
        if (!_shards[i].backend)
            continue;
        const auto& f = records[i];
        const uint64_t gen = RAWSTD_LE64TOH(f.generation);
        const auto expected =
            footer(_cfg, i, gen, RAWSTD_LE32TOH(f.members), f.clean);
        if (!gen || std::memcmp(&expected, &f, sizeof(f)) != 0)
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        _generation = std::max(_generation, gen);
    }
    _members = 0;
    for (const auto& f : records) {
        if (!_generation || RAWSTD_LE64TOH(f.generation) != _generation)
            continue;
        const uint32_t mask = RAWSTD_LE32TOH(f.members);
        if (!mask || (_members && mask != _members))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        if (_readonly && !f.clean)
            RAWSTD_THROW_SYSTEM_ERROR(EBUSY);
        _members = mask;
    }
    for (size_t i = 0; i < n; ++i)
        _shards[i].alive = _shards[i].backend && (_members & (1u << i));
    if (std::popcount(alive_mask()) < _cfg.k)
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
}

rawstd::Task<void> EcChunk::_publish_members(uint32_t members, bool clean) {
    if (std::popcount(members) < _cfg.k || _generation == UINT64_MAX)
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    ++_generation;
    co_await rawstd::gather(
        _shards.size(), [&](size_t i) -> rawstd::Task<void> {
            if (members & (1u << i))
                co_await write_footer(
                    *_shards[i].backend, _cfg, i, _generation, members, clean
                );
        }
    );
    _members = members;
}

uint32_t EcChunk::_write_mask() const {
    if (_needs_recover || !_members || alive_mask() != _members)
        RAWSTD_THROW_SYSTEM_ERROR(ESTALE);
    return _members;
}

rawstd::Task<void> EcChunk::_rebuild(uint32_t returning) {
    const size_t len = _cfg.strip_size;
    std::vector<uint8_t> data(len * _cfg.k);
    std::vector<uint8_t> output(len * _cfg.m);
    for (uint64_t off = 0; off < _cfg.shard_size(); off += len) {
        uint8_t present[32], missing[32];
        const uint8_t* inputs[32];
        uint8_t* outputs[32];
        uint8_t count = 0, lost = 0;
        for (uint8_t slot = 0; slot < _shards.size(); ++slot) {
            auto& sh = _shards[_shard_for_slot(off / len, slot)];
            if (sh.alive && count < _cfg.k) {
                auto* buf = data.data() + len * count;
                if (co_await sh.backend->pread(buf, len, off, 0) != len)
                    RAWSTD_THROW_SYSTEM_ERROR(EIO);
                inputs[count] = buf;
                present[count++] = slot;
            } else if (returning & (1u << _shard_for_slot(off / len, slot))) {
                outputs[lost] = output.data() + len * lost;
                missing[lost++] = slot;
            }
        }
        if (count != _cfg.k ||
            !_rs.decode(present, inputs, missing, outputs, lost, len))
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        for (uint8_t j = 0; j < lost; ++j) {
            auto& sh = _shards[_shard_for_slot(off / len, missing[j])];
            if (co_await sh.backend->pwrite(outputs[j], len, off, false, 0) !=
                len)
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }
    }
}

rawstd::Task<void> EcChunk::recover() {
    // C07: serialize concurrent recover() calls and drain all active stripe
    // writes before bumping epoch and querying undo logs.
    if (_readonly)
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    if (_recover_gate.running()) {
        co_await _recover_gate.settle();
        if (_needs_recover)
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        co_return;
    }
    _recover_gate.begin();
    StripeLockGuard recover_lock{&_recover_gate};

    for (auto& g : _stripe_gates) {
        while (g.running()) {
            co_await g.settle();
        }
    }

    const size_t n = _shards.size();
    _needs_recover = true;
    co_await _load_members();
    ++_epoch;
    if (_epoch == 0)
        _epoch = 1;

    std::vector<std::optional<EcUndoReport>> reports(n);

    auto query_all = [&]() -> rawstd::Task<uint32_t> {
        reports.assign(n, std::nullopt);
        co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
            bool failed = false;
            try {
                if (!_shards[i].backend)
                    co_return;
                auto rep = co_await _shards[i].backend->ec_undo_query(_epoch);
                _shards[i].boot_id = rep.boot_id;

                reports[i] = std::move(rep);
            } catch (...) {
                failed = true;
            }
            if (failed) {
                co_await _close_shard(i);
            }
        });
        uint32_t max_fenced = _epoch;
        for (size_t i = 0; i < n; ++i) {
            if (reports[i] && reports[i]->fenced_epoch > max_fenced) {
                max_fenced = reports[i]->fenced_epoch;
            }
        }
        co_return max_fenced;
    };

    uint32_t max_fenced = co_await query_all();
    if (max_fenced > _epoch) {
        _epoch = max_fenced + 1;
        (void)co_await query_all();
    }

    const uint32_t amask = alive_mask();
    if (static_cast<unsigned>(std::popcount(amask)) < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    co_await _publish_members(amask, false);
    uint32_t returning = 0;
    // Invariant 5: durable cumulative trimmed_seq across reachable shards.
    uint64_t max_trimmed = 0;
    uint64_t max_seen_seq = 0;
    struct SeqInfo {
        uint32_t write_set = 0;
        uint32_t present_mask = 0;
        std::unordered_set<uint64_t> stripes;
    };
    std::map<uint64_t, SeqInfo> seqs;

    for (size_t i = 0; i < n; ++i) {
        if (!reports[i])
            continue;
        if (!_shards[i].alive) {
            returning |= 1u << i;
            for (const auto& e : reports[i]->entries)
                max_seen_seq = std::max(max_seen_seq, e.seq);
            max_seen_seq = std::max(max_seen_seq, reports[i]->trimmed_seq);
            reports[i].reset();
            continue;
        }
        max_trimmed = std::max(max_trimmed, reports[i]->trimmed_seq);
        max_seen_seq = std::max(max_seen_seq, reports[i]->trimmed_seq);
    }

    const uint32_t strip_aus = _cfg.strip_size / kBlockAlign;
    for (size_t i = 0; i < n; ++i) {
        if (!reports[i])
            continue;
        for (const auto& e : reports[i]->entries) {
            max_seen_seq = std::max(max_seen_seq, e.seq);
            if (e.seq <= max_trimmed)
                continue;
            auto& info = seqs[e.seq];
            info.write_set = e.write_set;
            info.present_mask |= (1u << i);
            const uint64_t s0 = e.lba_au / strip_aus;
            const uint64_t s1 = (e.lba_au + e.len_aus - 1) / strip_aus;
            for (uint64_t s = s0; s <= s1; ++s) {
                info.stripes.insert(s);
            }
        }
    }

    // Invariant 2: per-stripe cascade rollback.
    std::unordered_set<uint64_t> bad_stripes;
    std::vector<uint64_t> rollback_seqs;
    uint64_t max_kept = max_trimmed;

    for (const auto& [seq, info] : seqs) {
        const uint32_t expected_alive = info.write_set & amask;
        bool incomplete =
            (info.present_mask & expected_alive) != expected_alive;
        bool cascaded = false;
        for (uint64_t s : info.stripes) {
            if (bad_stripes.contains(s)) {
                cascaded = true;
                break;
            }
        }
        if (incomplete || cascaded) {
            rollback_seqs.push_back(seq);
            for (uint64_t s : info.stripes) {
                bad_stripes.insert(s);
            }
        } else {
            max_kept = std::max(max_kept, seq);
        }
    }

    // Issue rollbacks in strictly descending seq order per shard, running all
    // shards in parallel (no cross-shard barrier between rollback seqs), then
    // FSYNC + advance trimmed_seq to max_kept (Invariant 4).
    std::sort(rollback_seqs.rbegin(), rollback_seqs.rend());
    if (!rollback_seqs.empty()) {
        co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
            if (!_shards[i].alive || !_shards[i].backend) {
                co_return;
            }
            for (uint64_t rseq : rollback_seqs) {
                if (!(seqs[rseq].present_mask & (1u << i))) {
                    continue;
                }
                co_await _shards[i].backend->ec_rollback(
                    _epoch, rseq, 0, false
                );
            }
        });
    }

    // No member may advance trim until all rollbacks have succeeded.
    co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
        if (_shards[i].alive)
            co_await _shards[i].backend->ec_rollback(_epoch, 0, max_kept, true);
    });
    if (returning) {
        co_await _rebuild(returning);
        for (size_t i = 0; i < n; ++i) {
            if (returning & (1u << i))
                co_await _shards[i].backend->ec_rollback(
                    _epoch, 0, max_seen_seq, true
                );
        }
        co_await _publish_members(amask | returning, false);
        for (size_t i = 0; i < n; ++i)
            _shards[i].alive = (_members & (1u << i)) != 0;
    }
    _durable_trimmed_seq = max_kept;
    for (auto& s : _shards) {
        s.sent_trimmed_seq = max_kept;
    }
    _next_seq = std::max(max_seen_seq, max_kept) + 1;
    _next_durable_seq = _next_seq;
    _durable_seqs.clear();
    _buffered_seqs.clear();
    _buffered_undo_bytes = 0;
    _needs_recover = false;
}

uint64_t EcChunk::_piggyback_trimmed_seq(size_t shard_idx) noexcept {
    auto& s = _shards[shard_idx];
    if (_durable_trimmed_seq >= s.sent_trimmed_seq + 16) {
        s.sent_trimmed_seq = _durable_trimmed_seq;
        return _durable_trimmed_seq;
    }
    return 0;
}

void EcChunk::_mark_seq_durable(uint64_t seq) {
    if (seq < _next_durable_seq) {
        return;
    }
    _durable_seqs.insert(seq);
    while (!_durable_seqs.empty() &&
           *_durable_seqs.begin() == _next_durable_seq) {
        _durable_trimmed_seq = _next_durable_seq;
        _durable_seqs.erase(_durable_seqs.begin());
        ++_next_durable_seq;
    }
}

rawstd::Task<void> EcChunk::_read_strip_slice(
    uint64_t stripe_idx, uint8_t data_slot, uint32_t in_strip, uint32_t len,
    void* out, bool lock_stripe
) {
    const uint64_t shard_off = stripe_idx * _cfg.strip_size + in_strip;
    const uint8_t d_shard = _shard_for_slot(stripe_idx, data_slot);

    // Fast healthy read: 1 OST read, 0 parity I/O.
    if (_shards[d_shard].alive && _shards[d_shard].backend) {
        bool failed = false;
        try {
            size_t got = co_await _shards[d_shard].backend->pread(
                out, len, shard_off, 0
            );
            if (got == len) {
                co_return;
            }
            failed = true;
        } catch (...) {
            failed = true;
        }
        if (failed) {
            co_await _close_shard(d_shard);
        }
    }

    // Degraded read: serialize against concurrent writes on this stripe (C02)
    // so RS decode never mixes new data with stale parity, then read k
    // surviving shards in parallel and reconstruct. Skip locking when already
    // called from _write_partial_stripe which holds this stripe's gate.
    StripeLockGuard lock{};
    if (lock_stripe) {
        auto& gate = _stripe_gates[stripe_idx & (kStripeGates - 1)];
        while (gate.running()) {
            co_await gate.settle();
        }
        gate.begin();
        lock.gate = &gate;
    }

    const uint8_t n = _cfg.total_shards();
    std::vector<uint8_t> surv_slots;
    surv_slots.reserve(_cfg.k);
    for (uint8_t slot = 0; slot < n && surv_slots.size() < _cfg.k; ++slot) {
        const uint8_t sh = _shard_for_slot(stripe_idx, slot);
        if (_shards[sh].alive && _shards[sh].backend) {
            surv_slots.push_back(slot);
        }
    }
    if (surv_slots.size() < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    std::vector<std::vector<uint8_t>> bufs(
        surv_slots.size(), std::vector<uint8_t>(len, 0)
    );
    std::vector<bool> ok(surv_slots.size(), false);

    co_await rawstd::gather(
        surv_slots.size(), [&](size_t idx) -> rawstd::Task<void> {
            const uint8_t sh = _shard_for_slot(stripe_idx, surv_slots[idx]);
            bool failed = false;
            try {
                size_t got = co_await _shards[sh].backend->pread(
                    bufs[idx].data(), len, shard_off, 0
                );
                ok[idx] = (got == len);
                failed = !ok[idx];
            } catch (...) {
                failed = true;
                ok[idx] = false;
            }
            if (failed) {
                co_await _close_shard(sh);
            }
        }
    );

    // If any of the k reads failed, try remaining alive shards.
    std::vector<uint8_t> good_slots;
    std::vector<const uint8_t*> good_ptrs;
    std::vector<std::vector<uint8_t>> extra_bufs;
    good_slots.reserve(_cfg.k);
    good_ptrs.reserve(_cfg.k);
    for (size_t idx = 0; idx < surv_slots.size(); ++idx) {
        if (ok[idx]) {
            good_slots.push_back(surv_slots[idx]);
            good_ptrs.push_back(bufs[idx].data());
        }
    }
    if (good_slots.size() < _cfg.k) {
        for (uint8_t slot = 0; slot < n && good_slots.size() < _cfg.k; ++slot) {
            if (std::find(surv_slots.begin(), surv_slots.end(), slot) !=
                surv_slots.end())
                continue;
            const uint8_t sh = _shard_for_slot(stripe_idx, slot);
            if (!_shards[sh].alive || !_shards[sh].backend)
                continue;
            extra_bufs.emplace_back(len, 0);
            bool failed = false;
            try {
                size_t got = co_await _shards[sh].backend->pread(
                    extra_bufs.back().data(), len, shard_off, 0
                );
                if (got == len) {
                    good_slots.push_back(slot);
                    good_ptrs.push_back(extra_bufs.back().data());
                } else {
                    failed = true;
                }
            } catch (...) {
                failed = true;
            }
            if (failed) {
                co_await _close_shard(sh);
            }
        }
    }
    if (good_slots.size() < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    uint8_t* out_ptrs[1] = {static_cast<uint8_t*>(out)};
    const uint8_t missing[1] = {data_slot};
    if (!_rs.decode(
            good_slots.data(), good_ptrs.data(), missing, out_ptrs, 1, len
        )) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
}

rawstd::Task<size_t> EcChunk::pread(void* buf, size_t size, uint64_t offset) {
    if (offset > _cfg.logical_size || size > _cfg.logical_size - offset) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if ((offset % kBlockAlign) != 0 || (size % kBlockAlign) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (size == 0)
        co_return 0;
    if (_needs_recover && !_readonly) {
        co_await recover();
    }

    auto* out = static_cast<uint8_t*>(buf);
    const uint64_t stripe_bytes = _cfg.stripe_bytes();

    // Fast path: single-strip healthy read (100% of 4K random reads) without
    // extra nested coroutine allocation.
    {
        const uint64_t stripe_idx = offset / stripe_bytes;
        const uint64_t in_stripe = offset % stripe_bytes;
        const uint8_t data_slot =
            static_cast<uint8_t>(in_stripe / _cfg.strip_size);
        const uint32_t in_strip =
            static_cast<uint32_t>(in_stripe % _cfg.strip_size);
        if (size <= _cfg.strip_size - in_strip) {
            const uint8_t d_shard = _shard_for_slot(stripe_idx, data_slot);
            if (_shards[d_shard].alive && _shards[d_shard].backend) {
                bool failed = false;
                try {
                    const uint64_t shard_off =
                        stripe_idx * _cfg.strip_size + in_strip;
                    size_t got = co_await _shards[d_shard].backend->pread(
                        out, size, shard_off, 0
                    );
                    if (got == size) {
                        co_return size;
                    }
                    failed = true;
                } catch (...) {
                    failed = true;
                }
                if (failed) {
                    co_await _close_shard(d_shard);
                }
            }
            co_await _read_strip_slice(
                stripe_idx, data_slot, in_strip, static_cast<uint32_t>(size),
                out
            );
            co_return size;
        }
    }

    // Coalesced healthy multi-stripe read fast path: when aligned to whole
    // stripes and >= 2 stripes span rotation windows, issue 1 big pread per
    // data shard per rotation window (all windows in parallel = 1 RTT even
    // across rotation boundaries!) and deinterleave into out.
    if (size >= 2 * stripe_bytes && (offset % stripe_bytes) == 0 &&
        (size % stripe_bytes) == 0) {
        const uint32_t ssz = _cfg.strip_size;
        struct ReadWin {
            uint64_t s0;
            uint32_t cnt;
            size_t byte_off;
        };
        std::vector<ReadWin> wins;
        {
            uint64_t s0 = offset / stripe_bytes;
            uint64_t rem_stripes = size / stripe_bytes;
            size_t byte_off = 0;
            while (rem_stripes > 0) {
                const uint64_t rot_rem =
                    _cfg.rotation_stripes - (s0 % _cfg.rotation_stripes);
                const uint32_t cnt = static_cast<uint32_t>(
                    std::min<uint64_t>({rem_stripes, rot_rem, 16ULL})
                );
                wins.push_back({s0, cnt, byte_off});
                s0 += cnt;
                rem_stripes -= cnt;
                byte_off += static_cast<size_t>(cnt) * stripe_bytes;
            }
        }

        auto run_win = [&](const ReadWin& w) -> rawstd::Task<bool> {
            for (uint8_t d = 0; d < _cfg.k; ++d) {
                const uint8_t sh = _shard_for_slot(w.s0, d);
                if (!_shards[sh].alive || !_shards[sh].backend) {
                    co_return false;
                }
            }
            const size_t shard_len = static_cast<size_t>(w.cnt) * ssz;
            EcScratchBuf scratch(static_cast<size_t>(_cfg.k) * shard_len);
            const uint64_t shard_off = w.s0 * ssz;
            bool ok_arr[32] = {};

            co_await rawstd::gather(
                _cfg.k, [&](size_t d) -> rawstd::Task<void> {
                    const uint8_t sh =
                        _shard_for_slot(w.s0, static_cast<uint8_t>(d));
                    uint8_t* sbuf = scratch.ptr.get() + d * shard_len;
                    bool failed = false;
                    try {
                        size_t got = co_await _shards[sh].backend->pread(
                            sbuf, shard_len, shard_off, 0
                        );
                        if (got == shard_len) {
                            ok_arr[d] = true;
                        } else {
                            failed = true;
                        }
                    } catch (...) {
                        failed = true;
                    }
                    if (failed) {
                        co_await _close_shard(sh);
                    }
                }
            );

            for (uint8_t d = 0; d < _cfg.k; ++d) {
                if (!ok_arr[d]) {
                    co_return false;
                }
            }
            uint8_t* dst = out + w.byte_off;
            for (uint32_t j = 0; j < w.cnt; ++j) {
                for (uint8_t d = 0; d < _cfg.k; ++d) {
                    std::memcpy(
                        dst + (static_cast<size_t>(j) * _cfg.k + d) * ssz,
                        scratch.ptr.get() + static_cast<size_t>(d) * shard_len +
                            static_cast<size_t>(j) * ssz,
                        ssz
                    );
                }
            }
            co_return true;
        };

        bool all_ok = true;
        if (wins.size() == 1) {
            all_ok = co_await run_win(wins[0]);
        } else {
            std::vector<uint8_t> win_ok(wins.size(), 0);
            co_await rawstd::gather(
                wins.size(), [&](size_t wi) -> rawstd::Task<void> {
                    win_ok[wi] = (co_await run_win(wins[wi])) ? 1 : 0;
                }
            );
            for (uint8_t ok : win_ok) {
                if (!ok) {
                    all_ok = false;
                    break;
                }
            }
        }
        if (all_ok) {
            co_return size;
        }
    }

    // Multi-strip read: fan out all strip slices in parallel (1 RTT instead of
    // N serial RTTs for 128 KiB / 1 MiB sequential reads).
    struct StripSlice {
        uint64_t stripe_idx;
        uint8_t data_slot;
        uint32_t in_strip;
        uint32_t len;
        uint8_t* dst;
    };
    StripSlice stack_reqs[64];
    std::vector<StripSlice> heap_reqs;
    size_t n_reqs = 0;

    size_t done = 0;
    while (done < size) {
        const uint64_t cur = offset + done;
        const uint64_t stripe_idx = cur / stripe_bytes;
        const uint64_t in_stripe = cur % stripe_bytes;
        const uint8_t data_slot =
            static_cast<uint8_t>(in_stripe / _cfg.strip_size);
        const uint32_t in_strip =
            static_cast<uint32_t>(in_stripe % _cfg.strip_size);
        const uint32_t chunk = static_cast<uint32_t>(
            std::min<uint64_t>(size - done, _cfg.strip_size - in_strip)
        );
        StripSlice req{stripe_idx, data_slot, in_strip, chunk, out + done};
        if (heap_reqs.empty() && n_reqs < std::size(stack_reqs)) {
            stack_reqs[n_reqs++] = req;
        } else {
            if (heap_reqs.empty()) {
                heap_reqs.assign(stack_reqs, stack_reqs + n_reqs);
            }
            heap_reqs.push_back(req);
            ++n_reqs;
        }
        done += chunk;
    }

    const StripSlice* reqs = heap_reqs.empty() ? stack_reqs : heap_reqs.data();
    co_await rawstd::gather(n_reqs, [&](size_t i) -> rawstd::Task<void> {
        const auto& r = reqs[i];
        co_await _read_strip_slice(
            r.stripe_idx, r.data_slot, r.in_strip, r.len, r.dst
        );
    });
    co_return size;
}

rawstd::Task<bool> EcChunk::_read_coalesced_window_iov(
    uint64_t s0, uint32_t cnt, iovec* iov, unsigned int niov,
    size_t iov_byte_off
) {
    for (uint8_t d = 0; d < _cfg.k; ++d) {
        const uint8_t sh = _shard_for_slot(s0, d);
        if (!_shards[sh].alive || !_shards[sh].backend) {
            co_return false;
        }
    }

    const uint32_t ssz = _cfg.strip_size;
    const size_t shard_len = static_cast<size_t>(cnt) * ssz;

    // Advance cursor to iov_byte_off.
    unsigned int cur_idx = 0;
    size_t cur_off = 0;
    size_t skip = iov_byte_off;
    while (skip > 0 && cur_idx < niov) {
        if (skip < iov[cur_idx].iov_len) {
            cur_off = skip;
            skip = 0;
        } else {
            skip -= iov[cur_idx].iov_len;
            ++cur_idx;
        }
    }
    if (skip > 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    // Partition [iov_byte_off, iov_byte_off + cnt * stripe_bytes) directly
    // into k per-shard iovec lists in a single linear pass — zero bounce
    // buffers, zero deinterleave copies.
    std::vector<iovec> shard_iovs[32];
    const size_t approx_per_shard =
        std::max<size_t>(cnt, (niov / _cfg.k) + cnt);
    for (uint8_t d = 0; d < _cfg.k; ++d) {
        shard_iovs[d].reserve(approx_per_shard);
    }
    for (uint32_t j = 0; j < cnt; ++j) {
        for (uint8_t d = 0; d < _cfg.k; ++d) {
            size_t need = ssz;
            while (need > 0) {
                if (cur_idx >= niov) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                const size_t avail = iov[cur_idx].iov_len - cur_off;
                const size_t take = std::min(need, avail);
                if (take > 0) {
                    shard_iovs[d].push_back({
                        static_cast<uint8_t*>(iov[cur_idx].iov_base) + cur_off,
                        take,
                    });
                    cur_off += take;
                    need -= take;
                }
                if (cur_off == iov[cur_idx].iov_len) {
                    ++cur_idx;
                    cur_off = 0;
                }
            }
        }
    }

    const uint64_t shard_off = s0 * ssz;
    bool ok_arr[32] = {};
    co_await rawstd::gather(_cfg.k, [&](size_t d) -> rawstd::Task<void> {
        const uint8_t sh = _shard_for_slot(s0, static_cast<uint8_t>(d));
        bool failed = false;
        try {
            size_t got = co_await _shards[sh].backend->preadv(
                shard_iovs[d].data(),
                static_cast<unsigned int>(shard_iovs[d].size()), shard_len,
                shard_off, 0
            );
            if (got == shard_len) {
                ok_arr[d] = true;
            } else {
                failed = true;
            }
        } catch (...) {
            failed = true;
        }
        if (failed) {
            co_await _close_shard(sh);
        }
    });

    for (uint8_t d = 0; d < _cfg.k; ++d) {
        if (!ok_arr[d]) {
            co_return false;
        }
    }
    co_return true;
}

rawstd::Task<size_t>
EcChunk::preadv(iovec* iov, unsigned int niov, size_t size, uint64_t offset) {
    if (offset > _cfg.logical_size || size > _cfg.logical_size - offset) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if ((offset % kBlockAlign) != 0 || (size % kBlockAlign) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (size == 0) {
        co_return 0;
    }
    if (niov == 1 && iov[0].iov_len >= size) {
        co_return co_await pread(iov[0].iov_base, size, offset);
    }
    if (_needs_recover && !_readonly) {
        co_await recover();
    }

    const uint64_t stripe_bytes = _cfg.stripe_bytes();

    // Fast path 1: single-strip healthy read directly into caller's iovec.
    {
        const uint64_t stripe_idx = offset / stripe_bytes;
        const uint64_t in_stripe = offset % stripe_bytes;
        const uint8_t data_slot =
            static_cast<uint8_t>(in_stripe / _cfg.strip_size);
        const uint32_t in_strip =
            static_cast<uint32_t>(in_stripe % _cfg.strip_size);
        if (size <= _cfg.strip_size - in_strip) {
            const uint8_t d_shard = _shard_for_slot(stripe_idx, data_slot);
            if (_shards[d_shard].alive && _shards[d_shard].backend) {
                bool failed = false;
                try {
                    const uint64_t shard_off =
                        stripe_idx * _cfg.strip_size + in_strip;
                    size_t got = co_await _shards[d_shard].backend->preadv(
                        iov, niov, size, shard_off, 0
                    );
                    if (got == size) {
                        co_return size;
                    }
                    failed = true;
                } catch (...) {
                    failed = true;
                }
                if (failed) {
                    co_await _close_shard(d_shard);
                }
            }
            alignas(64) uint8_t stack_buf[16384];
            std::optional<EcScratchBuf> heap_buf;
            uint8_t* tmp = stack_buf;
            if (size > sizeof(stack_buf)) {
                heap_buf.emplace(size);
                tmp = heap_buf->ptr.get();
            }
            co_await _read_strip_slice(
                stripe_idx, data_slot, in_strip, static_cast<uint32_t>(size),
                tmp
            );
            rawstd_iovec_from_buf(iov, niov, 0, tmp, size);
            co_return size;
        }
    }

    // Fast path 2: coalesced multi-stripe read directly into caller's iovec
    // (1 copy from rawio stream -> guest iov, 0 intermediate buffers; multiple
    // rotation windows run in parallel in 1 RTT).
    if (size >= 2 * stripe_bytes && (offset % stripe_bytes) == 0 &&
        (size % stripe_bytes) == 0) {
        struct ReadWin {
            uint64_t s0;
            uint32_t cnt;
            size_t iov_byte_off;
        };
        std::vector<ReadWin> wins;
        {
            uint64_t s0 = offset / stripe_bytes;
            uint64_t rem_stripes = size / stripe_bytes;
            size_t iov_byte_off = 0;
            while (rem_stripes > 0) {
                const uint64_t rot_rem =
                    _cfg.rotation_stripes - (s0 % _cfg.rotation_stripes);
                const uint32_t cnt = static_cast<uint32_t>(
                    std::min<uint64_t>({rem_stripes, rot_rem, 16ULL})
                );
                wins.push_back({s0, cnt, iov_byte_off});
                s0 += cnt;
                rem_stripes -= cnt;
                iov_byte_off += static_cast<size_t>(cnt) * stripe_bytes;
            }
        }

        bool all_ok = true;
        if (wins.size() == 1) {
            all_ok = co_await _read_coalesced_window_iov(
                wins[0].s0, wins[0].cnt, iov, niov, wins[0].iov_byte_off
            );
        } else {
            std::vector<uint8_t> win_ok(wins.size(), 0);
            co_await rawstd::gather(
                wins.size(), [&](size_t wi) -> rawstd::Task<void> {
                    win_ok[wi] = (co_await _read_coalesced_window_iov(
                                     wins[wi].s0, wins[wi].cnt, iov, niov,
                                     wins[wi].iov_byte_off
                                 ))
                                     ? 1
                                     : 0;
                }
            );
            for (uint8_t ok : win_ok) {
                if (!ok) {
                    all_ok = false;
                    break;
                }
            }
        }
        if (all_ok) {
            co_return size;
        }
    }

    // Fallback (unaligned multi-strip or degraded): bounce through pread().
    EcScratchBuf bounce(size);
    co_await pread(bounce.ptr.get(), size, offset);
    rawstd_iovec_from_buf(iov, niov, 0, bounce.ptr.get(), size);
    co_return size;
}

rawstd::Task<void> EcChunk::_write_full_stripes_coalesced(
    uint64_t s0, uint32_t cnt, const uint8_t* data, bool sync
) {
    const uint32_t amask = _write_mask();
    if (static_cast<unsigned>(std::popcount(amask)) < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    const uint32_t ssz = _cfg.strip_size;
    const size_t shard_len = static_cast<size_t>(cnt) * ssz;
    const uint8_t n = _cfg.total_shards();

    // Only allocate parity buffers (m * shard_len); data shards are sent
    // directly from `data` via gather iovecs (zero 1 MiB deinterleave copy!).
    EcScratchBuf parity_buf(static_cast<size_t>(_cfg.m) * shard_len);
    uint8_t* parity_ptrs[32];
    for (uint8_t p = 0; p < _cfg.m; ++p) {
        parity_ptrs[p] =
            parity_buf.ptr.get() + static_cast<size_t>(p) * shard_len;
    }

    // Encode RS one stripe at a time so each stripe's inputs+outputs stay
    // L2-cache hot (~96 KiB instead of thrashing 1.5 MiB).
    for (uint32_t j = 0; j < cnt; ++j) {
        const uint8_t* s_data[32];
        uint8_t* s_parity[32];
        const uint8_t* stripe_base =
            data + static_cast<size_t>(j) * _cfg.k * ssz;
        for (uint8_t d = 0; d < _cfg.k; ++d) {
            s_data[d] = stripe_base + static_cast<size_t>(d) * ssz;
        }
        for (uint8_t p = 0; p < _cfg.m; ++p) {
            s_parity[p] = parity_ptrs[p] + static_cast<size_t>(j) * ssz;
        }
        _rs.encode_full(s_data, s_parity, ssz);
    }

    // Build per-data-shard gather iovecs (cnt <= 16 entries per shard).
    iovec data_iovs[32][16];
    for (uint8_t d = 0; d < _cfg.k; ++d) {
        for (uint32_t j = 0; j < cnt; ++j) {
            data_iovs[d][j] = {
                const_cast<uint8_t*>(
                    data + (static_cast<size_t>(j) * _cfg.k + d) * ssz
                ),
                ssz,
            };
        }
    }

    const uint64_t seq = _next_seq++;
    const uint64_t shard_off = s0 * ssz;
    int errors[32] = {};

    co_await rawstd::gather(n, [&](size_t slot) -> rawstd::Task<void> {
        const uint8_t sh = _shard_for_slot(s0, static_cast<uint8_t>(slot));
        if (!(amask & (1u << sh))) {
            co_return;
        }
        const uint64_t trimmed = _piggyback_trimmed_seq(sh);
        int err = 0;
        try {
            if (slot < _cfg.k) {
                const bool z =
                    rawstd_iov_is_zero(data_iovs[slot], cnt, shard_len);
                co_await _shards[sh].backend->ec_writev(
                    z ? nullptr : data_iovs[slot], z ? 0 : cnt, shard_len,
                    shard_off, _epoch, seq, amask, trimmed, _shards[sh].boot_id,
                    sync, z
                );
            } else {
                const uint8_t* payload = parity_ptrs[slot - _cfg.k];
                const bool z = rawstd_buffer_is_zero(payload, shard_len);
                co_await _shards[sh].backend->ec_write(
                    z ? nullptr : payload, shard_len, shard_off, _epoch, seq,
                    amask, trimmed, _shards[sh].boot_id, sync, z
                );
            }
        } catch (const std::system_error& e) {
            err = e.code().value();
        } catch (...) {
            err = EIO;
        }
        if (err != 0) {
            errors[sh] = err;
            co_await _close_shard(sh);
        }
    });

    for (uint8_t i = 0; i < n; ++i) {
        if (errors[i] != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(errors[i]);
        }
    }
    if (sync) {
        _mark_seq_durable(seq);
    } else {
        _buffered_seqs.push_back(seq);
        _buffered_undo_bytes += shard_len;
    }
}

rawstd::Task<void> EcChunk::_write_full_stripes_coalesced_iov(
    uint64_t s0, uint32_t cnt, const iovec* iov, unsigned int niov,
    size_t iov_byte_off, bool sync
) {
    const uint32_t amask = _write_mask();
    if (static_cast<unsigned>(std::popcount(amask)) < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    const uint32_t ssz = _cfg.strip_size;
    const size_t shard_len = static_cast<size_t>(cnt) * ssz;
    const uint8_t n = _cfg.total_shards();

    unsigned int cur_idx = 0;
    size_t cur_off = 0;
    size_t skip = iov_byte_off;
    while (skip > 0 && cur_idx < niov) {
        if (skip < iov[cur_idx].iov_len) {
            cur_off = skip;
            skip = 0;
        } else {
            skip -= iov[cur_idx].iov_len;
            ++cur_idx;
        }
    }
    if (skip > 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }

    EcScratchBuf parity_buf(static_cast<size_t>(_cfg.m) * shard_len);
    uint8_t* parity_ptrs[32];
    for (uint8_t p = 0; p < _cfg.m; ++p) {
        parity_ptrs[p] =
            parity_buf.ptr.get() + static_cast<size_t>(p) * shard_len;
    }

    // Partition [iov_byte_off, iov_byte_off + cnt * stripe_bytes) into k
    // per-shard gather iovec lists and encode RS parity directly from the
    // caller's iovecs one stripe at a time — zero bounce copy.
    std::vector<iovec> shard_iovs[32];
    const size_t approx_per_shard =
        std::max<size_t>(cnt, (niov / _cfg.k) + cnt);
    for (uint8_t d = 0; d < _cfg.k; ++d) {
        shard_iovs[d].reserve(approx_per_shard);
    }

    for (uint32_t j = 0; j < cnt; ++j) {
        size_t s_start[32];
        for (uint8_t d = 0; d < _cfg.k; ++d) {
            s_start[d] = shard_iovs[d].size();
            size_t need = ssz;
            while (need > 0) {
                if (cur_idx >= niov) {
                    RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
                }
                const size_t avail = iov[cur_idx].iov_len - cur_off;
                const size_t take = std::min(need, avail);
                if (take > 0) {
                    shard_iovs[d].push_back({
                        static_cast<uint8_t*>(iov[cur_idx].iov_base) + cur_off,
                        take,
                    });
                    cur_off += take;
                    need -= take;
                }
                if (cur_off == iov[cur_idx].iov_len) {
                    ++cur_idx;
                    cur_off = 0;
                }
            }
        }

        size_t d_idx[32];
        size_t d_off[32];
        for (uint8_t d = 0; d < _cfg.k; ++d) {
            d_idx[d] = s_start[d];
            d_off[d] = 0;
        }
        size_t done = 0;
        while (done < ssz) {
            size_t step = ssz - done;
            const uint8_t* s_data[32];
            for (uint8_t d = 0; d < _cfg.k; ++d) {
                const auto& iv = shard_iovs[d][d_idx[d]];
                const size_t avail = iv.iov_len - d_off[d];
                s_data[d] = static_cast<const uint8_t*>(iv.iov_base) + d_off[d];
                if (avail < step) {
                    step = avail;
                }
            }
            uint8_t* s_parity[32];
            for (uint8_t p = 0; p < _cfg.m; ++p) {
                s_parity[p] =
                    parity_ptrs[p] + static_cast<size_t>(j) * ssz + done;
            }
            _rs.encode_full(s_data, s_parity, step);
            done += step;
            for (uint8_t d = 0; d < _cfg.k; ++d) {
                d_off[d] += step;
                if (d_off[d] == shard_iovs[d][d_idx[d]].iov_len) {
                    ++d_idx[d];
                    d_off[d] = 0;
                }
            }
        }
    }

    // Guard sendmsg IOV_MAX (1024 on Linux) if a caller passes tiny iovecs.
    std::optional<EcScratchBuf> dense_bufs[32];
    const uint8_t* dense_ptrs[32] = {};
    for (uint8_t d = 0; d < _cfg.k; ++d) {
        if (shard_iovs[d].size() > 1000) {
            dense_bufs[d].emplace(shard_len);
            uint8_t* dst = dense_bufs[d]->ptr.get();
            size_t pos = 0;
            for (const auto& iv : shard_iovs[d]) {
                std::memcpy(dst + pos, iv.iov_base, iv.iov_len);
                pos += iv.iov_len;
            }
            dense_ptrs[d] = dst;
        }
    }

    const uint64_t seq = _next_seq++;
    const uint64_t shard_off = s0 * ssz;
    int errors[32] = {};

    co_await rawstd::gather(n, [&](size_t slot) -> rawstd::Task<void> {
        const uint8_t sh = _shard_for_slot(s0, static_cast<uint8_t>(slot));
        if (!(amask & (1u << sh))) {
            co_return;
        }
        const uint64_t trimmed = _piggyback_trimmed_seq(sh);
        int err = 0;
        try {
            if (slot < _cfg.k) {
                if (dense_ptrs[slot] != nullptr) {
                    const bool z =
                        rawstd_buffer_is_zero(dense_ptrs[slot], shard_len);
                    co_await _shards[sh].backend->ec_write(
                        z ? nullptr : dense_ptrs[slot], shard_len, shard_off,
                        _epoch, seq, amask, trimmed, _shards[sh].boot_id, sync,
                        z
                    );
                } else {
                    const auto& siov = shard_iovs[slot];
                    const bool z = rawstd_iov_is_zero(
                        siov.data(), static_cast<unsigned int>(siov.size()),
                        shard_len
                    );
                    co_await _shards[sh].backend->ec_writev(
                        z ? nullptr : siov.data(),
                        z ? 0 : static_cast<unsigned int>(siov.size()),
                        shard_len, shard_off, _epoch, seq, amask, trimmed,
                        _shards[sh].boot_id, sync, z
                    );
                }
            } else {
                const uint8_t* payload = parity_ptrs[slot - _cfg.k];
                const bool z = rawstd_buffer_is_zero(payload, shard_len);
                co_await _shards[sh].backend->ec_write(
                    z ? nullptr : payload, shard_len, shard_off, _epoch, seq,
                    amask, trimmed, _shards[sh].boot_id, sync, z
                );
            }
        } catch (const std::system_error& e) {
            err = e.code().value();
        } catch (...) {
            err = EIO;
        }
        if (err != 0) {
            errors[sh] = err;
            co_await _close_shard(sh);
        }
    });

    for (uint8_t i = 0; i < n; ++i) {
        if (errors[i] != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(errors[i]);
        }
    }
    if (sync) {
        _mark_seq_durable(seq);
    } else {
        _buffered_seqs.push_back(seq);
        _buffered_undo_bytes += shard_len;
    }
}

rawstd::Task<void> EcChunk::_write_full_stripe(
    uint64_t stripe_idx, const uint8_t* data, bool sync
) {
    const uint32_t amask = _write_mask();
    if (static_cast<unsigned>(std::popcount(amask)) < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    const uint32_t ssz = _cfg.strip_size;
    const uint8_t* data_ptrs[32];
    for (uint8_t d = 0; d < _cfg.k; ++d) {
        data_ptrs[d] = data + static_cast<size_t>(d) * ssz;
    }

    alignas(32) uint8_t parity_stack[4][16384];
    std::vector<std::vector<uint8_t>> parity_heap;
    uint8_t* parity_ptrs[32];
    if (_cfg.m <= 4 && ssz <= sizeof(parity_stack[0])) {
        for (uint8_t p = 0; p < _cfg.m; ++p)
            parity_ptrs[p] = parity_stack[p];
    } else {
        parity_heap.assign(_cfg.m, std::vector<uint8_t>(ssz));
        for (uint8_t p = 0; p < _cfg.m; ++p)
            parity_ptrs[p] = parity_heap[p].data();
    }
    _rs.encode_full(data_ptrs, parity_ptrs, ssz);

    const uint64_t seq = _next_seq++;
    const uint64_t shard_off = stripe_idx * ssz;
    const uint8_t n = _cfg.total_shards();
    int errors[32] = {};

    co_await rawstd::gather(n, [&](size_t slot) -> rawstd::Task<void> {
        const uint8_t sh =
            _shard_for_slot(stripe_idx, static_cast<uint8_t>(slot));
        if (!(amask & (1u << sh))) {
            co_return;
        }
        const uint8_t* payload =
            (slot < _cfg.k) ? data_ptrs[slot] : parity_ptrs[slot - _cfg.k];
        const bool z = rawstd_buffer_is_zero(payload, ssz);
        const uint64_t trimmed = _piggyback_trimmed_seq(sh);
        int err = 0;
        try {
            co_await _shards[sh].backend->ec_write(
                z ? nullptr : payload, ssz, shard_off, _epoch, seq, amask,
                trimmed, _shards[sh].boot_id, sync, z
            );
        } catch (const std::system_error& e) {
            err = e.code().value();
        } catch (...) {
            err = EIO;
        }
        if (err != 0) {
            errors[sh] = err;
            co_await _close_shard(sh);
        }
    });

    for (uint8_t i = 0; i < n; ++i) {
        if (errors[i] != 0) {
            RAWSTD_THROW_SYSTEM_ERROR(errors[i]);
        }
    }
    if (sync) {
        _mark_seq_durable(seq);
    } else {
        _buffered_seqs.push_back(seq);
        _buffered_undo_bytes += ssz;
    }
}

rawstd::Task<void> EcChunk::_write_partial_stripe(
    uint64_t stripe_idx, uint32_t in_stripe, uint32_t len, const uint8_t* data,
    bool sync
) {
    const uint32_t amask = _write_mask();
    if (static_cast<unsigned>(std::popcount(amask)) < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }

    const uint32_t ssz = _cfg.strip_size;

    // Partition [in_stripe, in_stripe + len) into per-data-strip slices.
    struct Slice {
        uint8_t d_slot;
        uint8_t d_shard;
        bool d_alive;
        uint32_t in_strip;
        uint32_t slice_len;
        uint32_t data_off;
    };
    Slice slices[32];
    size_t n_slices = 0;
    {
        uint32_t off = in_stripe;
        uint32_t r = len;
        uint32_t doff = 0;
        while (r > 0) {
            const uint8_t d_slot = static_cast<uint8_t>(off / ssz);
            const uint32_t in_strip = off % ssz;
            const uint32_t slice_len = std::min(r, ssz - in_strip);
            const uint8_t d_shard = _shard_for_slot(stripe_idx, d_slot);
            const bool d_alive =
                _shards[d_shard].alive && _shards[d_shard].backend;
            slices[n_slices++] = {
                d_slot, d_shard, d_alive, in_strip, slice_len, doff,
            };
            off += slice_len;
            doff += slice_len;
            r -= slice_len;
        }
    }

    // A multi-strip update has one sequence across all data and parity shards.
    if (n_slices >= 2) {
        uint32_t write_set = 0;
        uint8_t alive_data_shards[32];
        size_t n_alive_data = 0;
        for (size_t si = 0; si < n_slices; ++si) {
            if (slices[si].d_alive) {
                write_set |= (1u << slices[si].d_shard);
                alive_data_shards[n_alive_data++] = slices[si].d_shard;
            }
        }
        for (uint8_t p = 0; p < _cfg.m; ++p) {
            const uint8_t p_shard =
                _shard_for_slot(stripe_idx, static_cast<uint8_t>(_cfg.k + p));
            if (_shards[p_shard].alive && _shards[p_shard].backend) {
                write_set |= (1u << p_shard);
            }
        }
        if (write_set == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }

        const uint64_t seq = _next_seq++;
        EcScratchBuf delta_buf(len);
        EcScratchBuf p_buf(static_cast<size_t>(_cfg.m) * ssz);
        std::memset(p_buf.ptr.get(), 0, static_cast<size_t>(_cfg.m) * ssz);

        // Reconstruction must see the old data on every surviving shard.
        // Finish it before any swap can change the inputs to the decoder.
        for (size_t si = 0; si < n_slices; ++si) {
            const auto& sl = slices[si];
            if (sl.d_alive)
                continue;
            auto* delta = delta_buf.ptr.get() + sl.data_off;
            co_await _read_strip_slice(
                stripe_idx, sl.d_slot, sl.in_strip, sl.slice_len, delta, false
            );
            rawstd::CauchyRS::gf_mul_xor(
                delta, data + sl.data_off, 1, sl.slice_len
            );
        }
        _write_mask();
        // Gather the surviving data deltas in parallel.
        int d_errors[32] = {};
        co_await rawstd::gather(n_slices, [&](size_t si) -> rawstd::Task<void> {
            const auto& sl = slices[si];
            const uint8_t* d_new = data + sl.data_off;
            uint8_t* d_delta = delta_buf.ptr.get() + sl.data_off;
            const uint64_t shard_off = stripe_idx * ssz + sl.in_strip;
            if (sl.d_alive) {
                const bool z = rawstd_buffer_is_zero(d_new, sl.slice_len);
                const uint64_t d_trimmed = _piggyback_trimmed_seq(sl.d_shard);
                int err = 0;
                try {
                    co_await _shards[sl.d_shard].backend->ec_write(
                        z ? nullptr : d_new, sl.slice_len, shard_off, _epoch,
                        seq, write_set, d_trimmed, _shards[sl.d_shard].boot_id,
                        /*sync=*/false, z, d_delta
                    );
                } catch (const std::system_error& e) {
                    err = e.code().value();
                } catch (...) {
                    err = EIO;
                }
                if (err != 0) {
                    d_errors[si] = err;
                    co_await _close_shard(sl.d_shard);
                }
            }
        });

        for (size_t si = 0; si < n_slices; ++si) {
            if (d_errors[si] != 0) {
                RAWSTD_THROW_SYSTEM_ERROR(d_errors[si]);
            }
        }

        // Accumulate all S data deltas into m full-strip parity deltas.
        for (size_t si = 0; si < n_slices; ++si) {
            const auto& sl = slices[si];
            const uint8_t* d_delta = delta_buf.ptr.get() + sl.data_off;
            for (uint8_t p = 0; p < _cfg.m; ++p) {
                uint8_t* pd = p_buf.ptr.get() + static_cast<size_t>(p) * ssz +
                              sl.in_strip;
                rawstd::CauchyRS::gf_mul_xor(
                    pd, d_delta, _rs.coeff(p, sl.d_slot), sl.slice_len
                );
            }
        }

        // RTT 2: send m x EC_WRITE_XOR (full strip) in parallel with FLUSH on
        // all alive data shards when sync.
        const size_t n_targets =
            _cfg.m + (sync ? n_alive_data : static_cast<size_t>(0));
        int p_errors[64] = {};
        const uint64_t p_shard_off = stripe_idx * ssz;

        co_await rawstd::gather(n_targets, [&](size_t t) -> rawstd::Task<void> {
            if (t < _cfg.m) {
                const uint8_t p = static_cast<uint8_t>(t);
                const uint8_t p_shard = _shard_for_slot(
                    stripe_idx, static_cast<uint8_t>(_cfg.k + p)
                );
                if (!(write_set & (1u << p_shard))) {
                    co_return;
                }
                const uint64_t p_trimmed = _piggyback_trimmed_seq(p_shard);
                int err = 0;
                try {
                    co_await _shards[p_shard].backend->ec_write_xor(
                        p_buf.ptr.get() + static_cast<size_t>(p) * ssz, ssz,
                        p_shard_off, _epoch, seq, write_set, p_trimmed,
                        _shards[p_shard].boot_id, sync
                    );
                } catch (const std::system_error& e) {
                    err = e.code().value();
                } catch (...) {
                    err = EIO;
                }
                if (err != 0) {
                    p_errors[t] = err;
                    co_await _close_shard(p_shard);
                }
            } else {
                const uint8_t d_shard = alive_data_shards[t - _cfg.m];
                int err = 0;
                try {
                    co_await _shards[d_shard].backend->flush(0);
                } catch (const std::system_error& e) {
                    err = e.code().value();
                } catch (...) {
                    err = EIO;
                }
                if (err != 0) {
                    p_errors[t] = err;
                    co_await _close_shard(d_shard);
                }
            }
        });

        for (size_t t = 0; t < n_targets; ++t) {
            if (p_errors[t] != 0) {
                RAWSTD_THROW_SYSTEM_ERROR(p_errors[t]);
            }
        }

        if (sync) {
            _mark_seq_durable(seq);
        } else {
            _buffered_seqs.push_back(seq);
            _buffered_undo_bytes += ssz;
        }
        co_return;
    }

    uint32_t off_in_stripe = in_stripe;
    uint32_t rem = len;
    uint32_t data_off = 0;

    while (rem > 0) {
        const uint8_t d_slot = static_cast<uint8_t>(off_in_stripe / ssz);
        const uint32_t in_strip = off_in_stripe % ssz;
        const uint32_t slice_len = std::min(rem, ssz - in_strip);
        const uint64_t shard_off = stripe_idx * ssz + in_strip;
        const uint8_t* d_new = data + data_off;

        // Determine W(seq): touched data shard (if alive) + all alive parity
        // shards.
        const uint8_t d_shard = _shard_for_slot(stripe_idx, d_slot);
        const bool d_alive = _shards[d_shard].alive && _shards[d_shard].backend;
        uint32_t write_set = d_alive ? (1u << d_shard) : 0u;
        for (uint8_t p = 0; p < _cfg.m; ++p) {
            const uint8_t p_shard =
                _shard_for_slot(stripe_idx, static_cast<uint8_t>(_cfg.k + p));
            if (_shards[p_shard].alive && _shards[p_shard].backend) {
                write_set |= (1u << p_shard);
            }
        }
        if (write_set == 0) {
            RAWSTD_THROW_SYSTEM_ERROR(EIO);
        }

        const uint64_t seq = _next_seq++;
        const bool z = rawstd_buffer_is_zero(d_new, slice_len);

        alignas(32) uint8_t delta_stack[16384];
        std::vector<uint8_t> delta_heap;
        uint8_t* delta_ptr = delta_stack;
        if (slice_len > sizeof(delta_stack)) {
            delta_heap.resize(slice_len);
            delta_ptr = delta_heap.data();
        }

        alignas(32) uint8_t p_deltas_stack[4][16384];
        std::vector<std::vector<uint8_t>> p_deltas_heap;
        uint8_t* p_ptrs[32];
        if (_cfg.m <= 4 && slice_len <= sizeof(p_deltas_stack[0])) {
            for (uint8_t p = 0; p < _cfg.m; ++p)
                p_ptrs[p] = p_deltas_stack[p];
        } else {
            p_deltas_heap.assign(_cfg.m, std::vector<uint8_t>(slice_len));
            for (uint8_t p = 0; p < _cfg.m; ++p)
                p_ptrs[p] = p_deltas_heap[p].data();
        }
        const uint8_t* p_send_ptrs[32];

        if (d_alive) {
            // 1.5-RTT overlapped SWAP_DELTA path (healthy data shard):
            // RTT 1: D_shard atomically reads D_old, computes delta = D_old ^
            // D_new, stages D_new (no FSYNC yet), and returns delta.
            int d_err = 0;
            const uint64_t d_trimmed = _piggyback_trimmed_seq(d_shard);
            try {
                co_await _shards[d_shard].backend->ec_write(
                    z ? nullptr : d_new, slice_len, shard_off, _epoch, seq,
                    write_set, d_trimmed, _shards[d_shard].boot_id,
                    /*sync=*/false, z, delta_ptr
                );
            } catch (const std::system_error& e) {
                d_err = e.code().value();
            } catch (...) {
                d_err = EIO;
            }
            if (d_err != 0) {
                co_await _close_shard(d_shard);
                RAWSTD_THROW_SYSTEM_ERROR(d_err);
            }

            // Compute parity deltas from delta_ptr (skip copy/mul when coeff ==
            // 1, which is true for P in Cauchy RS).
            for (uint8_t p = 0; p < _cfg.m; ++p) {
                const uint8_t c = _rs.coeff(p, d_slot);
                if (c == 1) {
                    p_send_ptrs[p] = delta_ptr;
                } else {
                    rawstd::CauchyRS::gf_mul_buf(
                        p_ptrs[p], delta_ptr, c, slice_len
                    );
                    p_send_ptrs[p] = p_ptrs[p];
                }
            }

            // RTT 2: send m x EC_WRITE_XOR(P_delta) in parallel with D_shard
            // FLUSH (if sync; if !sync, D_shard is already done!).
            const size_t n_targets = (sync ? 1 : 0) + _cfg.m;
            int errors[33] = {};

            co_await rawstd::gather(
                n_targets, [&](size_t t) -> rawstd::Task<void> {
                    if (sync && t == 0) {
                        int err = 0;
                        try {
                            co_await _shards[d_shard].backend->flush(0);
                        } catch (const std::system_error& e) {
                            err = e.code().value();
                        } catch (...) {
                            err = EIO;
                        }
                        if (err != 0) {
                            errors[t] = err;
                            co_await _close_shard(d_shard);
                        }
                    } else {
                        const uint8_t p =
                            static_cast<uint8_t>(sync ? (t - 1) : t);
                        const uint8_t p_shard = _shard_for_slot(
                            stripe_idx, static_cast<uint8_t>(_cfg.k + p)
                        );
                        if (!(write_set & (1u << p_shard))) {
                            co_return;
                        }
                        int err = 0;
                        const uint64_t p_trimmed =
                            _piggyback_trimmed_seq(p_shard);
                        try {
                            co_await _shards[p_shard].backend->ec_write_xor(
                                p_send_ptrs[p], slice_len, shard_off, _epoch,
                                seq, write_set, p_trimmed,
                                _shards[p_shard].boot_id, sync
                            );
                        } catch (const std::system_error& e) {
                            err = e.code().value();
                        } catch (...) {
                            err = EIO;
                        }
                        if (err != 0) {
                            errors[t] = err;
                            co_await _close_shard(p_shard);
                        }
                    }
                }
            );

            for (size_t t = 0; t < n_targets; ++t) {
                if (errors[t] != 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(errors[t]);
                }
            }
        } else {
            // Degraded data shard fallback: reconstruct D_old from k surviving
            // shards, then send EC_WRITE_XOR to alive parity shards.
            co_await _read_strip_slice(
                stripe_idx, d_slot, in_strip, slice_len, delta_ptr,
                /*lock_stripe=*/false
            );
            _rs.encode_delta(d_slot, delta_ptr, d_new, p_ptrs, slice_len);

            int errors[32] = {};
            co_await rawstd::gather(
                _cfg.m, [&](size_t p) -> rawstd::Task<void> {
                    const uint8_t p_shard = _shard_for_slot(
                        stripe_idx, static_cast<uint8_t>(_cfg.k + p)
                    );
                    if (!(write_set & (1u << p_shard))) {
                        co_return;
                    }
                    int err = 0;
                    const uint64_t p_trimmed = _piggyback_trimmed_seq(p_shard);
                    try {
                        co_await _shards[p_shard].backend->ec_write_xor(
                            p_ptrs[p], slice_len, shard_off, _epoch, seq,
                            write_set, p_trimmed, _shards[p_shard].boot_id, sync
                        );
                    } catch (const std::system_error& e) {
                        err = e.code().value();
                    } catch (...) {
                        err = EIO;
                    }
                    if (err != 0) {
                        errors[p] = err;
                        co_await _close_shard(p_shard);
                    }
                }
            );

            for (uint8_t p = 0; p < _cfg.m; ++p) {
                if (errors[p] != 0) {
                    RAWSTD_THROW_SYSTEM_ERROR(errors[p]);
                }
            }
        }

        if (sync) {
            _mark_seq_durable(seq);
        } else {
            _buffered_seqs.push_back(seq);
            _buffered_undo_bytes += slice_len;
        }

        off_in_stripe += slice_len;
        data_off += slice_len;
        rem -= slice_len;
    }
}

rawstd::Task<size_t>
EcChunk::pwrite(const void* buf, size_t size, uint64_t offset, bool sync) {
    if (_readonly) {
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    }
    if (offset > _cfg.logical_size || size > _cfg.logical_size - offset) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if ((offset % kBlockAlign) != 0 || (size % kBlockAlign) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (size == 0)
        co_return 0;
    if (_needs_recover) {
        co_await recover();
    }

    const auto* in = static_cast<const uint8_t*>(buf);
    const uint64_t stripe_bytes = _cfg.stripe_bytes();

    // Fast path: single-stripe write (all 4K/8K/16K/64K aligned writes) with
    // zero extra coroutine/vector overhead.
    {
        const uint64_t stripe_idx = offset / stripe_bytes;
        const uint32_t in_stripe = static_cast<uint32_t>(offset % stripe_bytes);
        if (size <= stripe_bytes - in_stripe) {
            for (int attempt = 0; attempt < 2; ++attempt) {
                while (_recover_gate.running()) {
                    co_await _recover_gate.settle();
                }
                std::exception_ptr err;
                {
                    auto& gate = _stripe_gates[stripe_idx & (kStripeGates - 1)];
                    while (gate.running()) {
                        co_await gate.settle();
                    }
                    gate.begin();
                    StripeLockGuard lock{&gate};
                    try {
                        if (in_stripe == 0 && size == stripe_bytes) {
                            co_await _write_full_stripe(stripe_idx, in, sync);
                        } else {
                            co_await _write_partial_stripe(
                                stripe_idx, in_stripe,
                                static_cast<uint32_t>(size), in, sync
                            );
                        }
                    } catch (const std::system_error&) {
                        err = std::current_exception();
                    }
                }
                if (!err)
                    break;
                if (attempt == 1) {
                    _needs_recover = true;
                    std::rethrow_exception(err);
                }
                co_await recover();
            }
            if (!sync && !_auto_flushing &&
                (_buffered_seqs.size() >= kMaxBufferedUndo ||
                 _buffered_undo_bytes >= kMaxBufferedUndoBytes)) {
                _auto_flushing = true;
                std::exception_ptr err;
                try {
                    co_await flush();
                } catch (...) {
                    err = std::current_exception();
                }
                _auto_flushing = false;
                if (err) {
                    std::rethrow_exception(err);
                }
            }
            co_return size;
        }
    }

    // Multi-stripe write: partition into non-overlapping stripe segments
    // (head partial, coalesced rotation-window full stripes, tail partial) and
    // execute them in parallel when multiple segments exist (e.g. unaligned
    // multi-stripe writes or writes crossing rotation boundaries).
    struct WriteSeg {
        uint64_t s0;
        uint32_t cnt;
        uint32_t in_stripe;
        uint32_t len;
        size_t data_off;
        bool coalesced;
    };
    std::vector<WriteSeg> segs;
    size_t total_stripes = 0;
    {
        size_t done = 0;
        while (done < size) {
            const uint64_t cur = offset + done;
            const uint64_t stripe_idx = cur / stripe_bytes;
            const uint32_t in_stripe =
                static_cast<uint32_t>(cur % stripe_bytes);
            const size_t rem = size - done;

            if (in_stripe == 0 && rem >= 2 * stripe_bytes) {
                const uint64_t rot_rem = _cfg.rotation_stripes -
                                         (stripe_idx % _cfg.rotation_stripes);
                const uint32_t cnt = static_cast<uint32_t>(
                    std::min<uint64_t>({rem / stripe_bytes, rot_rem, 16ULL})
                );
                if (cnt >= 2) {
                    segs.push_back({stripe_idx, cnt, 0, 0, done, true});
                    total_stripes += cnt;
                    done += static_cast<size_t>(cnt) * stripe_bytes;
                    continue;
                }
            }
            const uint32_t chunk = static_cast<uint32_t>(
                std::min<uint64_t>(rem, stripe_bytes - in_stripe)
            );
            segs.push_back({stripe_idx, 1, in_stripe, chunk, done, false});
            total_stripes += 1;
            done += chunk;
        }
    }

    auto exec_seg = [&](const WriteSeg& seg) -> rawstd::Task<void> {
        if (seg.coalesced) {
            MultiStripeLockGuard lock{};
            for (uint32_t j = 0; j < seg.cnt; ++j) {
                auto& gate = _stripe_gates[(seg.s0 + j) & (kStripeGates - 1)];
                while (gate.running()) {
                    co_await gate.settle();
                }
                gate.begin();
                lock.gates[lock.count++] = &gate;
            }
            co_await _write_full_stripes_coalesced(
                seg.s0, seg.cnt, in + seg.data_off, sync
            );
        } else {
            auto& gate = _stripe_gates[seg.s0 & (kStripeGates - 1)];
            while (gate.running()) {
                co_await gate.settle();
            }
            gate.begin();
            StripeLockGuard lock{&gate};
            if (seg.in_stripe == 0 && seg.len == stripe_bytes) {
                co_await _write_full_stripe(seg.s0, in + seg.data_off, sync);
            } else {
                co_await _write_partial_stripe(
                    seg.s0, seg.in_stripe, seg.len, in + seg.data_off, sync
                );
            }
        }
    };

    if (segs.size() == 1) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            while (_recover_gate.running()) {
                co_await _recover_gate.settle();
            }
            std::exception_ptr err;
            try {
                co_await exec_seg(segs[0]);
            } catch (const std::system_error&) {
                err = std::current_exception();
            }
            if (!err)
                break;
            if (attempt == 1) {
                _needs_recover = true;
                std::rethrow_exception(err);
            }
            co_await recover();
        }
    } else if (total_stripes <= kStripeGates) {
        std::vector<uint8_t> seg_done(segs.size(), 0);
        for (int attempt = 0; attempt < 2; ++attempt) {
            while (_recover_gate.running()) {
                co_await _recover_gate.settle();
            }
            std::vector<std::exception_ptr> seg_errs(segs.size());
            co_await rawstd::gather(
                segs.size(), [&](size_t si) -> rawstd::Task<void> {
                    if (seg_done[si]) {
                        co_return;
                    }
                    try {
                        co_await exec_seg(segs[si]);
                        seg_done[si] = 1;
                    } catch (const std::system_error&) {
                        seg_errs[si] = std::current_exception();
                    }
                }
            );
            std::exception_ptr first_err;
            for (const auto& e : seg_errs) {
                if (e) {
                    first_err = e;
                    break;
                }
            }
            if (!first_err)
                break;
            if (attempt == 1) {
                _needs_recover = true;
                std::rethrow_exception(first_err);
            }
            co_await recover();
        }
    } else {
        for (const auto& seg : segs) {
            for (int attempt = 0; attempt < 2; ++attempt) {
                while (_recover_gate.running()) {
                    co_await _recover_gate.settle();
                }
                std::exception_ptr err;
                try {
                    co_await exec_seg(seg);
                } catch (const std::system_error&) {
                    err = std::current_exception();
                }
                if (!err)
                    break;
                if (attempt == 1) {
                    _needs_recover = true;
                    std::rethrow_exception(err);
                }
                co_await recover();
            }
        }
    }

    if (!sync && !_auto_flushing &&
        (_buffered_seqs.size() >= kMaxBufferedUndo ||
         _buffered_undo_bytes >= kMaxBufferedUndoBytes)) {
        _auto_flushing = true;
        std::exception_ptr err;
        try {
            co_await flush();
        } catch (...) {
            err = std::current_exception();
        }
        _auto_flushing = false;
        if (err) {
            std::rethrow_exception(err);
        }
    }
    co_return size;
}

rawstd::Task<size_t> EcChunk::pwritev(
    const iovec* iov, unsigned int niov, size_t size, uint64_t offset, bool sync
) {
    if (_readonly) {
        RAWSTD_THROW_SYSTEM_ERROR(EROFS);
    }
    if (offset > _cfg.logical_size || size > _cfg.logical_size - offset) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if ((offset % kBlockAlign) != 0 || (size % kBlockAlign) != 0) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    if (size == 0) {
        co_return 0;
    }
    if (niov == 1 && iov[0].iov_len >= size) {
        co_return co_await pwrite(iov[0].iov_base, size, offset, sync);
    }

    const uint64_t stripe_bytes = _cfg.stripe_bytes();
    if ((offset % stripe_bytes) == 0 && (size % stripe_bytes) == 0) {
        if (_needs_recover) {
            co_await recover();
        }
        struct WriteWin {
            uint64_t s0;
            uint32_t cnt;
            size_t data_off;
        };
        std::vector<WriteWin> wins;
        size_t total_stripes = 0;
        size_t done = 0;
        while (done < size) {
            const uint64_t s0 = (offset + done) / stripe_bytes;
            const uint64_t rot_rem =
                _cfg.rotation_stripes - (s0 % _cfg.rotation_stripes);
            const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(
                {(size - done) / stripe_bytes, rot_rem, 16ULL}
            ));
            wins.push_back({s0, cnt, done});
            total_stripes += cnt;
            done += static_cast<size_t>(cnt) * stripe_bytes;
        }

        auto exec_win = [&](const WriteWin& win) -> rawstd::Task<void> {
            MultiStripeLockGuard lock{};
            for (uint32_t j = 0; j < win.cnt; ++j) {
                auto& gate = _stripe_gates[(win.s0 + j) & (kStripeGates - 1)];
                while (gate.running()) {
                    co_await gate.settle();
                }
                gate.begin();
                lock.gates[lock.count++] = &gate;
            }
            co_await _write_full_stripes_coalesced_iov(
                win.s0, win.cnt, iov, niov, win.data_off, sync
            );
        };

        if (wins.size() == 1) {
            for (int attempt = 0; attempt < 2; ++attempt) {
                while (_recover_gate.running()) {
                    co_await _recover_gate.settle();
                }
                std::exception_ptr err;
                try {
                    co_await exec_win(wins[0]);
                } catch (const std::system_error&) {
                    err = std::current_exception();
                }
                if (!err)
                    break;
                if (attempt == 1) {
                    _needs_recover = true;
                    std::rethrow_exception(err);
                }
                co_await recover();
            }
        } else if (total_stripes <= kStripeGates) {
            std::vector<uint8_t> win_done(wins.size(), 0);
            for (int attempt = 0; attempt < 2; ++attempt) {
                while (_recover_gate.running()) {
                    co_await _recover_gate.settle();
                }
                std::vector<std::exception_ptr> win_errs(wins.size());
                co_await rawstd::gather(
                    wins.size(), [&](size_t wi) -> rawstd::Task<void> {
                        if (win_done[wi]) {
                            co_return;
                        }
                        try {
                            co_await exec_win(wins[wi]);
                            win_done[wi] = 1;
                        } catch (const std::system_error&) {
                            win_errs[wi] = std::current_exception();
                        }
                    }
                );
                std::exception_ptr first_err;
                for (const auto& e : win_errs) {
                    if (e) {
                        first_err = e;
                        break;
                    }
                }
                if (!first_err)
                    break;
                if (attempt == 1) {
                    _needs_recover = true;
                    std::rethrow_exception(first_err);
                }
                co_await recover();
            }
        } else {
            for (const auto& win : wins) {
                for (int attempt = 0; attempt < 2; ++attempt) {
                    while (_recover_gate.running()) {
                        co_await _recover_gate.settle();
                    }
                    std::exception_ptr err;
                    try {
                        co_await exec_win(win);
                    } catch (const std::system_error&) {
                        err = std::current_exception();
                    }
                    if (!err)
                        break;
                    if (attempt == 1) {
                        _needs_recover = true;
                        std::rethrow_exception(err);
                    }
                    co_await recover();
                }
            }
        }

        if (!sync && !_auto_flushing &&
            (_buffered_seqs.size() >= kMaxBufferedUndo ||
             _buffered_undo_bytes >= kMaxBufferedUndoBytes)) {
            _auto_flushing = true;
            std::exception_ptr err;
            try {
                co_await flush();
            } catch (...) {
                err = std::current_exception();
            }
            _auto_flushing = false;
            if (err) {
                std::rethrow_exception(err);
            }
        }
        co_return size;
    }

    // Fallback for unaligned / partial-stripe scatter-gather writes.
    alignas(64) uint8_t stack_buf[65536];
    std::optional<EcScratchBuf> heap_buf;
    uint8_t* tmp = stack_buf;
    if (size > sizeof(stack_buf)) {
        heap_buf.emplace(size);
        tmp = heap_buf->ptr.get();
    }
    size_t copied = 0;
    for (unsigned int i = 0; i < niov && copied < size; ++i) {
        const size_t n = std::min(iov[i].iov_len, size - copied);
        if (n > 0) {
            std::memcpy(tmp + copied, iov[i].iov_base, n);
            copied += n;
        }
    }
    if (copied < size) {
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    co_return co_await pwrite(tmp, size, offset, sync);
}

rawstd::Task<void> EcChunk::flush() {
    if (_readonly) {
        co_return;
    }
    if (static_cast<unsigned>(std::popcount(alive_mask())) < _cfg.k) {
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    std::vector<uint64_t> to_mark;
    to_mark.swap(_buffered_seqs);
    const size_t flushed_bytes = _buffered_undo_bytes;
    _buffered_undo_bytes = 0;

    const size_t n = _shards.size();
    std::vector<int> errors(n, 0);
    co_await rawstd::gather(n, [&](size_t i) -> rawstd::Task<void> {
        if (!_shards[i].alive || !_shards[i].backend) {
            co_return;
        }
        int err = 0;
        try {
            co_await _shards[i].backend->flush(0);
        } catch (const std::system_error& e) {
            err = e.code().value();
        } catch (...) {
            err = EIO;
        }
        if (err != 0) {
            errors[i] = err;
            co_await _close_shard(i);
        }
    });
    for (int err : errors) {
        if (err != 0) {
            _buffered_seqs.insert(
                _buffered_seqs.end(), to_mark.begin(), to_mark.end()
            );
            _buffered_undo_bytes += flushed_bytes;
            RAWSTD_THROW_SYSTEM_ERROR(err);
        }
    }
    if (static_cast<unsigned>(std::popcount(alive_mask())) < _cfg.k) {
        _buffered_seqs.insert(
            _buffered_seqs.end(), to_mark.begin(), to_mark.end()
        );
        _buffered_undo_bytes += flushed_bytes;
        RAWSTD_THROW_SYSTEM_ERROR(EIO);
    }
    for (uint64_t seq : to_mark) {
        _mark_seq_durable(seq);
    }
}

} // namespace rawstor
