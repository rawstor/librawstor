#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>

namespace rawlog {

void Store::Impl::apply_live_overwrite(
    ObjectState& obj, uint32_t lba_au, uint16_t len_aus, uint32_t pba_au,
    uint32_t birth_gen, bool track_quarantine, uint8_t staging_idx
) {
    const auto previous = obj.compact_bytes();
    obj.live.set_range(
        lba_au, len_aus, pba_au, birth_gen,
        [&](uint32_t old_lba, uint32_t old_pba, uint16_t old_len,
            uint32_t old_birth) {
            if (!obj.alive_snaps.empty() &&
                old_birth <= obj.alive_snaps.back()) {
                uint32_t newest_snap = obj.alive_snaps.back();
                auto& dl = obj.deadlists[newest_snap];
                for (uint16_t i = 0; i < old_len; ++i) {
                    obj.history.insert(
                        old_lba + i, old_pba + i, old_birth, obj.cur_gen
                    );
                    dl.push_back(
                        {old_lba + i, old_pba + i, old_birth, obj.cur_gen}
                    );
                }
            } else if (track_quarantine) {
                quarantine_run(old_pba, old_len, staging_idx);
            }
        }
    );
    if (track_quarantine)
        compact_bytes_ += obj.compact_bytes() - previous;
}

void Store::Impl::apply_live_discard(
    ObjectState& obj, uint32_t lba_au, uint16_t len_aus, bool track_quarantine,
    uint8_t staging_idx
) {
    const auto previous = obj.compact_bytes();
    obj.live.clear_range(
        lba_au, len_aus,
        [&](uint32_t old_lba, uint32_t old_pba, uint16_t old_len,
            uint32_t old_birth) {
            if (!obj.alive_snaps.empty() &&
                old_birth <= obj.alive_snaps.back()) {
                uint32_t newest_snap = obj.alive_snaps.back();
                auto& dl = obj.deadlists[newest_snap];
                for (uint16_t i = 0; i < old_len; ++i) {
                    obj.history.insert(
                        old_lba + i, old_pba + i, old_birth, obj.cur_gen
                    );
                    dl.push_back(
                        {old_lba + i, old_pba + i, old_birth, obj.cur_gen}
                    );
                }
            } else if (track_quarantine) {
                quarantine_run(old_pba, old_len, staging_idx);
            }
        }
    );
    if (track_quarantine)
        compact_bytes_ += obj.compact_bytes() - previous;
}

bool Store::Impl::create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen) {
    for (;;) {
        if (!flush_sub_au_cache())
            return false;
        wait_if_compact_quiesced();
        WriteGuard lk(mu_);
        if (faulted())
            return false;
        bool has_dirty = false;
        {
            std::lock_guard<std::mutex> slk(sub_au_mu_);
            for (const auto& kv : sub_au_cache_) {
                if (static_cast<uint32_t>(kv.first >> 32) == obj_id) {
                    has_dirty = true;
                    break;
                }
            }
        }
        if (has_dirty) {
            lk.unlock();
            continue;
        }
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            return false;
        auto& obj = it->second;
        if (obj.cur_gen >= UINT32_MAX)
            return false;

        uint32_t snap_gen = obj.cur_gen;
        obj.alive_snaps.push_back(snap_gen);
        obj.cur_gen++;
        out_snap_gen = snap_gen;

        MetaRecord rec{};
        rec.op = static_cast<uint8_t>(MetaOp::SNAP_CREATE);
        rec.obj_id = obj_id;
        rec.aux0 = snap_gen;
        auto& stg = staging_[active_staging_];
        stg.meta.push_back(rec);
        record_staged_seq_locked(stg);
        return true;
    }
}

void Store::Impl::create_snapshot_async(
    AsyncIoQueue* q, uint32_t obj_id,
    std::function<void(bool ok, uint64_t snap_gen)> cb
) {
    if (!q) {
        uint64_t snap_gen = 0;
        bool ok = create_snapshot(obj_id, snap_gen);
        cb(ok, snap_gen);
        return;
    }
    (void)run_create_snapshot_async(q, obj_id, std::move(cb));
    rawstd::DetachedTask::rethrow_if_pending();
}

rawstd::DetachedTask Store::Impl::run_create_snapshot_async(
    AsyncIoQueue* q, uint32_t obj_id,
    std::function<void(bool ok, uint64_t snap_gen)> cb
) {
    bool ok = false;
    uint64_t snap_gen = 0;
    try {
        for (;;) {
            if (compact_quiesce_.load(std::memory_order_acquire)) {
                detail::AsyncOpAwaitable op;
                on_writable(q, [&op]() { op.complete(0); });
                (void)co_await op;
                continue;
            }
            bool has_dirty = false;
            if (sub_au_active_.load(std::memory_order_acquire) != 0) {
                std::lock_guard<std::mutex> slk(sub_au_mu_);
                for (const auto& kv : sub_au_cache_) {
                    if (static_cast<uint32_t>(kv.first >> 32) == obj_id) {
                        has_dirty = true;
                        break;
                    }
                }
            }
            if (has_dirty) {
                detail::AsyncOpAwaitable op;
                auto completion =
                    q->make_completion([&op](int err) { op.complete(err); });
                try {
                    submit_async(
                        q, /*do_fsync=*/false, /*drain_sub_au=*/true, 0,
                        [completion](bool drain_ok) {
                            completion->complete(drain_ok ? 0 : -EIO);
                        }
                    );
                } catch (...) {
                    completion->complete(-EIO);
                }
                if (co_await op != 0)
                    break;
                continue;
            }
            WriteGuard lk(mu_);
            if (compact_quiesce_.load(std::memory_order_acquire))
                continue;
            if (faulted())
                break;
            {
                std::lock_guard<std::mutex> slk(sub_au_mu_);
                for (const auto& kv : sub_au_cache_) {
                    if (static_cast<uint32_t>(kv.first >> 32) == obj_id) {
                        has_dirty = true;
                        break;
                    }
                }
            }
            if (has_dirty)
                continue;
            auto it = objects_.find(obj_id);
            if (it == objects_.end())
                break;
            auto& obj = it->second;
            if (obj.cur_gen >= UINT32_MAX)
                break;

            uint32_t sg = obj.cur_gen;
            obj.alive_snaps.push_back(sg);
            obj.cur_gen++;
            snap_gen = sg;

            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::SNAP_CREATE);
            rec.obj_id = obj_id;
            rec.aux0 = sg;
            auto& stg = staging_[active_staging_];
            stg.meta.push_back(rec);
            record_staged_seq_locked(stg);
            ok = true;
            break;
        }
    } catch (...) {
        ok = false;
    }
    cb(ok, snap_gen);
    co_return;
}

TryStatus Store::Impl::try_delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
    if (snap_gen >= UINT32_MAX)
        return TryStatus::Error;
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    WriteGuard lk(mu_);
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    if (faulted())
        return TryStatus::Error;
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return TryStatus::Error;
    auto& obj = it->second;

    uint32_t sg = static_cast<uint32_t>(snap_gen);
    auto sit = std::find(obj.alive_snaps.begin(), obj.alive_snaps.end(), sg);
    if (sit == obj.alive_snaps.end())
        return TryStatus::Error;

    int64_t g_prev = (sit == obj.alive_snaps.begin())
                         ? -1
                         : static_cast<int64_t>(*(sit - 1));
    obj.alive_snaps.erase(sit);

    const auto previous = obj.compact_bytes();
    auto dit = obj.deadlists.find(sg);
    if (dit != obj.deadlists.end()) {
        for (const auto& e : dit->second) {
            if (g_prev < 0 || e.birth_gen > g_prev) {
                obj.history.erase(e.lba_au, e.pba_au, e.birth_gen, e.death_gen);
                quarantine_run(e.pba_au, 1, active_staging_);
            } else {
                obj.deadlists[static_cast<uint32_t>(g_prev)].push_back(e);
            }
        }
        obj.deadlists.erase(sg);
    }
    if (obj.alive_snaps.empty()) {
        obj.live.collapse_birth_gen(obj.cur_gen);
    }

    compact_bytes_ += obj.compact_bytes() - previous;
    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::SNAP_DELETE);
    rec.obj_id = obj_id;
    rec.aux0 = sg;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return TryStatus::Ok;
}

bool Store::Impl::delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
    for (;;) {
        auto st = try_delete_snapshot(obj_id, snap_gen);
        if (st != TryStatus::Busy)
            return st == TryStatus::Ok;
        wait_compact_quiesce_slow();
    }
}

std::vector<uint64_t> Store::Impl::list_snapshots(uint32_t obj_id) const {
    ReadGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return {};
    std::vector<uint64_t> out;
    out.reserve(it->second.alive_snaps.size());
    for (uint32_t g : it->second.alive_snaps)
        out.push_back(g);
    return out;
}

} // namespace rawlog
