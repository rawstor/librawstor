#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>
#include <cassert>
#include <cstring>
#include <optional>
#include <ranges>
#include <span>
#include <thread>
#include <unordered_set>

namespace rawlog {

using detail::decode_meta_batch;
using detail::DecodedMetaBatch;
using detail::max_normal_records_per_batch;
using detail::WriteAttempt;

rawstd::Task<void> Store::Impl::wait_writable(rawio::Queue& q) {
    for (;;) {
        if (!compact_quiesce_.load(std::memory_order_acquire))
            co_return;
        std::shared_ptr<rawthread::Wake> wake;
        {
            std::lock_guard<std::mutex> lk(quiesce_mu_);
            if (!compact_quiesce_.load(std::memory_order_acquire))
                co_return;
            wake = std::make_shared<rawthread::Wake>();
            quiesce_waiters_.push_back(wake);
        }
        co_await wake->wait(q);
    }
}

bool Store::Impl::should_auto_compact(bool rolled_over) const {
    if (meta_chain_.size() < 2)
        return false;
    ReadGuard lk(mu_);
    // Check the reserve on growth, not on every small write to a full pool.
    if (rolled_over && free_seg_count_ < kReservedMetaFreeSegs)
        return true;
    const uint64_t est_live_bytes = compact_bytes_;
    uint64_t target_segs =
        std::max<uint64_t>(2, (est_live_bytes / seg_bytes_) * 2 + 2);
    return meta_chain_.size() > target_segs;
}

bool Store::Impl::should_force_compact_quiesce() const {
    if (meta_chain_.size() < 2)
        return false;
    ReadGuard lk(mu_);
    if (free_seg_count_ < kReservedMetaFreeSegs)
        return true;
    const uint64_t est_live_bytes = compact_bytes_;
    uint64_t target_segs =
        std::max<uint64_t>(2, (est_live_bytes / seg_bytes_) * 2 + 2);
    return meta_chain_.size() > target_segs + 1;
}

rawstd::Task<bool> Store::Impl::compact_meta_log(rawio::Queue& q) {
    if (faulted())
        co_return false;
    bool acquired = false;
    if (!co_await acquire_flush_lane(
            q, /*do_fsync=*/false, /*drain_sub_au=*/false, /*want_seq=*/0,
            /*reclaim_quarantine=*/true, acquired
        ))
        co_return false;
    if (!acquired)
        co_return false;

    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq, true, false};

    try {
        if (!co_await flush_wave(
                q, /*do_fsync=*/true, done_seq, /*allow_auto_compact=*/false
            ))
            co_return false;

        size_t to_compact =
            (meta_chain_.size() > 1) ? (meta_chain_.size() - 1) : 0;
        for (size_t i = 0; i < to_compact; ++i) {
            bool skipped_dirty = false;
            if (!co_await compact_oldest_meta_seg(
                    q, /*manual=*/true, &skipped_dirty
                ))
                co_return false;
            if (skipped_dirty)
                co_return false;
        }
    } catch (...) {
        co_return false;
    }
    ok = true;
    co_return true;
}

Store::Impl::FilteredMetaSeg Store::Impl::parse_and_filter_meta_seg(
    const uint8_t* seg_data, uint64_t start_lsn
) {
    FilteredMetaSeg out;

    // The caller owns the immutable segment throughout filtering. Keep
    // validated batch views so we can process dense regions first.
    std::vector<std::span<const MetaRecord>> old_recs;
    std::vector<std::span<const CompactDenseRegion>> old_dense;
    size_t dense_count = 0;
    std::vector<uint32_t> old_obj_meta_ids;
    uint32_t pos = 0;
    uint64_t expected_lsn = start_lsn;
    bool closed = false;

    while (pos + kBlockAlign <= seg_bytes_) {
        DecodedMetaBatch batch;
        if (!decode_meta_batch(
                seg_data, seg_bytes_, pos, expected_lsn, journal_seed_, batch
            )) {
            out.corrupt = true;
            return out;
        }

        if (batch.hdr.flags == kBatchFlagNormal) {
            std::span records(batch.recs, batch.hdr.record_count);
            for (const auto& rec : records) {
                if (static_cast<MetaOp>(rec.op) == MetaOp::LINK_NEXT_SEG) {
                    if (records.size() != 1) {
                        out.corrupt = true;
                        return out;
                    }
                    closed = true;
                }
            }
            if (!closed)
                old_recs.push_back(records);
        } else if (batch.hdr.flags == kBatchFlagDenseRegion) {
            old_dense.emplace_back(batch.dense, batch.hdr.record_count);
            dense_count += batch.hdr.record_count;
        } else {
            old_obj_meta_ids.push_back(batch.obj_meta.obj_id);
        }

        pos += batch.hdr.total_bytes;
        expected_lsn++;
        if (closed)
            break;
    }
    if (!closed) {
        out.corrupt = true;
        return out;
    }

    out.keep_dense.reserve(dense_count);

    // Short ReadGuard(mu_): filter ONLY records still alive in RAM!
    // Avoid exporting a full 2,064 B CompactDenseRegion when a compacted
    // segment only references a handful of scattered LBAs in that region.
    static constexpr uint32_t kDenseEmitThreshold = 16;
    std::vector<MetaRecord> keep_recs;
    std::unordered_set<uint64_t> emitted_dense; // (obj_id << 32) | reg_idx
    std::unordered_map<uint64_t, uint32_t> dense_region_counts;
    std::unordered_set<uint32_t> emitted_objs;
    std::unordered_set<uint32_t> emitted_obj_metas;
    std::unordered_set<uint64_t> emitted_snaps; // (obj_id << 32) | snap_gen
    std::unordered_set<uint64_t> emitted_hist;  // (obj_id << 32) | pba
    std::unordered_set<uint32_t> emitted_prepares;

    {
        ReadGuard lk(mu_);

        // CRITICAL: RAM objects_ MUST equal durable on-disk state when
        // filtering old_seg! If any unflushed mutations exist in the active
        // staging buffer, filtering against RAM would drop still-needed durable
        // mappings or export unflushed PBAs into dense regions.
        if (!staging_[active_staging_].is_empty()) {
            out.skipped_dirty = true;
            return out;
        }

        auto maybe_emit_dense = [&](const ObjectState& obj, uint32_t reg_idx) {
            uint64_t key = (static_cast<uint64_t>(obj.id) << 32) | reg_idx;
            if (emitted_dense.insert(key).second) {
                CompactDenseRegion dr{};
                if (obj.live.export_dense_region(obj.id, reg_idx, dr)) {
                    out.keep_dense.push_back(dr);
                }
            }
        };

        auto check_pba_in_live_or_hist = [&](const ObjectState& obj,
                                             uint32_t lba, uint32_t pba) {
            MapLookup cur = obj.live.lookup(lba);
            if (cur.pba == pba) {
                uint32_t reg_idx = lba / kRegionAus;
                if (obj.live.is_dense_region(reg_idx)) {
                    uint64_t rkey =
                        (static_cast<uint64_t>(obj.id) << 32) | reg_idx;
                    if (emitted_dense.contains(rkey)) {
                        return;
                    }
                    ++dense_region_counts[rkey];
                }
                MetaRecord lr{};
                lr.op = static_cast<uint8_t>(MetaOp::COMPACT_LIVE);
                lr.flags = 1;
                lr.len_aus = 1;
                lr.obj_id = obj.id;
                lr.lba_au = lba;
                lr.pba_au = pba;
                lr.aux0 = cur.birth_gen;
                keep_recs.push_back(lr);
                return;
            }
            uint32_t hb = 0, hd = 0;
            uint64_t hlsn = 0;
            if (obj.history.find_pba(lba, pba, hb, hd, &hlsn)) {
                if (hlsn >= expected_lsn)
                    return;
                uint64_t hkey = (static_cast<uint64_t>(obj.id) << 32) | pba;
                if (emitted_hist.insert(hkey).second) {
                    MetaRecord hr{};
                    hr.op = static_cast<uint8_t>(MetaOp::COMPACT_HIST);
                    hr.flags = 1;
                    hr.len_aus = 1;
                    hr.obj_id = obj.id;
                    hr.lba_au = lba;
                    hr.pba_au = pba;
                    hr.aux0 = hb;
                    hr.aux1 = hd;
                    keep_recs.push_back(hr);
                }
            }
        };

        for (const auto& dr : std::views::join(old_dense)) {
            auto oit = objects_.find(dr.obj_id);
            if (oit == objects_.end())
                continue;
            uint32_t base_lba = dr.reg_idx * kRegionAus;
            if (oit->second.live.is_dense_region(dr.reg_idx)) {
                maybe_emit_dense(oit->second, dr.reg_idx);
                if (oit->second.history.size() == 0)
                    continue;
                for (uint32_t i = 0; i < kRegionAus; ++i) {
                    if (dr.pba[i] == kInvalidPba)
                        continue;
                    uint32_t lba = base_lba + i;
                    uint32_t hb = 0, hd = 0;
                    uint64_t hlsn = 0;
                    if (oit->second.history.find_pba(
                            lba, dr.pba[i], hb, hd, &hlsn
                        )) {
                        if (hlsn >= expected_lsn)
                            continue;
                        uint64_t hkey =
                            (static_cast<uint64_t>(dr.obj_id) << 32) |
                            dr.pba[i];
                        if (emitted_hist.insert(hkey).second) {
                            MetaRecord hr{};
                            hr.op = static_cast<uint8_t>(MetaOp::COMPACT_HIST);
                            hr.flags = 1;
                            hr.len_aus = 1;
                            hr.obj_id = dr.obj_id;
                            hr.lba_au = lba;
                            hr.pba_au = dr.pba[i];
                            hr.aux0 = hb;
                            hr.aux1 = hd;
                            keep_recs.push_back(hr);
                        }
                    }
                }
            } else {
                for (uint32_t i = 0; i < kRegionAus; ++i) {
                    if (dr.pba[i] != kInvalidPba) {
                        check_pba_in_live_or_hist(
                            oit->second, base_lba + i, dr.pba[i]
                        );
                    }
                }
            }
        }

        for (const auto& rec : std::views::join(old_recs)) {
            auto op = static_cast<MetaOp>(rec.op);
            switch (op) {
            case MetaOp::OBJ_CREATE: {
                auto oit = objects_.find(rec.obj_id);
                if (oit != objects_.end() &&
                    emitted_objs.insert(rec.obj_id).second) {
                    MetaRecord oc{};
                    oc.op = static_cast<uint8_t>(MetaOp::OBJ_CREATE);
                    oc.flags = 1;
                    oc.obj_id = rec.obj_id;
                    oc.aux0 = oit->second.cur_gen;
                    oc.aux1 = oit->second.live.size_aus();
                    keep_recs.push_back(oc);
                }
                break;
            }
            case MetaOp::SNAP_CREATE: {
                auto oit = objects_.find(rec.obj_id);
                if (oit != objects_.end()) {
                    uint32_t sg = static_cast<uint32_t>(rec.aux0);
                    if (std::find(
                            oit->second.alive_snaps.begin(),
                            oit->second.alive_snaps.end(), sg
                        ) != oit->second.alive_snaps.end()) {
                        uint64_t skey =
                            (static_cast<uint64_t>(rec.obj_id) << 32) | sg;
                        if (emitted_snaps.insert(skey).second) {
                            MetaRecord sc{};
                            sc.op = static_cast<uint8_t>(MetaOp::SNAP_CREATE);
                            sc.flags = 1;
                            sc.obj_id = rec.obj_id;
                            sc.aux0 = sg;
                            keep_recs.push_back(sc);
                            oit->second.history.for_each_with_lsn(
                                [&](uint32_t lba, uint32_t pba, uint32_t bgen,
                                    uint32_t dgen, uint64_t hlsn) {
                                    if (bgen > sg || sg >= dgen)
                                        return;
                                    if (hlsn >= expected_lsn)
                                        return;
                                    uint64_t hkey =
                                        (static_cast<uint64_t>(rec.obj_id)
                                         << 32) |
                                        pba;
                                    if (emitted_hist.insert(hkey).second) {
                                        MetaRecord hr{};
                                        hr.op = static_cast<uint8_t>(
                                            MetaOp::COMPACT_HIST
                                        );
                                        hr.flags = 1;
                                        hr.len_aus = 1;
                                        hr.obj_id = rec.obj_id;
                                        hr.lba_au = lba;
                                        hr.pba_au = pba;
                                        hr.aux0 = bgen;
                                        hr.aux1 = dgen;
                                        keep_recs.push_back(hr);
                                    }
                                }
                            );
                        }
                    }
                }
                break;
            }
            case MetaOp::PREPARE: {
                auto tit = pending_txs_.find(rec.aux0);
                if (tit != pending_txs_.end()) {
                    // Rotation can put older extents after newer ones.
                    auto candidates = std::ranges::equal_range(
                        tit->second.extents, rec.aux1, {},
                        &PendingTxExtent::ordinal
                    );
                    auto it =
                        std::ranges::find_if(candidates, [&](const auto& e) {
                            return e.obj_id == rec.obj_id &&
                                   e.lba_au == rec.lba_au &&
                                   e.pba_au == rec.pba_au &&
                                   e.len_aus == rec.len_aus;
                        });
                    if (it != candidates.end()) {
                        if (emitted_prepares.insert(rec.pba_au).second) {
                            MetaRecord pr = rec;
                            pr.flags = 1;
                            pr.data_hash = it->data_hash;
                            keep_recs.push_back(pr);
                        }
                        break;
                    }
                }
                // A later transaction can reuse a committed transaction's ID.
                // Its predecessor may still own live or snapshot blocks.
                [[fallthrough]];
            }
            case MetaOp::PUT:
            case MetaOp::COMPACT_LIVE: {
                auto oit = objects_.find(rec.obj_id);
                if (oit == objects_.end())
                    break;
                const auto& obj = oit->second;
                for (uint16_t i = 0; i < rec.len_aus; ++i) {
                    const auto lba = rec.lba_au + i;
                    const auto pba = rec.pba_au + i;
                    check_pba_in_live_or_hist(obj, lba, pba);
                    // If only PREPARE rotates out, the surviving COMMIT
                    // cannot retire a PUT from a later segment. Preserve
                    // the version it displaced, including for dense maps.
                    if (op != MetaOp::PREPARE || !obj.history.size())
                        continue;
                    auto live = obj.live.lookup(lba);
                    uint32_t birth = live.birth_gen, death;
                    if (live.pba != pba &&
                        !obj.history.find_pba(lba, pba, birth, death))
                        continue;
                    if (birth) {
                        auto prior = obj.history.lookup(lba, birth - 1);
                        if (prior != kInvalidPba)
                            check_pba_in_live_or_hist(obj, lba, prior);
                    }
                }
                break;
            }
            case MetaOp::COMPACT_HIST: {
                auto oit = objects_.find(rec.obj_id);
                if (oit == objects_.end())
                    break;
                check_pba_in_live_or_hist(oit->second, rec.lba_au, rec.pba_au);
                break;
            }
            case MetaOp::COMMIT:
            case MetaOp::ABORT:
            case MetaOp::SNAP_DELETE:
            case MetaOp::OBJ_DELETE:
            case MetaOp::LINK_NEXT_SEG:
            case MetaOp::DISCARD:
            case MetaOp::OBJ_META:
                break;
            }
        }

        // Promote dense regions that have enough live records in this segment
        // for a CompactDenseRegion to be smaller than individual COMPACT_LIVE
        // entries, and drop their redundant COMPACT_LIVE records.
        bool promoted_any_dense = false;
        for (const auto& [rkey, count] : dense_region_counts) {
            if (count < kDenseEmitThreshold)
                continue;
            uint32_t oid = static_cast<uint32_t>(rkey >> 32);
            uint32_t reg_idx = static_cast<uint32_t>(rkey & 0xFFFFFFFFu);
            auto oit = objects_.find(oid);
            if (oit != objects_.end() &&
                oit->second.live.is_dense_region(reg_idx)) {
                maybe_emit_dense(oit->second, reg_idx);
                promoted_any_dense = true;
            }
        }
        if (promoted_any_dense) {
            std::erase_if(keep_recs, [&](const MetaRecord& r) {
                if (static_cast<MetaOp>(r.op) != MetaOp::COMPACT_LIVE)
                    return false;
                uint64_t rkey = (static_cast<uint64_t>(r.obj_id) << 32) |
                                (r.lba_au / kRegionAus);
                return emitted_dense.contains(rkey);
            });
        }

        // expected_lsn is just past the closing link. Never copy a newer
        // value back out of an obsolete segment. Since we retire segments
        // in order, the original LSN remains a lower bound after relocation.
        for (uint32_t oid : old_obj_meta_ids) {
            auto oit = objects_.find(oid);
            if (oit != objects_.end() && oit->second.meta.lsn < expected_lsn &&
                !oit->second.meta.blob.empty() &&
                emitted_obj_metas.insert(oid).second) {
                out.keep_obj_metas.push_back({oid, oit->second.meta.blob});
            }
        }
    }

    // Coalesce adjacent single-AU COMPACT_LIVE records
    out.coalesced_recs.reserve(keep_recs.size());
    for (const auto& r : keep_recs) {
        if (!out.coalesced_recs.empty() &&
            r.op == static_cast<uint8_t>(MetaOp::COMPACT_LIVE) &&
            out.coalesced_recs.back().op ==
                static_cast<uint8_t>(MetaOp::COMPACT_LIVE) &&
            out.coalesced_recs.back().obj_id == r.obj_id &&
            out.coalesced_recs.back().aux0 == r.aux0 &&
            out.coalesced_recs.back().lba_au +
                    out.coalesced_recs.back().len_aus ==
                r.lba_au &&
            out.coalesced_recs.back().pba_au +
                    out.coalesced_recs.back().len_aus ==
                r.pba_au &&
            out.coalesced_recs.back().len_aus < 65000) {
            out.coalesced_recs.back().len_aus = static_cast<uint16_t>(
                out.coalesced_recs.back().len_aus + r.len_aus
            );
        } else {
            out.coalesced_recs.push_back(r);
        }
    }
    return out;
}

rawstd::Task<bool> Store::Impl::compact_oldest_meta_seg(
    rawio::Queue& q, bool manual, bool* out_skipped_dirty
) {
    if (faulted())
        co_return false;
    if (out_skipped_dirty)
        *out_skipped_dirty = false;
    if (meta_chain_.size() < 2)
        co_return true;

    bool dirty_now = false;
    {
        ReadGuard lk(mu_);
        dirty_now = !staging_[active_staging_].is_empty();
    }
    bool need_quiesce = manual || should_force_compact_quiesce();
    if (dirty_now && !need_quiesce) {
        if (out_skipped_dirty)
            *out_skipped_dirty = true;
        co_return true;
    }

    uint32_t old_seg = meta_chain_[0].seg_id;
    uint64_t start_lsn = meta_chain_[0].first_lsn;
    MetaSegEntry next_entry = meta_chain_[1];
    AlignedBuffer seg_buf(seg_bytes_, kBlockAlign);
    if (!co_await pread_exact(
            q, fd_, seg_to_disk_offset(old_seg), seg_buf.ptr, seg_bytes_
        ))
        co_return false;

    FilteredMetaSeg f = parse_and_filter_meta_seg(seg_buf.bytes(), start_lsn);
    if (f.corrupt)
        co_return false;
    std::optional<QuiesceGuard> quiesce_guard;
    if (f.skipped_dirty) {
        if (!need_quiesce) {
            if (out_skipped_dirty)
                *out_skipped_dirty = true;
            co_return true;
        }
        {
            std::lock_guard<std::mutex> qlk(quiesce_mu_);
            compact_quiesce_.store(true, std::memory_order_release);
        }
        quiesce_guard.emplace(this);

        uint64_t dummy_seq = flushed_seq_.load(std::memory_order_acquire);
        if (!co_await flush_wave(
                q, /*do_fsync=*/true, dummy_seq,
                /*allow_auto_compact=*/false
            )) {
            co_return false;
        }
        f = parse_and_filter_meta_seg(seg_buf.bytes(), start_lsn);
        if (f.corrupt)
            co_return false;
        if (f.skipped_dirty) {
            if (out_skipped_dirty)
                *out_skipped_dirty = true;
            co_return true;
        }
    }

    MetaLogCheckpoint cp = save_meta_log_checkpoint();
    struct CheckpointRollbackGuard {
        Impl* store;
        MetaLogCheckpoint cp;
        bool active = true;
        void dismiss() noexcept { active = false; }
        ~CheckpointRollbackGuard() {
            if (active)
                store->rollback_meta_log_checkpoint(cp);
        }
    } cp_guard{this, cp};
    uint64_t last_lsn = durable_lsn_;
    const uint32_t max_normal_per_batch =
        max_normal_records_per_batch(seg_bytes_);
    const uint32_t max_dense_per_batch =
        (std::min<uint32_t>(256 * 1024, seg_bytes_ - 2 * kBlockAlign) -
         static_cast<uint32_t>(sizeof(MetaBatchHeader))) /
        static_cast<uint32_t>(sizeof(CompactDenseRegion));

    std::vector<IoRequest> reqs;
    std::vector<size_t> link_req_indices;
    std::vector<AlignedBuffer> owned_bufs;
    meta_io_buf_in_reqs_ = false;
    auto enqueue_meta = [&](uint32_t flags, const void* payload,
                            uint32_t payload_bytes, uint32_t record_count) {
        const size_t before = reqs.size();
        if (!enqueue_meta_batch(
                flags, payload, payload_bytes, record_count, owned_bufs, reqs,
                last_lsn, /*allow_last_block=*/true
            )) {
            return false;
        }
        if (reqs.size() > before + 1)
            link_req_indices.push_back(before);
        return true;
    };
    // No copy has been submitted yet. Running out of scratch space
    // must not turn a durable user flush into an I/O failure. Manual
    // compaction still reports that it could not complete.
    auto no_workspace = [&] {
        cp_guard.dismiss();
        rollback_meta_log_checkpoint(cp);
        return !manual;
    };
    uint64_t first_hist_lsn = 0;
    for (size_t off = 0; off < f.coalesced_recs.size();
         off += max_normal_per_batch) {
        uint32_t cnt = static_cast<uint32_t>(std::min<size_t>(
            max_normal_per_batch, f.coalesced_recs.size() - off
        ));
        if (!enqueue_meta(
                kBatchFlagNormal, f.coalesced_recs.data() + off,
                cnt * static_cast<uint32_t>(sizeof(MetaRecord)), cnt
            )) {
            co_return no_workspace();
        }
        if (first_hist_lsn == 0)
            first_hist_lsn = last_lsn;
    }
    for (size_t off = 0; off < f.keep_dense.size();
         off += max_dense_per_batch) {
        uint32_t cnt = static_cast<uint32_t>(
            std::min<uint32_t>(max_dense_per_batch, f.keep_dense.size() - off)
        );
        if (!enqueue_meta(
                kBatchFlagDenseRegion, f.keep_dense.data() + off,
                cnt * static_cast<uint32_t>(sizeof(CompactDenseRegion)), cnt
            )) {
            co_return no_workspace();
        }
    }
    for (const auto& om : f.keep_obj_metas) {
        std::vector<uint8_t> payload(sizeof(ObjMetaHeader) + om.blob.size());
        ObjMetaHeader oh{om.obj_id, static_cast<uint32_t>(om.blob.size())};
        std::memcpy(payload.data(), &oh, sizeof(oh));
        const size_t blob_offset = sizeof(oh);
        std::memcpy(
            payload.data() + blob_offset, om.blob.data(), om.blob.size()
        );
        if (!enqueue_meta(
                kBatchFlagObjMeta, payload.data(),
                static_cast<uint32_t>(payload.size()), 1
            )) {
            co_return no_workspace();
        }
    }

    const bool wrote_reqs = !reqs.empty();
    if (wrote_reqs) {
        if (post_open_rollover_fence_ && !link_req_indices.empty()) {
            // When Store::open() skipped write_recovery_barrier(), persist
            // target segment heads before writing any rollover link.
            std::vector<IoRequest> first_reqs;
            std::vector<IoRequest> link_reqs;
            first_reqs.reserve(reqs.size() - link_req_indices.size());
            link_reqs.reserve(link_req_indices.size());
            size_t li = 0;
            for (size_t i = 0; i < reqs.size(); ++i) {
                if (li < link_req_indices.size() && i == link_req_indices[li]) {
                    link_reqs.push_back(reqs[i]);
                    ++li;
                } else {
                    first_reqs.push_back(reqs[i]);
                }
            }
            {
                if (faulted())
                    co_return false;
                WriteAttempt attempt(faulted_);
                if (!attempt.finish(co_await submit_batch(q, fd_, first_reqs)))
                    co_return false;
            }
            if (faulted())
                co_return false;
            {
                WriteAttempt attempt(faulted_);
                if (!attempt.finish(co_await fsync_device(q, fd_)))
                    co_return false;
            }
            reqs = std::move(link_reqs);
        }
        {
            if (faulted())
                co_return false;
            WriteAttempt attempt(faulted_);
            if (!attempt.finish(co_await submit_batch(q, fd_, reqs)))
                co_return false;
        }
        if (faulted())
            co_return false;
        WriteAttempt attempt(faulted_);
        if (!attempt.finish(co_await fsync_device(q, fd_)))
            co_return false;
    }
    cp_guard.dismiss();

    AlignedBuffer sb_buf(kBlockAlign, kBlockAlign);
    Superblock sb = make_superblock(next_entry);
    std::memcpy(sb_buf.ptr, &sb, sizeof(sb));
    uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;
    {
        if (faulted())
            co_return false;
        WriteAttempt attempt(faulted_);
        if (!attempt.finish(
                co_await pwrite_exact(q, fd_, slot_off, sb_buf.ptr, kBlockAlign)
            ))
            co_return false;
    }
    {
        if (faulted())
            co_return false;
        WriteAttempt attempt(faulted_);
        if (!attempt.finish(co_await fsync_device(q, fd_)))
            co_return false;
    }

    {
        WriteGuard lk(mu_);
        if (wrote_reqs) {
            reusable_lsn_ = std::max(reusable_lsn_, last_lsn);
            post_open_rollover_fence_ = false;
        }
        if (first_hist_lsn > 0) {
            for (const auto& r : f.coalesced_recs) {
                if (static_cast<MetaOp>(r.op) == MetaOp::COMPACT_HIST) {
                    auto oit = objects_.find(r.obj_id);
                    if (oit != objects_.end()) {
                        oit->second.history.set_compact_lsn(
                            r.lba_au, r.pba_au, first_hist_lsn
                        );
                    }
                }
            }
        }
        meta_chain_.pop_front();
        assert(
            !meta_chain_.empty() &&
            meta_chain_.front().seg_id == next_entry.seg_id
        );
        if (last_lsn > durable_lsn_)
            durable_lsn_ = last_lsn;
        free_meta_seg_locked(old_seg);
        stats_.meta_compactions++;
        stats_.dense_compactions += f.keep_dense.size();
    }
    co_return true;
}

Store::Impl::QuiesceGuard::~QuiesceGuard() {
    std::vector<std::shared_ptr<rawthread::Wake>> waiters;
    {
        std::lock_guard<std::mutex> lk(store->quiesce_mu_);
        store->compact_quiesce_.store(false, std::memory_order_release);
        waiters.swap(store->quiesce_waiters_);
    }
    for (auto& w : waiters) {
        try {
            w->signal();
        } catch (...) {
        }
    }
}

rawstd::Task<void> Store::wait_writable(rawio::Queue& q) {
    return impl_->wait_writable(q);
}

rawstd::Task<bool> Store::compact_meta_log(rawio::Queue& q) {
    return impl_->compact_meta_log(q);
}

} // namespace rawlog
