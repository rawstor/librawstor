#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <ranges>
#include <unordered_set>
#include <xxhash.h>

namespace rawlog {

using detail::decode_meta_batch;
using detail::DecodedMetaBatch;

rawstd::Task<bool> Store::Impl::write_recovery_barrier(rawio::Queue& q) {
    const uint64_t recovered_lsn = next_lsn_ - 1;
    if (!co_await fsync_device(q, fd_))
        co_return false;
    durable_lsn_ = recovered_lsn;
    const uint32_t new_epoch = next_recovery_epoch_ + 1;
    if (new_epoch == 0)
        co_return false;
    std::vector<AlignedBuffer> owned_bufs;
    std::vector<IoRequest> reqs;
    uint64_t barrier_lsn = 0;
    meta_io_buf_in_reqs_ = false;
    if (!enqueue_meta_batch(
            batch_flag_normal, nullptr, 0, 0, owned_bufs, reqs, barrier_lsn,
            /*allow_last_block=*/true, new_epoch
        )) {
        co_return false;
    }
    if (reqs.size() == 2) {
        // Rollover emits [link, barrier]. A lost link can leave a valid
        // batch at the same LSN in the target segment. Persist the new
        // head before making the link reachable.
        const auto& head = reqs.back();
        if (!co_await pwrite_exact(
                q, fd_, head.offset, head.buf, head.length
            ) ||
            !co_await fsync_device(q, fd_))
            co_return false;
        reqs.pop_back();
    }
    if (!co_await submit_batch(q, fd_, reqs) || !co_await fsync_device(q, fd_))
        co_return false;

    journal_epoch_ = new_epoch;
    next_recovery_epoch_ = new_epoch;
    durable_lsn_ = barrier_lsn;
    reusable_lsn_ = recovered_lsn;
    co_return true;
}

static bool needs_data_hash(const MetaRecord& rec) {
    auto op = static_cast<MetaOp>(rec.op);
    return op == MetaOp::PUT ||
           (op == MetaOp::EC_PUT_UNDO &&
            (rec.flags & (kEcUndoFlagCompacted | kEcUndoFlagZero)) == 0);
}

rawstd::Task<Store::Impl::DataVerifyStatus>
Store::Impl::verify_batch_data_hashes(
    rawio::Queue& q, const std::vector<MetaRecord>& recs
) {
    for (const auto& rec : recs) {
        if (needs_data_hash(rec)) {
            size_t nbytes = static_cast<size_t>(rec.len_aus) * cfg_.au_size;
            AlignedBuffer tmp(nbytes, block_align);
            if (!co_await pread_exact(
                    q, fd_, pba_to_disk_offset(rec.pba_au), tmp.ptr, nbytes
                ))
                co_return DataVerifyStatus::IoError;
            uint64_t actual = XXH3_64bits(tmp.ptr, nbytes);
            if (actual != rec.data_hash)
                co_return DataVerifyStatus::Mismatch;
        }
    }
    co_return DataVerifyStatus::Ok;
}

struct Store::Impl::ReplayState {
    std::unordered_set<uint32_t> awaiting_meta;
    std::unordered_map<uint32_t, ObjMetaValue> deferred_obj_metas;
    std::unordered_set<uint32_t> known_generations;
};

bool Store::Impl::apply_replay_record(
    const MetaRecord& rec, ReplayState& state
) {
    auto& deferred_obj_metas = state.deferred_obj_metas;
    auto ensure_obj = [&](uint32_t obj_id,
                          uint32_t min_size_aus) -> ObjectState& {
        auto it = objects_.find(obj_id);
        if (it == objects_.end()) {
            ObjectState obj;
            obj.id = obj_id;
            obj.cur_gen = 0;
            obj.incarnation = next_incarnation_++;
            obj.live.resize_aus(min_size_aus);
            auto dit = deferred_obj_metas.find(obj_id);
            if (dit != deferred_obj_metas.end()) {
                obj.meta = std::move(dit->second);
                deferred_obj_metas.erase(dit);
            }
            it = objects_.emplace(obj_id, std::move(obj)).first;
        } else if (min_size_aus > it->second.live.size_aus()) {
            it->second.live.resize_aus(min_size_aus);
        }
        return it->second;
    };

    auto resolve_generation = [&](ObjectState& obj, uint32_t gen) {
        if (!state.known_generations.insert(rec.obj_id).second)
            return;
        obj.cur_gen = gen;
    };

    auto op = static_cast<MetaOp>(rec.op);
    switch (op) {
    case MetaOp::OBJ_CREATE: {
        // The previous open may have discarded a torn create and allowed
        // the caller to reuse its id. Never inherit its data or size.
        if (state.awaiting_meta.erase(rec.obj_id)) {
            objects_.erase(rec.obj_id);
            state.known_generations.erase(rec.obj_id);
        }
        const bool had_deferred_meta = deferred_obj_metas.contains(rec.obj_id);
        auto& obj = ensure_obj(rec.obj_id, static_cast<uint32_t>(rec.aux1));
        if ((rec.flags & create_requires_meta) && !had_deferred_meta)
            state.awaiting_meta.insert(rec.obj_id);
        resolve_generation(obj, static_cast<uint32_t>(rec.aux0));
        if (rec.aux0 > obj.cur_gen)
            obj.cur_gen = static_cast<uint32_t>(rec.aux0);
        break;
    }
    case MetaOp::OBJ_DELETE: {
        state.awaiting_meta.erase(rec.obj_id);
        state.known_generations.erase(rec.obj_id);
        objects_.erase(rec.obj_id);
        deferred_obj_metas.erase(rec.obj_id);
        break;
    }
    case MetaOp::PUT: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + rec.len_aus);
        resolve_generation(obj, static_cast<uint32_t>(rec.aux0));
        apply_live_overwrite(
            obj, rec.lba_au, rec.len_aus, rec.pba_au,
            static_cast<uint32_t>(rec.aux0), false, 0
        );
        break;
    }
    case MetaOp::DISCARD: {
        auto it = objects_.find(rec.obj_id);
        if (it != objects_.end()) {
            apply_live_discard(it->second, rec.lba_au, rec.len_aus, false, 0);
        }
        break;
    }
    case MetaOp::SNAP_CREATE: {
        if (rec.aux0 >= UINT32_MAX)
            return false;
        auto& obj = ensure_obj(rec.obj_id, 1);
        if (!rec.flags)
            resolve_generation(obj, static_cast<uint32_t>(rec.aux0));
        uint32_t sg = static_cast<uint32_t>(rec.aux0);
        if (std::find(obj.alive_snaps.begin(), obj.alive_snaps.end(), sg) ==
            obj.alive_snaps.end()) {
            obj.alive_snaps.push_back(sg);
            std::sort(obj.alive_snaps.begin(), obj.alive_snaps.end());
        }
        if (obj.cur_gen <= sg) {
            obj.cur_gen = static_cast<uint32_t>(sg + 1);
        }
        break;
    }
    case MetaOp::SNAP_DELETE: {
        auto it = objects_.find(rec.obj_id);
        if (it != objects_.end()) {
            // A relocated SNAP_CREATE may still follow this deletion.
            // Keep history until the complete snapshot set is known.
            std::erase(it->second.alive_snaps, static_cast<uint32_t>(rec.aux0));
        }
        break;
    }
    case MetaOp::COMPACT_LIVE: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + rec.len_aus);
        obj.live.set_range(
            rec.lba_au, rec.len_aus, rec.pba_au,
            static_cast<uint32_t>(rec.aux0), nullptr
        );
        break;
    }
    case MetaOp::COMPACT_HIST: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + 1);
        uint32_t bgen = static_cast<uint32_t>(rec.aux0);
        uint32_t dgen = static_cast<uint32_t>(rec.aux1);
        obj.history.insert(rec.lba_au, rec.pba_au, bgen, dgen, /*dedup=*/true);
        break;
    }
    case MetaOp::EC_PUT_UNDO: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + rec.len_aus);
        const uint64_t seq = rec.aux0;
        const uint32_t epoch = static_cast<uint32_t>(rec.aux1 >> 32);
        const uint32_t ws = static_cast<uint32_t>(rec.aux1 & 0xFFFFFFFFu);
        const bool is_zero = (rec.flags & kEcUndoFlagZero) != 0;

        if (seq <= obj.ec_trimmed_seq)
            break;

        // Multi-run EC_PUT_UNDO shares the same seq; keep ec_undo sorted by
        // seq so concurrent disjoint-stripe writes replay cleanly.
        EcUndoRecord* urec = nullptr;
        auto existing = std::lower_bound(
            obj.ec_undo.begin(), obj.ec_undo.end(), seq,
            [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
        );
        if (existing != obj.ec_undo.end() && existing->seq == seq) {
            // Multi-run continuation or compacted duplicate
            bool dup_run = false;
            for (const auto& nr : existing->new_runs) {
                if (nr.lba_au == rec.lba_au && nr.pba_au == rec.pba_au) {
                    dup_run = true;
                    break;
                }
            }
            if (dup_run || (is_zero && existing->zero))
                break;
            urec = &(*existing);
        } else {
            EcUndoRecord fresh{};
            fresh.seq = seq;
            fresh.epoch = epoch;
            fresh.write_set = ws;
            fresh.lba_au = rec.lba_au;
            fresh.write_gen = obj.cur_gen;
            fresh.len_aus = rec.len_aus;
            fresh.zero = is_zero;
            urec = &(*obj.ec_undo.insert(existing, std::move(fresh)));
        }

        auto capture_old = [&](uint32_t olba, uint32_t opba, uint16_t olen,
                               uint32_t obirth) {
            urec->old_runs.push_back({olba, opba, olen, obirth});
        };
        if (is_zero) {
            obj.live.clear_range(rec.lba_au, rec.len_aus, capture_old);
        } else {
            obj.live.set_range(
                rec.lba_au, rec.len_aus, rec.pba_au, obj.cur_gen, capture_old
            );
            urec->new_runs.push_back(
                {rec.lba_au, rec.pba_au, rec.len_aus, rec.data_hash}
            );
            const uint32_t run_end = rec.lba_au + rec.len_aus;
            const uint32_t u_end = urec->lba_au + urec->len_aus;
            if (run_end > u_end)
                urec->len_aus = static_cast<uint16_t>(run_end - urec->lba_au);
        }
        break;
    }
    case MetaOp::EC_ROLLBACK: {
        auto it = objects_.find(rec.obj_id);
        if (it != objects_.end()) {
            auto& obj = it->second;
            auto uit = std::lower_bound(
                obj.ec_undo.begin(), obj.ec_undo.end(), rec.aux0,
                [](const EcUndoRecord& u, uint64_t s) { return u.seq < s; }
            );
            if (uit != obj.ec_undo.end() && uit->seq == rec.aux0) {
                auto urec = std::move(*uit);
                obj.ec_undo.erase(uit);
                obj.live.clear_range(
                    urec.lba_au, urec.len_aus,
                    [](uint32_t, uint32_t, uint16_t, uint32_t) {}
                );
                for (const auto& oldr : urec.old_runs) {
                    obj.live.set_range(
                        oldr.lba_au, oldr.len_aus, oldr.pba_au, oldr.birth_gen,
                        [](uint32_t, uint32_t, uint16_t, uint32_t) {}
                    );
                }
            }
        }
        break;
    }
    case MetaOp::EC_TRIM_UNDO: {
        auto& obj = ensure_obj(rec.obj_id, 1);
        if (rec.aux0 > obj.ec_trimmed_seq) {
            obj.ec_trimmed_seq = rec.aux0;
            obj.ec_written_trimmed_seq = rec.aux0;
            obj.ec_durable_trimmed_seq = rec.aux0;
            while (!obj.ec_undo.empty() &&
                   obj.ec_undo.front().seq <= rec.aux0) {
                const auto& u = obj.ec_undo.front();
                const uint32_t death_gen = u.write_gen;
                auto snap_ub = std::lower_bound(
                    obj.alive_snaps.begin(), obj.alive_snaps.end(), death_gen
                );
                for (const auto& oldr : u.old_runs) {
                    if (snap_ub != obj.alive_snaps.begin()) {
                        const uint32_t cover_snap = *(snap_ub - 1);
                        if (cover_snap >= oldr.birth_gen) {
                            for (uint16_t i = 0; i < oldr.len_aus; ++i) {
                                obj.history.insert(
                                    oldr.lba_au + i, oldr.pba_au + i,
                                    oldr.birth_gen, death_gen
                                );
                                obj.deadlists[cover_snap].push_back(
                                    {oldr.lba_au + i, oldr.pba_au + i,
                                     oldr.birth_gen, death_gen}
                                );
                            }
                        }
                    }
                }
                obj.ec_undo.pop_front();
            }
        }
        break;
    }
    case MetaOp::LINK_NEXT_SEG:
    case MetaOp::OBJ_META:
        break;
    }
    return true;
}

rawstd::Task<bool>
Store::Impl::replay_meta_log(rawio::Queue& q, const Superblock& sb) {
    recovery_barrier_needed_ = true;
    replay_io_error_ = false;
    if (sb.meta_tail_seg >= total_segments_)
        co_return false;

    struct ParsedBatch {
        uint64_t lsn;
        uint64_t durable_lsn;
        uint32_t seg_id;
        uint32_t next_off;
        uint32_t flags;
        uint32_t linked_next_seg = invalid_seg;
        bool needs_verification = false;
        std::vector<MetaRecord> recs;
        std::vector<CompactDenseRegion> dense;
        PendingObjMeta obj_meta;
    };
    std::deque<ParsedBatch> pending;
    std::vector<std::pair<uint64_t, MetaRecord>> applied_puts;
    std::unordered_map<uint32_t, uint64_t> latest_pba_lsn;
    bool stopped_on_corrupt_block = false;
    bool truncated_suffix = false;
    bool durable_gap_detected = false;
    uint64_t proven_durable = 0;
    uint64_t last_barrier = 0;
    uint32_t current_epoch = 0;
    bool have_epoch = false;
    uint32_t max_seen_epoch = sb.recovery_epoch;
    uint32_t final_seg = sb.meta_tail_seg;
    uint32_t final_off = 0;
    uint64_t final_lsn = sb.meta_tail_lsn;

    ReplayState state;
    auto& deferred_obj_metas = state.deferred_obj_metas;
    auto retain_range = [&](uint32_t pba, uint16_t len) {
        if (static_cast<uint64_t>(pba) + len > total_data_aus_)
            return false;
        // Until the recovery barrier is durable, even overwritten or
        // discarded data may be needed to verify the log on another open.
        // Reuse the fresh allocator; open() rebuilds it from live state last.
        mark_recovered_range(pba, len);
        return true;
    };
    auto retain_record = [&](const MetaRecord& rec) {
        switch (static_cast<MetaOp>(rec.op)) {
        case MetaOp::PUT:
        case MetaOp::COMPACT_LIVE:
            return retain_range(rec.pba_au, rec.len_aus);
        case MetaOp::EC_PUT_UNDO:
            if (rec.flags & kEcUndoFlagZero)
                return true;
            return retain_range(rec.pba_au, rec.len_aus);
        case MetaOp::COMPACT_HIST:
            return retain_range(rec.pba_au, 1);
        default:
            return true;
        }
    };

    auto apply_front = [&]() {
        auto& b = pending.front();
        if (b.flags == batch_flag_normal) {
            for (const auto& rec : b.recs) {
                if (!retain_record(rec))
                    return false;
                if (!apply_replay_record(rec, state))
                    return false;
                const auto op = static_cast<MetaOp>(rec.op);
                if (op == MetaOp::PUT && rec.data_hash != 0) {
                    applied_puts.emplace_back(b.lsn, rec);
                }
                if (op == MetaOp::PUT || op == MetaOp::COMPACT_LIVE ||
                    (op == MetaOp::EC_PUT_UNDO &&
                     !(rec.flags & kEcUndoFlagZero))) {
                    for (uint16_t i = 0; i < rec.len_aus; ++i) {
                        latest_pba_lsn[rec.pba_au + i] = b.lsn;
                    }
                } else if (op == MetaOp::COMPACT_HIST) {
                    latest_pba_lsn[rec.pba_au] = b.lsn;
                }
            }
        } else if (b.flags == batch_flag_dense_region) {
            for (const auto& dr : b.dense) {
                for (uint32_t pba : dr.pba) {
                    if (pba != invalid_pba && !retain_range(pba, 1))
                        return false;
                }
                auto it = objects_.find(dr.obj_id);
                if (it == objects_.end()) {
                    ObjectState obj;
                    obj.id = dr.obj_id;
                    obj.incarnation = next_incarnation_++;
                    auto dit = deferred_obj_metas.find(dr.obj_id);
                    if (dit != deferred_obj_metas.end()) {
                        obj.meta = std::move(dit->second);
                        deferred_obj_metas.erase(dit);
                    }
                    it = objects_.emplace(dr.obj_id, std::move(obj)).first;
                }
                if (!it->second.live.import_dense_region(dr))
                    return false;
            }
        } else if (b.flags == batch_flag_obj_meta) {
            auto it = objects_.find(b.obj_meta.obj_id);
            if (it != objects_.end()) {
                state.awaiting_meta.erase(b.obj_meta.obj_id);
                it->second.meta = {std::move(b.obj_meta.blob), b.lsn};
                deferred_obj_metas.erase(b.obj_meta.obj_id);
            } else {
                deferred_obj_metas[b.obj_meta.obj_id] = {
                    std::move(b.obj_meta.blob), b.lsn
                };
            }
        }

        if (b.linked_next_seg != invalid_seg) {
            final_seg = b.linked_next_seg;
            final_off = 0;
        } else {
            final_seg = b.seg_id;
            final_off = b.next_off;
        }
        final_lsn = b.lsn + 1;
        recovery_barrier_needed_ =
            !(b.flags == batch_flag_normal && b.recs.empty() &&
              b.durable_lsn + 1 == b.lsn);
        pending.pop_front();
        return true;
    };

    meta_chain_.clear();

    AlignedBuffer seg_buf(seg_bytes_, block_align);
    uint32_t cur_seg = sb.meta_tail_seg;
    uint64_t expected_lsn = sb.meta_tail_lsn;
    std::unordered_set<uint32_t> visited_segs;

    while (cur_seg < total_segments_ && visited_segs.insert(cur_seg).second) {
        meta_chain_.push_back({cur_seg, expected_lsn});
        if (!co_await pread_exact(
                q, fd_, seg_to_disk_offset(cur_seg), seg_buf.ptr, seg_bytes_
            )) {
            replay_io_error_ = true;
            co_return false;
        }

        uint32_t pos = 0;
        uint32_t next_seg = invalid_seg;

        while (pos + block_align <= seg_bytes_) {
            DecodedMetaBatch batch;
            if (!decode_meta_batch(
                    seg_buf.bytes(), seg_bytes_, pos, expected_lsn,
                    journal_seed_, batch
                )) {
                // Replay uses point-in-time WAL semantics: an invalid batch
                // ends the journal, and recovery accepts the valid prefix
                // without applying any later suffix, even if that suffix
                // was acknowledged before durable metadata was corrupted.
                if (cur_seg == sb.meta_tail_seg && pos == 0 &&
                    sb.meta_tail_lsn > 1) {
                    co_return false; // A compacted tail's first batch had to be
                                     // durable before the superblock selected
                                     // it.
                }
                const uint8_t* blk = seg_buf.bytes() + pos;
                if (std::any_of(blk, blk + block_align, [](uint8_t b) {
                        return b != 0;
                    })) {
                    stopped_on_corrupt_block = true;
                }
                break;
            }

            // A zero-record barrier ends its wave with FSYNC and advances the
            // recovery epoch. No later batch can belong to an earlier epoch or
            // carry a proof older than the barrier.
            if (batch.hdr.epoch > max_seen_epoch)
                max_seen_epoch = batch.hdr.epoch;
            const bool is_barrier =
                batch.hdr.flags == batch_flag_normal && !batch.hdr.record_count;
            if (!have_epoch) {
                current_epoch = batch.hdr.epoch;
                have_epoch = true;
            } else if (batch.hdr.epoch < current_epoch) {
                break;
            } else if (batch.hdr.epoch > current_epoch) {
                if (!is_barrier)
                    break;
                current_epoch = batch.hdr.epoch;
            }
            if (batch.hdr.durable_lsn < last_barrier)
                break;
            if (is_barrier)
                last_barrier = batch.hdr.lsn;

            // Earlier proofs may already have released batches without a
            // data read. A contradictory proof cannot safely be replayed.
            if (batch.hdr.durable_lsn < proven_durable ||
                batch.hdr.durable_lsn >= batch.hdr.lsn)
                co_return false;
            proven_durable = batch.hdr.durable_lsn;
            auto& pb = pending.emplace_back();
            pb.lsn = batch.hdr.lsn;
            pb.durable_lsn = batch.hdr.durable_lsn;
            pb.seg_id = cur_seg;
            pb.next_off = pos + batch.hdr.total_bytes;
            pb.flags = batch.hdr.flags;
            if (batch.hdr.record_count > 0) {
                if (pb.flags == batch_flag_normal) {
                    pb.recs.assign(
                        batch.recs, batch.recs + batch.hdr.record_count
                    );
                    pb.needs_verification = std::any_of(
                        pb.recs.begin(), pb.recs.end(), needs_data_hash
                    );
                    if (static_cast<MetaOp>(pb.recs[0].op) ==
                        MetaOp::LINK_NEXT_SEG) {
                        next_seg = static_cast<uint32_t>(pb.recs[0].aux0);
                        if (next_seg >= total_segments_ ||
                            visited_segs.contains(next_seg))
                            co_return false;
                        pb.linked_next_seg = next_seg;
                    }
                } else if (pb.flags == batch_flag_dense_region) {
                    pb.dense.assign(
                        batch.dense, batch.dense + batch.hdr.record_count
                    );
                }
            }
            if (pb.flags == batch_flag_obj_meta) {
                pb.obj_meta.obj_id = batch.obj_meta.obj_id;
                pb.obj_meta.blob.assign(
                    batch.obj_meta_blob,
                    batch.obj_meta_blob + batch.obj_meta.blob_len
                );
            }

            // Only a PUT awaiting a durability proof can stop replay.
            // Preserve everything behind it in journal order.
            while (!pending.empty()) {
                const auto& front = pending.front();
                if (front.lsn > proven_durable && front.needs_verification)
                    break;
                if (!apply_front())
                    co_return false;
            }
            pos += batch.hdr.total_bytes;
            expected_lsn++;
            if (next_seg != invalid_seg)
                break;
        }

        if (next_seg == invalid_seg)
            break;
        cur_seg = next_seg;
    }

    // No later header can vouch for the remaining suffix.
    while (!pending.empty()) {
        auto status =
            co_await verify_batch_data_hashes(q, pending.front().recs);
        if (status == DataVerifyStatus::IoError) {
            replay_io_error_ = true;
            co_return false;
        }
        if (status == DataVerifyStatus::Mismatch) {
            recovery_barrier_needed_ = true;
            break;
        }
        if (!apply_front())
            co_return false;
    }

    // Inspect remaining headers in the last segment buffer to:
    // 1. Track max_seen_epoch across any discarded suffix so a fresh recovery
    //    barrier strictly exceeds every surviving suffix epoch.
    // 2. Fence surviving headers beyond a torn gap or a missing rollover link.
    // 3. Detect a proven-durable mid-log gap (a valid later batch whose
    //    durable_lsn >= final_lsn proves final_lsn was durable before damage).
    for (size_t off = final_off; off < seg_bytes_; off += block_align) {
        MetaBatchHeader hdr;
        std::memcpy(&hdr, seg_buf.bytes() + off, sizeof(hdr));
        if (hdr.magic == meta_batch_magic) {
            if (hdr.epoch > max_seen_epoch)
                max_seen_epoch = hdr.epoch;
            if (off >= final_off + block_align && hdr.lsn > final_lsn &&
                hdr.epoch >= current_epoch && hdr.durable_lsn >= last_barrier) {
                recovery_barrier_needed_ = true;
                truncated_suffix = true;
                if (hdr.durable_lsn >= final_lsn) {
                    DecodedMetaBatch suffix_batch;
                    if (decode_meta_batch(
                            seg_buf.bytes(), seg_bytes_,
                            static_cast<uint32_t>(off), hdr.lsn, journal_seed_,
                            suffix_batch
                        )) {
                        durable_gap_detected = true;
                    }
                }
            }
        }
    }
    journal_epoch_ = current_epoch;
    next_recovery_epoch_ = std::max(max_seen_epoch, current_epoch);

    for (uint32_t id : state.awaiting_meta)
        objects_.erase(id);

    // COMPACT_HIST can precede its SNAP_CREATE, so only the final
    // snapshot set determines whether a version still owns its PBA.
    for (auto& [_, obj] : objects_) {
        obj.deadlists.clear();
        std::vector<DeadlistEntry> obsolete;
        obj.history.for_each([&](uint32_t lba, uint32_t pba, uint32_t bgen,
                                 uint32_t dgen) {
            auto end = std::ranges::lower_bound(obj.alive_snaps, dgen);
            if (end == obj.alive_snaps.begin() || *std::prev(end) < bgen)
                obsolete.push_back({lba, pba, bgen, dgen});
            else
                obj.deadlists[*std::prev(end)].push_back(
                    {lba, pba, bgen, dgen}
                );
        });
        for (const auto& e : obsolete)
            obj.history.erase(e.lba_au, e.pba_au, e.birth_gen, e.death_gen);
        compact_bytes_ += obj.compact_bytes();
    }

    bool has_ec_state = false;
    for (const auto& [_, obj] : objects_) {
        if (!obj.ec_undo.empty() || obj.ec_trimmed_seq > 0) {
            has_ec_state = true;
            break;
        }
    }
    if (durable_gap_detected && (compact_bytes_ > 0 || has_ec_state))
        co_return false;

    if ((stopped_on_corrupt_block || truncated_suffix) &&
        !applied_puts.empty()) {
        std::vector<MetaRecord> surviving_puts;
        surviving_puts.reserve(applied_puts.size());
        for (const auto& [put_lsn, rec] : applied_puts) {
            bool latest_owner = true;
            for (uint16_t i = 0; i < rec.len_aus; ++i) {
                auto lit = latest_pba_lsn.find(rec.pba_au + i);
                if (lit == latest_pba_lsn.end() || lit->second != put_lsn) {
                    latest_owner = false;
                    break;
                }
            }
            if (!latest_owner)
                continue;
            auto oit = objects_.find(rec.obj_id);
            if (oit == objects_.end())
                continue;
            const auto& obj = oit->second;
            bool still_mapped = true;
            for (uint16_t i = 0; i < rec.len_aus; ++i) {
                if (obj.live.lookup(rec.lba_au + i).pba != rec.pba_au + i) {
                    still_mapped = false;
                    break;
                }
            }
            if (!still_mapped && obj.history.size() > 0) {
                still_mapped = true;
                uint32_t hb = 0, hd = 0;
                for (uint16_t i = 0; i < rec.len_aus; ++i) {
                    if (!obj.history.find_pba(
                            rec.lba_au + i, rec.pba_au + i, hb, hd
                        )) {
                        still_mapped = false;
                        break;
                    }
                }
            }
            if (still_mapped)
                surviving_puts.push_back(rec);
        }
        if (!surviving_puts.empty()) {
            auto status = co_await verify_batch_data_hashes(q, surviving_puts);
            if (status == DataVerifyStatus::IoError) {
                replay_io_error_ = true;
                co_return false;
            }
            if (status == DataVerifyStatus::Mismatch)
                co_return false;
        }
    }

    // Trim meta_chain_ to only segments up through final_seg (discard any
    // unreached tail link)
    while (meta_chain_.size() > 1 && meta_chain_.back().seg_id != final_seg) {
        meta_chain_.pop_back();
    }

    // A recovery barrier can extend the log. Exclude its existing segments
    // as well as the data retained above from the free segment bucket.
    if (recovery_barrier_needed_) {
        for (const auto& entry : meta_chain_)
            mark_meta_segment(entry.seg_id);
        rebuild_segment_buckets();
    }

    meta_head_off_ = final_off;
    next_lsn_ = final_lsn;
    durable_lsn_ = (final_lsn > 1) ? (final_lsn - 1) : 0;
    co_return true;
}

void Store::Impl::mark_recovered_range(uint32_t pba_au, uint16_t len_aus) {
    // AdaptiveMap may merge contiguous PBAs across segment boundaries.
    for (uint16_t i = 0; i < len_aus; ++i) {
        uint32_t p = pba_au + i;
        uint64_t mask = 1ULL << (p & 63);
        if ((used_bitmap_[p >> 6] & mask) == 0) {
            used_bitmap_[p >> 6] |= mask;
            segments_[p / cfg_.seg_aus].live_aus++;
            --free_aus_;
        }
    }
}

void Store::Impl::rebuild_allocator_from_ram() {
    std::fill(used_bitmap_.begin(), used_bitmap_.end(), 0ULL);
    for (auto& s : segments_) {
        s.reset_free();
    }
    free_aus_ = total_data_aus_;

    for (const auto& entry : meta_chain_)
        mark_meta_segment(entry.seg_id);

    std::vector<uint32_t> seg_align_or(total_segments_, 0);
    auto record_align = [&](uint32_t pba_au, uint16_t len_aus) {
        uint32_t remaining = len_aus;
        uint32_t cur = pba_au;
        while (remaining > 0) {
            uint32_t seg = cur / cfg_.seg_aus;
            uint32_t in_seg = cur % cfg_.seg_aus;
            uint32_t count = std::min(remaining, cfg_.seg_aus - in_seg);
            seg_align_or[seg] |= (in_seg | count);
            cur += count;
            remaining -= count;
        }
    };

    for (const auto& [obj_id, obj] : objects_) {
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint32_t) {
            mark_recovered_range(pba, len);
            record_align(pba, len);
        });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint32_t, uint32_t) {
            mark_recovered_range(pba, 1);
            record_align(pba, 1);
        });
        for (const auto& u : obj.ec_undo) {
            for (const auto& oldr : u.old_runs) {
                mark_recovered_range(oldr.pba_au, oldr.len_aus);
                record_align(oldr.pba_au, oldr.len_aus);
            }
        }
    }

    for (uint32_t s = 0; s < total_segments_; ++s) {
        if (segments_[s].is_meta() || segments_[s].live_aus == 0)
            continue;
        uint32_t tz = static_cast<uint32_t>(std::countr_zero(
            seg_align_or[s] | slab_class_aus(num_slab_classes - 1)
        ));
        uint8_t cls =
            static_cast<uint8_t>(std::min<uint32_t>(tz, num_slab_classes - 1));
        segments_[s].set_slab_class(cls);
        segments_[s].free_slots =
            (cls >= 1) ? count_free_aligned_slots(s, cls) : 0;
    }

    rebuild_segment_buckets();
    reset_open_heads();
}

} // namespace rawlog
