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
    return static_cast<MetaOp>(rec.op) == MetaOp::PUT;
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

// Check fields before narrowing them, growing maps or reading PUT data.
static bool
valid_record(const MetaRecord& rec, uint32_t total_aus, uint32_t seg_aus) {
    const bool valid_lba =
        rec.len_aus && rec.len_aus <= UINT32_MAX - rec.lba_au;
    const bool valid_pba = uint64_t(rec.pba_au) + rec.len_aus <= total_aus;
    switch (static_cast<MetaOp>(rec.op)) {
    case MetaOp::PUT:
        return !rec.flags && valid_lba && valid_pba && rec.aux0 <= UINT32_MAX &&
               rec.len_aus <= seg_aus - rec.pba_au % seg_aus;
    case MetaOp::COMPACT_LIVE:
        return rec.flags <= 1 && valid_lba && valid_pba &&
               rec.aux0 <= UINT32_MAX;
    case MetaOp::COMPACT_HIST:
        return rec.flags <= 1 && rec.len_aus == 1 && valid_lba && valid_pba &&
               rec.aux0 < rec.aux1 && rec.aux1 <= UINT32_MAX;
    case MetaOp::DISCARD:
        return !rec.flags && valid_lba;
    case MetaOp::OBJ_CREATE:
        return rec.flags <= create_requires_meta && rec.aux0 <= UINT32_MAX &&
               rec.aux1 && rec.aux1 <= UINT32_MAX;
    case MetaOp::SNAP_CREATE:
        return rec.flags <= 1 && rec.aux0 < UINT32_MAX;
    case MetaOp::SNAP_DELETE:
        return !rec.flags && rec.aux0 < UINT32_MAX;
    case MetaOp::OBJ_DELETE:
    case MetaOp::LINK_NEXT_SEG:
        return !rec.flags;
    case MetaOp::OBJ_META:
        return false; // Only valid as a separate blob batch.
    }
    return false;
}

struct Store::Impl::ReplayState {
    // Membership means cur_gen is resolved. A zero size means OBJ_CREATE
    // has yet to arrive (compaction may relocate it after a PUT or snapshot).
    std::unordered_map<uint32_t, uint32_t> resolved_objects;
    std::unordered_set<uint32_t> awaiting_meta;
    std::unordered_map<uint32_t, ObjMetaValue> deferred_obj_metas;

    uint32_t declared_size(uint32_t id) const {
        auto it = resolved_objects.find(id);
        return it == resolved_objects.end() ? 0 : it->second;
    }
};

bool Store::Impl::apply_replay_record(
    const MetaRecord& rec, ReplayState& state
) {
    auto& deferred_obj_metas = state.deferred_obj_metas;
    auto ensure_obj = [&](uint32_t obj_id,
                          uint32_t min_size_aus) -> ObjectState& {
        auto [it, inserted] = objects_.try_emplace(obj_id);
        auto& obj = it->second;
        if (inserted) {
            obj.id = obj_id;
            obj.incarnation = next_incarnation_++;
            auto dit = deferred_obj_metas.find(obj_id);
            if (dit != deferred_obj_metas.end()) {
                obj.meta = std::move(dit->second);
                deferred_obj_metas.erase(dit);
            }
        }
        if (min_size_aus > obj.live.size_aus())
            obj.live.resize_aus(min_size_aus);
        return obj;
    };

    auto resolve_generation = [&](ObjectState& obj, uint32_t gen,
                                  uint32_t size = 0) {
        auto [it, inserted] =
            state.resolved_objects.try_emplace(rec.obj_id, size);
        if (inserted)
            obj.cur_gen = gen;
        else if (size)
            it->second = size;
    };

    auto op = static_cast<MetaOp>(rec.op);
    switch (op) {
    case MetaOp::OBJ_CREATE: {
        // The previous open may have discarded a torn create and allowed
        // the caller to reuse its id. Never inherit its data or size.
        if (state.awaiting_meta.erase(rec.obj_id)) {
            objects_.erase(rec.obj_id);
            state.resolved_objects.erase(rec.obj_id);
        }
        const bool had_deferred_meta = deferred_obj_metas.contains(rec.obj_id);
        auto& obj = ensure_obj(rec.obj_id, static_cast<uint32_t>(rec.aux1));
        if ((rec.flags & create_requires_meta) && !had_deferred_meta)
            state.awaiting_meta.insert(rec.obj_id);
        resolve_generation(
            obj, static_cast<uint32_t>(rec.aux0),
            static_cast<uint32_t>(rec.aux1)
        );
        if (rec.aux0 > obj.cur_gen)
            obj.cur_gen = static_cast<uint32_t>(rec.aux0);
        break;
    }
    case MetaOp::OBJ_DELETE: {
        state.awaiting_meta.erase(rec.obj_id);
        state.resolved_objects.erase(rec.obj_id);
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
            if (state.declared_size(rec.obj_id) &&
                !it->second.contains(rec.lba_au, rec.len_aus))
                return false;
            apply_live_discard(it->second, rec.lba_au, rec.len_aus, false, 0);
        }
        break;
    }
    case MetaOp::SNAP_CREATE: {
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
    if (sb.meta_tail_seg >= total_segments_ || !sb.meta_tail_lsn ||
        sb.total_segments != total_segments_ || sb.data_offset != data_offset_)
        co_return false;

    struct ParsedBatch {
        uint64_t lsn;
        uint64_t durable_lsn;
        uint32_t seg_id;
        uint32_t next_off;
        uint32_t flags;
        uint32_t linked_next_seg = invalid_seg;
        bool valid = true;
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
    // Barrier rollover can only allocate whole segments. Keep even obsolete
    // data out of its free list until a retry no longer needs to verify it.
    std::vector<bool> retained(total_segments_);
    auto retain_range = [&](uint32_t pba, uint16_t len) {
        const uint32_t last = (pba + len - 1) / cfg_.seg_aus;
        for (uint32_t seg = pba / cfg_.seg_aus; seg <= last; ++seg)
            retained[seg] = true;
    };

    auto apply_front = [&]() {
        auto& b = pending.front();
        if (b.flags == batch_flag_normal) {
            for (const auto& rec : b.recs) {
                if (!apply_replay_record(rec, state))
                    return false;
                const auto op = static_cast<MetaOp>(rec.op);
                if (op == MetaOp::PUT && rec.data_hash != 0) {
                    applied_puts.emplace_back(b.lsn, rec);
                }
                if (op == MetaOp::PUT || op == MetaOp::COMPACT_LIVE ||
                    op == MetaOp::COMPACT_HIST) {
                    retain_range(rec.pba_au, rec.len_aus);
                    for (uint16_t i = 0; i < rec.len_aus; ++i) {
                        latest_pba_lsn[rec.pba_au + i] = b.lsn;
                    }
                }
            }
        } else if (b.flags == batch_flag_dense_region) {
            for (const auto& dr : b.dense) {
                if (dr.has_birth_gen > 1)
                    return false;
                for (uint32_t pba : dr.pba) {
                    if (pba == invalid_pba)
                        continue;
                    if (pba >= total_data_aus_)
                        return false;
                    retain_range(pba, 1);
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
            if (expected_lsn == UINT64_MAX)
                co_return false;
            proven_durable = batch.hdr.durable_lsn;
            auto& pb = pending.emplace_back();
            // An earlier unproven PUT may discard this entire suffix. Record
            // errors now, but reject only when this batch reaches the front.
            pb.valid = (batch.hdr.flags != batch_flag_obj_meta ||
                        batch.hdr.record_count == 1) &&
                       (batch.hdr.flags != batch_flag_dense_region ||
                        batch.hdr.record_count != 0);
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
                    for (const auto& rec : pb.recs) {
                        if (!valid_record(rec, total_data_aus_, cfg_.seg_aus)) {
                            pb.valid = false;
                            break;
                        }
                        if (static_cast<MetaOp>(rec.op) ==
                            MetaOp::LINK_NEXT_SEG) {
                            if (pb.recs.size() != 1 ||
                                rec.aux0 >= total_segments_ ||
                                visited_segs.contains(
                                    static_cast<uint32_t>(rec.aux0)
                                )) {
                                pb.valid = false;
                                break;
                            }
                            next_seg = static_cast<uint32_t>(rec.aux0);
                            pb.linked_next_seg = next_seg;
                        }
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
                if (!front.valid)
                    co_return false;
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
        if (!pending.front().valid)
            co_return false;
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
    for (auto& [id, obj] : objects_) {
        // Compaction may relocate OBJ_CREATE after the mappings it bounds.
        const auto size = state.declared_size(id);
        if (size && obj.live.size_aus() != size)
            co_return false;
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

    if (durable_gap_detected && compact_bytes_ > 0)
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

    if (!rebuild_allocator_from_ram())
        co_return false;
    if (recovery_barrier_needed_) {
        for (uint32_t seg = 0; seg < total_segments_; ++seg) {
            if (retained[seg] && !segments_[seg].live_aus)
                bucket_remove(seg);
        }
    }

    meta_head_off_ = final_off;
    next_lsn_ = final_lsn;
    durable_lsn_ = (final_lsn > 1) ? (final_lsn - 1) : 0;
    co_return true;
}

bool Store::Impl::rebuild_allocator_from_ram() {
    // The allocator starts empty. Claim META first, then each surviving AU
    // exactly once across all objects and snapshot versions.
    for (const auto& entry : meta_chain_)
        mark_meta_segment(entry.seg_id);

    std::vector<uint32_t> seg_align_or(total_segments_, 0);
    auto claim = [&](uint32_t pba_au, uint16_t len_aus) {
        if (!len_aus || uint64_t(pba_au) + len_aus > total_data_aus_)
            return false;
        // AdaptiveMap can merge adjacent runs across segment boundaries.
        uint32_t remaining = len_aus;
        uint32_t cur = pba_au;
        while (remaining > 0) {
            uint32_t seg = cur / cfg_.seg_aus;
            uint32_t in_seg = cur % cfg_.seg_aus;
            uint32_t count = std::min(remaining, cfg_.seg_aus - in_seg);
            for (uint32_t p = cur; p < cur + count; ++p) {
                if (is_used_bit(p))
                    return false;
                used_bitmap_[p >> 6] |= 1ULL << (p & 63);
            }
            segments_[seg].live_aus += count;
            free_aus_ -= count;
            seg_align_or[seg] |= (in_seg | count);
            cur += count;
            remaining -= count;
        }
        return true;
    };

    for (const auto& [obj_id, obj] : objects_) {
        bool valid = true;
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint32_t) {
            valid = valid && claim(pba, len);
        });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint32_t, uint32_t) {
            valid = valid && claim(pba, 1);
        });
        if (!valid)
            return false;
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
    return true;
}

} // namespace rawlog
