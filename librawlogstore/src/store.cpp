#include <rawlogstore/store.hpp>

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstring>
#include <thread>
#include <unordered_set>
#include <xxhash.h>

namespace rawlog {

namespace {

uint64_t compute_sb_checksum(const Superblock& sb) {
    Superblock tmp = sb;
    tmp.checksum = 0;
    return XXH3_64bits(&tmp, sizeof(tmp));
}

uint64_t compute_batch_hash(
    const MetaBatchHeader& hdr, const void* payload, size_t payload_bytes
) {
    XXH3_state_t* st = XXH3_createState();
    XXH3_64bits_reset(st);
    MetaBatchHeader tmp = hdr;
    tmp.header_and_body_hash = 0;
    XXH3_64bits_update(st, &tmp, sizeof(tmp));
    if (payload_bytes > 0 && payload) {
        XXH3_64bits_update(st, payload, payload_bytes);
    }
    uint64_t h = XXH3_64bits_digest(st);
    XXH3_freeState(st);
    return h;
}

uint32_t align_up(uint32_t val, uint32_t align) {
    return ((val + align - 1) / align) * align;
}

uint32_t max_normal_records_per_batch(uint32_t seg_bytes) {
    const uint32_t batch_bytes =
        std::min<uint32_t>(256 * 1024, seg_bytes - 2 * kBlockAlign);
    return (batch_bytes - static_cast<uint32_t>(sizeof(MetaBatchHeader))) /
           static_cast<uint32_t>(sizeof(MetaRecord));
}

bool valid_format_config(const StoreFormatConfig& cfg, uint64_t device_size) {
    if (cfg.au_size < 4096 || (cfg.au_size & (cfg.au_size - 1)) != 0)
        return false;
    if (cfg.seg_aus == 0 || (cfg.seg_aus % 64) != 0)
        return false;

    const uint64_t seg_bytes = static_cast<uint64_t>(cfg.seg_aus) * cfg.au_size;
    if (seg_bytes > UINT32_MAX)
        return false;
    const uint64_t data_offset =
        ((2ULL * kBlockAlign + cfg.au_size - 1) / cfg.au_size) * cfg.au_size;
    if (device_size < cfg.total_bytes || cfg.total_bytes <= data_offset)
        return false;

    const uint64_t total_segments = (cfg.total_bytes - data_offset) / seg_bytes;
    const uint64_t total_aus = total_segments * cfg.seg_aus;
    return total_segments <= UINT32_MAX && total_aus <= UINT32_MAX;
}

} // namespace

Store::Store(BlockDevice* dev, const StoreFormatConfig& cfg) :
    dev_(dev),
    cfg_(cfg),
    meta_io_buf_(256ULL * 1024, kBlockAlign) {
    staging_[0].init(kStagingSlots, cfg.au_size);
    staging_[1].init(kStagingSlots, cfg.au_size);

    // Segment 0 starts right after the 2x 4 KiB ping-pong superblocks, aligned
    // to au_size
    data_offset_ =
        ((2ULL * kBlockAlign + cfg_.au_size - 1) / cfg_.au_size) * cfg_.au_size;
    seg_bytes_ = cfg_.seg_aus * cfg_.au_size;

    if (cfg_.total_bytes > data_offset_ && seg_bytes_ > 0) {
        total_segments_ = static_cast<uint32_t>(
            (cfg_.total_bytes - data_offset_) / seg_bytes_
        );
    } else {
        total_segments_ = 0;
    }
    total_data_aus_ = total_segments_ * cfg_.seg_aus;
    free_aus_ = total_data_aus_;

    size_t bitmap_words = (static_cast<size_t>(total_data_aus_) + 63) / 64;
    used_bitmap_.assign(bitmap_words, 0ULL);
    segments_.assign(total_segments_, SegmentInfo{});
    rebuild_segment_buckets();
    active_seg_ = 0;
    active_cursor_ = cfg_.seg_aus; // will pick a free segment on first alloc
}

std::unique_ptr<Store>
Store::format(BlockDevice* dev, const StoreFormatConfig& cfg) {
    if (!dev || !valid_format_config(cfg, dev->size()))
        return nullptr;

    auto store = std::make_unique<Store>(dev, cfg);
    // Need at least 4 segments (1 initial META + 2 reserved + >=1 DATA)
    if (store->total_segments_ < 4)
        return nullptr;

    // Allocate segment 0 as the initial META segment
    uint32_t first_meta_seg = store->alloc_meta_seg_locked();
    if (first_meta_seg == kInvalidSeg)
        return nullptr;

    // Zero first 4 KiB of first META segment so old disk contents cannot look
    // like LSN 1
    AlignedBuffer zero_blk(kBlockAlign, kBlockAlign);
    if (!dev->pwrite_exact(
            store->seg_to_disk_offset(first_meta_seg), zero_blk.ptr, kBlockAlign
        )) {
        return nullptr;
    }

    store->sb_seqno_ = 1;
    store->meta_chain_.clear();
    store->meta_chain_.push_back({first_meta_seg, 1});
    store->meta_head_off_ = 0;
    store->next_lsn_ = 1;
    store->durable_lsn_ = 0;

    if (!store->write_superblock())
        return nullptr;
    if (!dev->flush())
        return nullptr;
    return store;
}

std::unique_ptr<Store> Store::open(BlockDevice* dev, OpenStatus* out_status) {
    auto set_status = [&](OpenStatus st) -> std::unique_ptr<Store> {
        if (out_status)
            *out_status = st;
        return nullptr;
    };
    if (!dev || dev->size() < 2 * kBlockAlign)
        return set_status(OpenStatus::InvalidDevice);

    AlignedBuffer sb_buf(2 * kBlockAlign, kBlockAlign);
    if (!dev->pread_exact(0, sb_buf.ptr, 2 * kBlockAlign))
        return set_status(OpenStatus::IoError);

    Superblock best{};
    bool found = false;
    bool saw_unsupported_version = false;
    for (int i = 0; i < 2; ++i) {
        Superblock cand{};
        std::memcpy(
            &cand, sb_buf.bytes() + i * kBlockAlign, sizeof(Superblock)
        );
        if (cand.magic == kSuperblockMagic) {
            if (cand.version != kFormatVersion) {
                saw_unsupported_version = true;
                continue;
            }
            if (cand.checksum == compute_sb_checksum(cand)) {
                if (!found || cand.sb_seqno > best.sb_seqno) {
                    best = cand;
                    found = true;
                }
            }
        }
    }
    if (!found) {
        if (saw_unsupported_version)
            return set_status(OpenStatus::UnsupportedVersion);
        bool all_zero = true;
        const uint8_t* p = sb_buf.bytes();
        for (size_t i = 0; i < 2 * kBlockAlign; ++i) {
            if (p[i] != 0) {
                all_zero = false;
                break;
            }
        }
        return set_status(
            all_zero ? OpenStatus::Unformatted : OpenStatus::Corrupt
        );
    }

    StoreFormatConfig cfg;
    cfg.au_size = best.au_size;
    cfg.seg_aus = best.seg_aus;
    cfg.total_bytes = best.total_bytes;
    if (!valid_format_config(cfg, dev->size()))
        return set_status(OpenStatus::Corrupt);

    auto store = std::make_unique<Store>(dev, cfg);
    store->sb_seqno_ = best.sb_seqno;

    if (!store->replay_meta_log(best))
        return set_status(OpenStatus::Corrupt);
    store->rebuild_allocator_from_ram();
    if (out_status)
        *out_status = OpenStatus::Ok;
    return store;
}

uint64_t Store::pba_to_disk_offset(uint32_t pba_au) const {
    return data_offset_ + static_cast<uint64_t>(pba_au) * cfg_.au_size;
}

uint64_t Store::seg_to_disk_offset(uint32_t seg_id) const {
    return data_offset_ + static_cast<uint64_t>(seg_id) * seg_bytes_;
}

uint8_t Store::compute_seg_bucket(uint32_t seg) const {
    if (segments_[seg].is_meta)
        return static_cast<uint8_t>(kNumBuckets - 1);
    uint32_t live = segments_[seg].live_aus;
    if (live == 0)
        return 0;
    if (live >= cfg_.seg_aus)
        return static_cast<uint8_t>(kNumBuckets - 1);
    uint32_t b = 1 + (live * 15) / cfg_.seg_aus;
    return static_cast<uint8_t>(std::min<uint32_t>(b, kNumBuckets - 2));
}

void Store::bucket_insert(uint32_t seg, uint8_t b) {
    uint32_t old_head = bucket_head_[b];
    segments_[seg].bucket = b;
    segments_[seg].prev = kInvalidSeg;
    segments_[seg].next = old_head;
    if (old_head != kInvalidSeg) {
        segments_[old_head].prev = seg;
    }
    bucket_head_[b] = seg;
    nonempty_bucket_mask_ |= (1u << b);
    if (b == 0)
        free_seg_count_++;
}

void Store::bucket_remove(uint32_t seg) {
    uint8_t b = segments_[seg].bucket;
    uint32_t p = segments_[seg].prev;
    uint32_t n = segments_[seg].next;
    if (p != kInvalidSeg) {
        segments_[p].next = n;
    } else {
        bucket_head_[b] = n;
        if (n == kInvalidSeg) {
            nonempty_bucket_mask_ &= ~(1u << b);
        }
    }
    if (n != kInvalidSeg) {
        segments_[n].prev = p;
    }
    segments_[seg].prev = kInvalidSeg;
    segments_[seg].next = kInvalidSeg;
    if (b == 0)
        free_seg_count_--;
}

void Store::update_seg_bucket(uint32_t seg) {
    uint8_t new_b = compute_seg_bucket(seg);
    if (new_b != segments_[seg].bucket) {
        bucket_remove(seg);
        bucket_insert(seg, new_b);
    }
}

void Store::rebuild_segment_buckets() {
    bucket_head_.fill(kInvalidSeg);
    nonempty_bucket_mask_ = 0;
    free_seg_count_ = 0;
    for (uint32_t s = total_segments_; s-- > 0;) {
        uint8_t b = compute_seg_bucket(s);
        bucket_insert(s, b);
    }
}

void Store::set_used_bits(uint32_t pba_au, uint16_t len_aus) {
    uint32_t seg = pba_au / cfg_.seg_aus;
    for (uint16_t i = 0; i < len_aus; ++i) {
        uint32_t p = pba_au + i;
        uint64_t mask = 1ULL << (p & 63);
        if ((used_bitmap_[p >> 6] & mask) == 0) {
            used_bitmap_[p >> 6] |= mask;
            segments_[seg].live_aus++;
            --free_aus_;
        }
    }
    update_seg_bucket(seg);
}

void Store::clear_used_bits(uint32_t pba_au, uint16_t len_aus) {
    uint32_t seg = pba_au / cfg_.seg_aus;
    for (uint16_t i = 0; i < len_aus; ++i) {
        uint32_t p = pba_au + i;
        uint64_t mask = 1ULL << (p & 63);
        if ((used_bitmap_[p >> 6] & mask) != 0) {
            used_bitmap_[p >> 6] &= ~mask;
            segments_[seg].live_aus--;
            ++free_aus_;
        }
    }
    update_seg_bucket(seg);
}

bool Store::is_used_bit(uint32_t pba_au) const {
    return (used_bitmap_[pba_au >> 6] & (1ULL << (pba_au & 63))) != 0;
}

uint32_t Store::alloc_meta_seg_locked() {
    if ((nonempty_bucket_mask_ & 1u) == 0)
        return kInvalidSeg;
    uint32_t seg = bucket_head_[0];
    segments_[seg].is_meta = true;
    uint32_t base_pba = seg * cfg_.seg_aus;
    uint32_t w_start = base_pba >> 6;
    uint32_t w_count = cfg_.seg_aus >> 6;
    for (uint32_t w = 0; w < w_count; ++w) {
        used_bitmap_[w_start + w] = ~0ULL;
    }
    free_aus_ -= (cfg_.seg_aus - segments_[seg].live_aus);
    segments_[seg].live_aus = cfg_.seg_aus;
    update_seg_bucket(seg);
    return seg;
}

void Store::free_meta_seg_locked(uint32_t seg_id) {
    assert(seg_id < total_segments_ && segments_[seg_id].is_meta);
    segments_[seg_id].is_meta = false;
    uint32_t base_pba = seg_id * cfg_.seg_aus;
    uint32_t w_start = base_pba >> 6;
    uint32_t w_count = cfg_.seg_aus >> 6;
    for (uint32_t w = 0; w < w_count; ++w) {
        used_bitmap_[w_start + w] = 0ULL;
    }
    free_aus_ += segments_[seg_id].live_aus;
    segments_[seg_id].live_aus = 0;
    update_seg_bucket(seg_id);
}

void Store::quarantine_run(
    uint32_t pba_au, uint16_t len_aus, uint8_t staging_idx
) {
    quarantine_.push_back({pba_au, len_aus, UINT64_MAX, staging_idx});
    quarantined_aus_ += len_aus;
}

void Store::assign_quarantine_lsn(uint8_t staging_idx, uint64_t batch_lsn) {
    WriteGuard lk(mu_);
    for (auto& q : quarantine_) {
        if (q.staging_idx == staging_idx && q.free_after_lsn == UINT64_MAX) {
            q.free_after_lsn = batch_lsn;
        }
    }
}

void Store::drain_quarantine(bool wait_for_readers) {
    if (quarantine_.empty() ||
        quarantine_.front().free_after_lsn > durable_lsn_)
        return;

    if (active_disk_readers_.load(std::memory_order_acquire) > 0) {
        if (!wait_for_readers ||
            active_async_readers_.load(std::memory_order_acquire) > 0) {
            return;
        }
        while (active_disk_readers_.load(std::memory_order_acquire) > 0) {
            if (active_async_readers_.load(std::memory_order_acquire) > 0)
                return;
            std::this_thread::yield();
        }
    }

    while (!quarantine_.empty() &&
           quarantine_.front().free_after_lsn <= durable_lsn_) {
        const auto& q = quarantine_.front();
        clear_used_bits(q.pba, q.len);
        quarantined_aus_ -= q.len;
        quarantine_.pop_front();
    }
}

bool Store::alloc_aus_locked(uint16_t want_aus, SmallRuns& out_runs) {
    out_runs.clear();
    if (want_aus == 0)
        return true;

    // Reserve AUs belonging to kReservedMetaFreeSegs so meta-log growth never
    // starves!
    uint32_t reserved_aus = (free_seg_count_ <= kReservedMetaFreeSegs)
                                ? (free_seg_count_ * cfg_.seg_aus)
                                : (kReservedMetaFreeSegs * cfg_.seg_aus);
    if (free_aus_ < reserved_aus + want_aus)
        return false;

    uint16_t rem = want_aus;

    while (rem > 0) {
        // 1. O(1) Append mode in active_seg_ if cursor has clean free space
        // (and not a META seg)
        if (active_cursor_ < cfg_.seg_aus && !segments_[active_seg_].is_meta) {
            uint32_t base_pba = active_seg_ * cfg_.seg_aus + active_cursor_;
            uint16_t run_len = 0;
            uint16_t limit = static_cast<uint16_t>(
                std::min<uint32_t>(rem, cfg_.seg_aus - active_cursor_)
            );
            while (run_len < limit && !is_used_bit(base_pba + run_len)) {
                ++run_len;
            }
            if (run_len > 0) {
                set_used_bits(base_pba, run_len);
                out_runs.push_back({base_pba, run_len});
                active_cursor_ += run_len;
                rem = static_cast<uint16_t>(rem - run_len);
                stats_.append_allocs++;
                continue;
            }
        }

        // 2. O(1) switch to a FREE segment (only if > kReservedMetaFreeSegs
        // remain!)
        if (free_seg_count_ > kReservedMetaFreeSegs &&
            (nonempty_bucket_mask_ & 1u)) {
            active_seg_ = bucket_head_[0];
            active_cursor_ = 0;
            threaded_seg_ = kInvalidSeg;
            threaded_word_cursor_ = 0;
            continue;
        }

        // 3. O(1) Threaded Logging fallback into partial DATA segments
        // (buckets 1..15)
        uint32_t word_count = cfg_.seg_aus >> 6;
        if (threaded_seg_ == kInvalidSeg || segments_[threaded_seg_].is_meta ||
            segments_[threaded_seg_].live_aus >= cfg_.seg_aus ||
            threaded_word_cursor_ >= word_count) {
            // Buckets 1..15 only (exclude bucket 0 reserved for META and bucket
            // 16 FULL/META)
            uint32_t avail_mask = nonempty_bucket_mask_ &
                                  (((1u << (kNumBuckets - 1)) - 1u) & ~1u);
            if (avail_mask == 0)
                return false;
            unsigned best_b =
                static_cast<unsigned>(std::countr_zero(avail_mask));
            threaded_seg_ = bucket_head_[best_b];
            threaded_word_cursor_ = 0;
        }

        uint32_t seg_base = threaded_seg_ * cfg_.seg_aus;
        uint32_t word_start = seg_base >> 6;
        bool found_any = false;

        for (uint32_t w = threaded_word_cursor_; w < word_count && rem > 0;
             ++w) {
            uint64_t free_mask = ~used_bitmap_[word_start + w];
            while (free_mask != 0 && rem > 0) {
                unsigned bit =
                    static_cast<unsigned>(std::countr_zero(free_mask));
                uint32_t run_start = seg_base + (w << 6) + bit;
                uint16_t run_len = 0;
                while (run_len < rem &&
                       (run_start - seg_base + run_len) < cfg_.seg_aus &&
                       !is_used_bit(run_start + run_len)) {
                    ++run_len;
                }
                set_used_bits(run_start, run_len);
                out_runs.push_back({run_start, run_len});
                rem = static_cast<uint16_t>(rem - run_len);
                stats_.threaded_allocs++;
                found_any = true;

                uint32_t end_in_seg = (run_start - seg_base) + run_len;
                uint32_t new_w = end_in_seg >> 6;
                if (new_w > w) {
                    w = new_w - 1;
                    break;
                }
                free_mask = ~used_bitmap_[word_start + w];
            }
            threaded_word_cursor_ = w;
        }

        if (!found_any) {
            threaded_word_cursor_ = word_count;
            if (!segments_[threaded_seg_].is_meta &&
                segments_[threaded_seg_].live_aus < cfg_.seg_aus) {
                threaded_word_cursor_ = 0;
            } else {
                threaded_seg_ = kInvalidSeg;
            }
        }
        active_cursor_ = cfg_.seg_aus;
    }

    return true;
}

Store::MetaLogCheckpoint Store::save_meta_log_checkpoint() const {
    return {meta_chain_.size(), meta_head_off_, next_lsn_};
}

void Store::rollback_meta_log_checkpoint(const MetaLogCheckpoint& cp) {
    WriteGuard lk(mu_);
    while (meta_chain_.size() > cp.chain_size) {
        uint32_t seg = meta_chain_.back().seg_id;
        meta_chain_.pop_back();
        free_meta_seg_locked(seg);
    }
    meta_head_off_ = cp.head_off;
    next_lsn_ = cp.next_lsn;
}

void Store::wait_compact_quiesce_slow() {
    std::unique_lock<std::mutex> qlk(quiesce_mu_);
    while (compact_quiesce_.load(std::memory_order_acquire)) {
        AsyncIoQueue* q = nullptr;
        {
            std::lock_guard<std::mutex> flk(flush_lane_mu_);
            if (active_flush_thread_ == std::this_thread::get_id()) {
                q = active_flush_q_;
            }
        }
        if (q) {
            qlk.unlock();
            q->submit_and_poll(1);
            qlk.lock();
        } else {
            quiesce_cv_.wait(qlk, [&] {
                return !compact_quiesce_.load(std::memory_order_acquire);
            });
        }
    }
}

bool Store::create_object(uint32_t obj_id, uint32_t size_aus) {
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    if (objects_.contains(obj_id) || size_aus == 0)
        return false;
    ObjectState obj;
    obj.id = obj_id;
    obj.cur_gen = 0;
    obj.live.resize_aus(size_aus);
    objects_.emplace(obj_id, std::move(obj));

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::OBJ_CREATE);
    rec.obj_id = obj_id;
    rec.aux1 = size_aus;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return true;
}

bool Store::delete_object(uint32_t obj_id) {
    wait_if_compact_quiesced();
    {
        std::lock_guard<std::mutex> slk(sub_au_mu_);
        for (auto it = sub_au_cache_.begin(); it != sub_au_cache_.end();) {
            if (static_cast<uint32_t>(it->first >> 32) == obj_id) {
                sub_au_cache_bytes_ -= it->second.data.size();
                it = sub_au_cache_.erase(it);
                sub_au_active_.fetch_sub(1, std::memory_order_release);
            } else {
                ++it;
            }
        }
    }
    WriteGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;

    auto& obj = it->second;
    obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len, uint16_t) {
        quarantine_run(pba, len, active_staging_);
    });
    obj.history.for_each([&](uint32_t, uint32_t pba, uint16_t, uint16_t) {
        quarantine_run(pba, 1, active_staging_);
    });
    objects_.erase(it);

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::OBJ_DELETE);
    rec.obj_id = obj_id;
    auto& stg = staging_[active_staging_];
    // Drop any pending OBJ_META for this deleted object in the same staging
    // batch so replay cannot emit stale metadata after OBJ_DELETE.
    stg.obj_metas.erase(
        std::remove_if(
            stg.obj_metas.begin(), stg.obj_metas.end(),
            [obj_id](const PendingObjMeta& om) { return om.obj_id == obj_id; }
        ),
        stg.obj_metas.end()
    );
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return true;
}

bool Store::set_object_meta(uint32_t obj_id, const void* data, uint32_t len) {
    if (len > seg_bytes_ - 2 * kBlockAlign)
        return false;
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;

    const auto* bytes = static_cast<const uint8_t*>(data);
    it->second.meta_blob.assign(bytes, bytes + len);
    auto& stg = staging_[active_staging_];
    stg.obj_metas.push_back({obj_id, it->second.meta_blob});
    record_staged_seq_locked(stg);
    return true;
}

bool Store::get_object_meta(uint32_t obj_id, std::vector<uint8_t>& out) const {
    ReadGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    out = it->second.meta_blob;
    return true;
}

std::vector<uint32_t> Store::list_objects() const {
    ReadGuard lk(mu_);
    std::vector<uint32_t> out;
    out.reserve(objects_.size());
    for (const auto& [id, _] : objects_) {
        out.push_back(id);
    }
    std::sort(out.begin(), out.end());
    return out;
}

void Store::apply_live_overwrite(
    ObjectState& obj, uint32_t lba_au, uint16_t len_aus, uint32_t pba_au,
    uint16_t birth_gen, bool track_quarantine, uint8_t staging_idx
) {
    obj.live.set_range(
        lba_au, len_aus, pba_au, birth_gen,
        [&](uint32_t old_lba, uint32_t old_pba, uint16_t old_len,
            uint16_t old_birth) {
            if (!obj.alive_snaps.empty() &&
                old_birth <= obj.alive_snaps.back()) {
                uint16_t newest_snap = obj.alive_snaps.back();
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
}

void Store::apply_live_discard(
    ObjectState& obj, uint32_t lba_au, uint16_t len_aus, bool track_quarantine,
    uint8_t staging_idx
) {
    obj.live.clear_range(
        lba_au, len_aus,
        [&](uint32_t old_lba, uint32_t old_pba, uint16_t old_len,
            uint16_t old_birth) {
            if (!obj.alive_snaps.empty() &&
                old_birth <= obj.alive_snaps.back()) {
                uint16_t newest_snap = obj.alive_snaps.back();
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
}

bool Store::discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    if (len_aus == 0)
        return false;
    if (!flush_sub_au_cache())
        return false;
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    auto& obj = it->second;
    if (lba_au + len_aus > obj.live.size_aus())
        return false;

    apply_live_discard(
        obj, lba_au, len_aus, /*track_quarantine=*/true, active_staging_
    );

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::DISCARD);
    rec.len_aus = len_aus;
    rec.obj_id = obj_id;
    rec.lba_au = lba_au;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return true;
}

bool Store::write(
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus
) {
    if (len_aus == 0)
        return false;
    const auto* bytes = static_cast<const uint8_t*>(buf);

    // 1. Compute XXH3 completely LOCK-FREE!
    uint64_t whole_hash =
        XXH3_64bits(bytes, static_cast<size_t>(len_aus) * cfg_.au_size);

    for (;;) {
        wait_if_compact_quiesced();
        // 2. For normal writes (<= kStagingSlots), reserve staging slot and
        // memcpy 4 KiB+ LOCK-FREE!
        if (len_aus <= kStagingSlots) {
            uint8_t sidx =
                active_staging_atomic_.load(std::memory_order_acquire);
            auto& stg = staging_[sidx];
            stg.writers_in_flight.fetch_add(1, std::memory_order_acq_rel);
            if (active_staging_atomic_.load(std::memory_order_acquire) !=
                sidx) {
                stg.writers_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                continue;
            }

            uint32_t base_slot =
                stg.slot_cursor.fetch_add(len_aus, std::memory_order_acq_rel);
            if (base_slot + len_aus > kStagingSlots) {
                stg.writers_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                if (!submit_pending_io(/*do_fsync=*/false, 0))
                    return false;
                continue;
            }

            // Parallel lock-free memcpy into our reserved staging slots!
            std::memcpy(
                stg.buf.bytes() + static_cast<size_t>(base_slot) * cfg_.au_size,
                bytes, static_cast<size_t>(len_aus) * cfg_.au_size
            );

            bool need_quarantine_flush = false;
            bool ok = false;
            {
                WriteGuard lk(mu_);
                auto it = objects_.find(obj_id);
                if (it != objects_.end() &&
                    lba_au + len_aus <= it->second.live.size_aus()) {
                    auto& obj = it->second;

                    // Lock-free-memcpy-friendly hot-block coalescing:
                    // If single-AU overwrite hits an already-staged PBA in this
                    // active buffer, just re-point that PBA & MetaRecord to our
                    // freshly-copied base_slot and invalidate old_slot -> 0 new
                    // PBA alloc, 0 new MetaRecord, 0 disk write for old_slot!
                    if (len_aus == 1) {
                        MapLookup cur = obj.live.lookup(lba_au);
                        if (cur.pba != kInvalidPba &&
                            cur.birth_gen == obj.cur_gen) {
                            const auto* he = stg.find_pba(cur.pba);
                            if (he && he->meta_idx != StagingBuffer::kNoMeta) {
                                MetaRecord& rec = stg.meta[he->meta_idx];
                                if (rec.op ==
                                        static_cast<uint8_t>(MetaOp::PUT) &&
                                    rec.len_aus == 1) {
                                    uint32_t old_slot = he->slot;
                                    uint32_t midx = he->meta_idx;
                                    stg.slot_to_pba[old_slot] = kInvalidPba;
                                    stg.slot_to_pba[base_slot] = cur.pba;
                                    stg.insert_pba(cur.pba, base_slot, midx);
                                    if (base_slot + 1 > stg.used)
                                        stg.used = base_slot + 1;
                                    rec.data_hash = whole_hash;
                                    record_staged_seq_locked(stg);
                                    stats_.writes_total++;
                                    stats_.write_aus_total += 1;
                                    ok = true;
                                }
                            }
                        }
                    }

                    if (!ok) {
                        uint32_t reserved_aus =
                            (free_seg_count_ <= kReservedMetaFreeSegs)
                                ? (free_seg_count_ * cfg_.seg_aus)
                                : (kReservedMetaFreeSegs * cfg_.seg_aus);
                        if (free_aus_ < reserved_aus + len_aus) {
                            if (!quarantine_.empty()) {
                                stats_.quarantine_flushes++;
                                need_quarantine_flush = true;
                            }
                        } else {
                            SmallRuns runs;
                            if (alloc_aus_locked(len_aus, runs)) {
                                uint32_t cur_lba = lba_au;
                                uint32_t cur_slot = base_slot;
                                size_t off_bytes = 0;
                                for (size_t ri = 0; ri < runs.size(); ++ri) {
                                    const auto& r = runs[ri];
                                    size_t run_bytes =
                                        static_cast<size_t>(r.len) *
                                        cfg_.au_size;
                                    uint64_t dhash =
                                        (runs.size() == 1)
                                            ? whole_hash
                                            : XXH3_64bits(
                                                  bytes + off_bytes, run_bytes
                                              );

                                    uint32_t meta_idx =
                                        static_cast<uint32_t>(stg.meta.size());
                                    uint32_t midx_for_slot =
                                        (r.len == 1) ? meta_idx
                                                     : StagingBuffer::kNoMeta;
                                    for (uint16_t i = 0; i < r.len; ++i) {
                                        stg.slot_to_pba[cur_slot + i] =
                                            r.pba + i;
                                        stg.insert_pba(
                                            r.pba + i, cur_slot + i,
                                            midx_for_slot
                                        );
                                    }
                                    if (cur_slot + r.len > stg.used) {
                                        stg.used = cur_slot + r.len;
                                    }

                                    apply_live_overwrite(
                                        obj, cur_lba, r.len, r.pba, obj.cur_gen,
                                        true, sidx
                                    );

                                    MetaRecord rec{};
                                    rec.op = static_cast<uint8_t>(MetaOp::PUT);
                                    rec.len_aus = r.len;
                                    rec.obj_id = obj_id;
                                    rec.lba_au = cur_lba;
                                    rec.pba_au = r.pba;
                                    rec.aux0 = obj.cur_gen;
                                    rec.data_hash = dhash;
                                    stg.meta.push_back(rec);

                                    cur_lba += r.len;
                                    cur_slot += r.len;
                                    off_bytes += run_bytes;
                                }
                                record_staged_seq_locked(stg);
                                stats_.writes_total++;
                                stats_.write_aus_total += len_aus;
                                ok = true;
                            }
                        }
                    }
                }
            }
            stg.writers_in_flight.fetch_sub(1, std::memory_order_acq_rel);

            if (ok)
                return true;
            if (need_quarantine_flush) {
                if (!submit_pending_io(
                        /*do_fsync=*/true,
                        staged_seq_.load(std::memory_order_acquire)
                    ))
                    return false;
                WriteGuard lk2(mu_);
                drain_quarantine(/*wait_for_readers=*/true);
                if (active_disk_readers_.load(std::memory_order_acquire) > 0)
                    return false;
                continue;
            }
            return false;
        }

        // Rare >4 MiB single write: direct write under mu_
        WriteGuard lk(mu_);
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            return false;
        auto& obj = it->second;
        if (lba_au + len_aus > obj.live.size_aus())
            return false;

        uint32_t reserved_aus = (free_seg_count_ <= kReservedMetaFreeSegs)
                                    ? (free_seg_count_ * cfg_.seg_aus)
                                    : (kReservedMetaFreeSegs * cfg_.seg_aus);
        if (free_aus_ < reserved_aus + len_aus) {
            if (!quarantine_.empty()) {
                stats_.quarantine_flushes++;
                lk.unlock();
                if (!submit_pending_io(
                        /*do_fsync=*/true,
                        staged_seq_.load(std::memory_order_acquire)
                    ))
                    return false;
                WriteGuard lk2(mu_);
                drain_quarantine(/*wait_for_readers=*/true);
                if (active_disk_readers_.load(std::memory_order_acquire) > 0)
                    return false;
                continue;
            }
            return false;
        }

        SmallRuns runs;
        if (!alloc_aus_locked(len_aus, runs))
            return false;
        auto& stg = staging_[active_staging_];

        uint32_t cur_lba = lba_au;
        size_t off_bytes = 0;
        for (size_t ri = 0; ri < runs.size(); ++ri) {
            const auto& r = runs[ri];
            size_t run_bytes = static_cast<size_t>(r.len) * cfg_.au_size;
            uint64_t dhash = (runs.size() == 1)
                                 ? whole_hash
                                 : XXH3_64bits(bytes + off_bytes, run_bytes);

            AlignedBuffer big(run_bytes, kBlockAlign);
            std::memcpy(big.ptr, bytes + off_bytes, run_bytes);
            if (!dev_->pwrite_exact(
                    pba_to_disk_offset(r.pba), big.ptr, run_bytes
                ))
                return false;

            apply_live_overwrite(
                obj, cur_lba, r.len, r.pba, obj.cur_gen, true, active_staging_
            );

            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::PUT);
            rec.len_aus = r.len;
            rec.obj_id = obj_id;
            rec.lba_au = cur_lba;
            rec.pba_au = r.pba;
            rec.aux0 = obj.cur_gen;
            rec.data_hash = dhash;
            stg.meta.push_back(rec);

            cur_lba += r.len;
            off_bytes += run_bytes;
        }

        record_staged_seq_locked(stg);
        stats_.writes_total++;
        stats_.write_aus_total += len_aus;
        return true;
    }
}

bool Store::flush_sub_au_cache() {
    if (sub_au_active_.load(std::memory_order_acquire) == 0)
        return true;

    std::vector<uint64_t> keys;
    {
        std::lock_guard<std::mutex> lk(sub_au_mu_);
        if (sub_au_cache_.empty())
            return true;
        keys.reserve(sub_au_cache_.size());
        for (const auto& kv : sub_au_cache_) {
            keys.push_back(kv.first);
        }
    }

    uint32_t slices_per_au = cfg_.au_size / kBlockAlign;
    AlignedBuffer base_buf(cfg_.au_size, kBlockAlign);

    for (uint64_t key : keys) {
        uint32_t obj_id = static_cast<uint32_t>(key >> 32);
        uint32_t lba_au = static_cast<uint32_t>(key & 0xFFFFFFFFu);

        // Serialize per-AU RMW drain against overlapping full-AU writes!
        // Keep the entry in sub_au_cache_ (and sub_au_active_ > 0) until
        // write() succeeds so:
        // 1) concurrent full-AU writes cannot skip rmw_locks_ while this drain
        //    is still in flight;
        // 2) an I/O error on read()/write() never discards an earlier
        //    acknowledged sub-AU write.
        std::lock_guard<std::mutex> rlk(rmw_locks_[rmw_stripe(obj_id, lba_au)]);
        SubAuEntry snapshot;
        {
            std::lock_guard<std::mutex> lk(sub_au_mu_);
            auto it = sub_au_cache_.find(key);
            if (it == sub_au_cache_.end())
                continue; // Already overwritten/erased by a newer full-AU write
            snapshot = it->second;
        }

        bool ok = false;
        if (snapshot.dirty_count != slices_per_au) {
            // Partial AU: read underlying AU once and merge dirty 4 KiB slices
            if (!read(obj_id, lba_au, base_buf.ptr, 1))
                return false;
            for (uint32_t s = 0; s < slices_per_au; ++s) {
                if (snapshot.test(s)) {
                    std::memcpy(
                        base_buf.bytes() + static_cast<size_t>(s) * kBlockAlign,
                        snapshot.data.data() +
                            static_cast<size_t>(s) * kBlockAlign,
                        kBlockAlign
                    );
                }
            }
            ok = write(obj_id, lba_au, base_buf.ptr, 1);
        } else {
            // Full AU coalesced in RAM: ZERO RMW!
            ok = write(obj_id, lba_au, snapshot.data.data(), 1);
        }
        if (!ok)
            return false;

        {
            std::lock_guard<std::mutex> lk(sub_au_mu_);
            auto it = sub_au_cache_.find(key);
            if (it != sub_au_cache_.end()) {
                sub_au_cache_bytes_ -= it->second.data.size();
                sub_au_cache_.erase(it);
                sub_au_active_.fetch_sub(1, std::memory_order_release);
            }
        }
    }
    return true;
}

bool Store::write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    if (len == 0 || (byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0)
        return false;

    const auto* bytes = static_cast<const uint8_t*>(buf);

    // Fast path: aligned to au_size (chunked to avoid uint16_t len_aus
    // truncation!)
    if ((byte_off % cfg_.au_size) == 0 && (len % cfg_.au_size) == 0) {
        uint64_t start_au = byte_off / cfg_.au_size;
        uint64_t rem_aus = len / cfg_.au_size;
        if (start_au + rem_aus > UINT32_MAX)
            return false;

        uint32_t cur_lba = static_cast<uint32_t>(start_au);
        size_t pos = 0;
        while (rem_aus > 0) {
            uint16_t chunk =
                static_cast<uint16_t>(std::min<uint64_t>(rem_aus, 65000));
            if (sub_au_active_.load(std::memory_order_acquire) > 0) {
                // Serialize each AU with any concurrent sub-AU cache drain
                for (uint16_t i = 0; i < chunk; ++i) {
                    uint32_t lba = cur_lba + i;
                    std::lock_guard<std::mutex> rlk(
                        rmw_locks_[rmw_stripe(obj_id, lba)]
                    );
                    if (!write(
                            obj_id, lba,
                            bytes + pos + static_cast<size_t>(i) * cfg_.au_size,
                            1
                        )) {
                        return false;
                    }
                    {
                        std::lock_guard<std::mutex> lk(sub_au_mu_);
                        auto it = sub_au_cache_.find(
                            (static_cast<uint64_t>(obj_id) << 32) | lba
                        );
                        if (it != sub_au_cache_.end()) {
                            sub_au_cache_bytes_ -= it->second.data.size();
                            sub_au_cache_.erase(it);
                            sub_au_active_.fetch_sub(
                                1, std::memory_order_release
                            );
                        }
                    }
                }
            } else {
                if (!write(obj_id, cur_lba, bytes + pos, chunk))
                    return false;
            }
            cur_lba += chunk;
            rem_aus -= chunk;
            pos += static_cast<size_t>(chunk) * cfg_.au_size;
        }
        return true;
    }

    // Sub-AU path (e.g. 4 KiB writes on a 64 KiB+ HDD store): coalesce in RAM
    // overlay!
    uint32_t slices_per_au = cfg_.au_size / kBlockAlign;

    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint32_t lba_au = static_cast<uint32_t>(cur_off / cfg_.au_size);
        uint32_t in_au = static_cast<uint32_t>(cur_off % cfg_.au_size);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, cfg_.au_size - in_au)
        );

        if (in_au == 0 && take == cfg_.au_size) {
            std::lock_guard<std::mutex> rlk(
                rmw_locks_[rmw_stripe(obj_id, lba_au)]
            );
            if (!write(obj_id, lba_au, bytes + pos, 1))
                return false;
            {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto it = sub_au_cache_.find(
                    (static_cast<uint64_t>(obj_id) << 32) | lba_au
                );
                if (it != sub_au_cache_.end()) {
                    sub_au_cache_bytes_ -= it->second.data.size();
                    sub_au_cache_.erase(it);
                    sub_au_active_.fetch_sub(1, std::memory_order_release);
                }
            }
        } else {
            uint64_t key = (static_cast<uint64_t>(obj_id) << 32) | lba_au;
            // Enforce RAM cap on sparse sub-AU cache before inserting a new AU
            // entry
            bool need_drain = false;
            {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                if (!sub_au_cache_.contains(key) &&
                    sub_au_cache_bytes_ + cfg_.au_size > kMaxSubAuCacheBytes) {
                    need_drain = true;
                }
            }
            if (need_drain) {
                if (!flush_sub_au_cache())
                    return false;
            }

            std::lock_guard<std::mutex> rlk(
                rmw_locks_[rmw_stripe(obj_id, lba_au)]
            );
            std::vector<uint8_t> ready_full_au;
            {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto& entry = sub_au_cache_[key];
                if (entry.data.empty()) {
                    entry.init(cfg_.au_size, slices_per_au);
                    sub_au_cache_bytes_ += entry.data.size();
                    sub_au_active_.fetch_add(1, std::memory_order_release);
                }
                std::memcpy(entry.data.data() + in_au, bytes + pos, take);
                uint32_t s_start = in_au / kBlockAlign;
                uint32_t s_count = take / kBlockAlign;
                for (uint32_t s = 0; s < s_count; ++s) {
                    entry.set(s_start + s);
                }
                if (entry.dirty_count == slices_per_au) {
                    ready_full_au = entry.data;
                }
            }
            if (!ready_full_au.empty()) {
                // Entire AU coalesced in RAM -> write directly with ZERO RMW!
                if (!write(obj_id, lba_au, ready_full_au.data(), 1))
                    return false;
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto it = sub_au_cache_.find(key);
                if (it != sub_au_cache_.end()) {
                    sub_au_cache_bytes_ -= it->second.data.size();
                    sub_au_cache_.erase(it);
                    sub_au_active_.fetch_sub(1, std::memory_order_release);
                }
            }
        }
        pos += take;
    }
    return true;
}

bool Store::read_bytes(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len, uint64_t snap_gen
) {
    if (len == 0 || (byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0)
        return false;

    auto* out = static_cast<uint8_t*>(buf);

    if ((byte_off % cfg_.au_size) == 0 && (len % cfg_.au_size) == 0) {
        bool has_overlay = (snap_gen == kGenInfinity) &&
                           (sub_au_active_.load(std::memory_order_acquire) > 0);
        if (!has_overlay) {
            uint64_t start_au = byte_off / cfg_.au_size;
            uint64_t rem_aus = len / cfg_.au_size;
            if (start_au + rem_aus > UINT32_MAX)
                return false;

            uint32_t cur_lba = static_cast<uint32_t>(start_au);
            size_t pos = 0;
            while (rem_aus > 0) {
                uint16_t chunk =
                    static_cast<uint16_t>(std::min<uint64_t>(rem_aus, 65000));
                if (!read(obj_id, cur_lba, out + pos, chunk, snap_gen))
                    return false;
                cur_lba += chunk;
                rem_aus -= chunk;
                pos += static_cast<size_t>(chunk) * cfg_.au_size;
            }
            return true;
        }
    }

    AlignedBuffer tmp(cfg_.au_size, kBlockAlign);
    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint32_t lba_au = static_cast<uint32_t>(cur_off / cfg_.au_size);
        uint32_t in_au = static_cast<uint32_t>(cur_off % cfg_.au_size);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, cfg_.au_size - in_au)
        );

        if (!read(obj_id, lba_au, tmp.ptr, 1, snap_gen))
            return false;

        if (snap_gen == kGenInfinity) {
            std::lock_guard<std::mutex> lk(sub_au_mu_);
            auto it = sub_au_cache_.find(
                (static_cast<uint64_t>(obj_id) << 32) | lba_au
            );
            if (it != sub_au_cache_.end()) {
                uint32_t slices_per_au = cfg_.au_size / kBlockAlign;
                for (uint32_t s = 0; s < slices_per_au; ++s) {
                    if (it->second.test(s)) {
                        std::memcpy(
                            tmp.bytes() + static_cast<size_t>(s) * kBlockAlign,
                            it->second.data.data() +
                                static_cast<size_t>(s) * kBlockAlign,
                            kBlockAlign
                        );
                    }
                }
            }
        }

        std::memcpy(out + pos, tmp.bytes() + in_au, take);
        pos += take;
    }
    return true;
}

bool Store::lookup_staged_slot(uint32_t pba, uint8_t* dst) const {
    for (int idx = 0; idx < 2; ++idx) {
        uint8_t sidx = static_cast<uint8_t>((active_staging_ + idx) & 1);
        const auto& stg = staging_[sidx];
        const auto* he = stg.find_pba(pba);
        if (he) {
            std::memcpy(
                dst,
                stg.buf.bytes() + static_cast<size_t>(he->slot) * cfg_.au_size,
                cfg_.au_size
            );
            return true;
        }
    }
    return false;
}

bool Store::read(
    uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
    uint64_t snap_gen
) {
    ReadOp op{obj_id, lba_au, buf, len_aus, snap_gen};
    std::vector<ReadOp> one(1, op);
    return read_batch(one);
}

bool Store::read_batch(const std::vector<ReadOp>& ops) {
    if (ops.empty())
        return true;

    struct UnalignedPiece {
        uint64_t disk_off;
        uint32_t len_bytes;
        uint8_t* dst;
    };

    std::vector<IoRequest> direct_reqs;
    std::vector<UnalignedPiece> unaligned_reqs;
    direct_reqs.reserve(ops.size());

    {
        ReadGuard lk(mu_);

        auto is_in_any_staging = [&](uint32_t pba) -> bool {
            return staging_[0].find_pba(pba) != nullptr ||
                   staging_[1].find_pba(pba) != nullptr;
        };

        for (const auto& op : ops) {
            auto it = objects_.find(op.obj_id);
            if (it == objects_.end() || op.len_aus == 0)
                return false;
            const auto& obj = it->second;
            if (op.lba_au + op.len_aus > obj.live.size_aus())
                return false;

            auto* out = static_cast<uint8_t*>(op.buf);
            bool aligned =
                (reinterpret_cast<uintptr_t>(out) % kBlockAlign) == 0;

            auto resolve_pba = [&](uint32_t lba) -> uint32_t {
                MapLookup lv = obj.live.lookup(lba);
                if (op.snap_gen == kGenInfinity)
                    return lv.pba;
                if (lv.pba != kInvalidPba && lv.birth_gen <= op.snap_gen)
                    return lv.pba;
                return obj.history.lookup(lba, op.snap_gen);
            };

            uint16_t i = 0;
            while (i < op.len_aus) {
                uint32_t pba = resolve_pba(op.lba_au + i);
                if (pba == kInvalidPba) {
                    std::memset(
                        out + static_cast<size_t>(i) * cfg_.au_size, 0,
                        cfg_.au_size
                    );
                    ++i;
                    continue;
                }
                if (lookup_staged_slot(
                        pba, out + static_cast<size_t>(i) * cfg_.au_size
                    )) {
                    ++i;
                    continue;
                }

                uint16_t run = 1;
                while (i + run < op.len_aus) {
                    uint32_t npba = resolve_pba(op.lba_au + i + run);
                    if (npba == pba + run && !is_in_any_staging(npba)) {
                        ++run;
                    } else {
                        break;
                    }
                }

                uint64_t disk_off = pba_to_disk_offset(pba);
                uint32_t bytes = static_cast<uint32_t>(run) * cfg_.au_size;
                uint8_t* dst = out + static_cast<size_t>(i) * cfg_.au_size;

                if (aligned) {
                    direct_reqs.push_back(
                        {IoRequest::Op::READ, disk_off, bytes, dst}
                    );
                } else {
                    unaligned_reqs.push_back({disk_off, bytes, dst});
                }
                i = static_cast<uint16_t>(i + run);
            }
        }

        if (!direct_reqs.empty() || !unaligned_reqs.empty()) {
            active_disk_readers_.fetch_add(1, std::memory_order_acq_rel);
        }
    }

    bool ok = true;
    if (!direct_reqs.empty() || !unaligned_reqs.empty()) {
        if (!direct_reqs.empty()) {
            if (!dev_->submit_batch(direct_reqs))
                ok = false;
        }
        if (ok && !unaligned_reqs.empty()) {
            size_t total_unaligned = 0;
            for (const auto& u : unaligned_reqs)
                total_unaligned += u.len_bytes;
            AlignedBuffer tmp(total_unaligned, kBlockAlign);
            std::vector<IoRequest> ureqs;
            ureqs.reserve(unaligned_reqs.size());
            size_t off = 0;
            for (const auto& u : unaligned_reqs) {
                ureqs.push_back(
                    {IoRequest::Op::READ, u.disk_off, u.len_bytes,
                     tmp.bytes() + off}
                );
                off += u.len_bytes;
            }
            if (!dev_->submit_batch(ureqs)) {
                ok = false;
            } else {
                off = 0;
                for (const auto& u : unaligned_reqs) {
                    std::memcpy(u.dst, tmp.bytes() + off, u.len_bytes);
                    off += u.len_bytes;
                }
            }
        }
        active_disk_readers_.fetch_sub(1, std::memory_order_acq_rel);
    }

    if (ok) {
        reads_total_.fetch_add(ops.size(), std::memory_order_relaxed);
    }
    return ok;
}

void Store::read_async(
    AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, std::function<void(bool ok)> cb, uint64_t snap_gen
) {
    if (!q || len_aus == 0) {
        cb(false);
        return;
    }

    struct DiskPiece {
        uint64_t disk_off;
        uint32_t bytes;
        uint8_t* dst;
    };
    std::vector<DiskPiece> pieces;
    bool aligned = (reinterpret_cast<uintptr_t>(buf) % kBlockAlign) == 0;
    bool valid = true;

    {
        ReadGuard lk(mu_);
        auto it = objects_.find(obj_id);
        if (it == objects_.end() ||
            lba_au + len_aus > it->second.live.size_aus()) {
            valid = false;
        } else {
            const auto& obj = it->second;
            auto* out = static_cast<uint8_t*>(buf);

            auto is_in_any_staging = [&](uint32_t pba) -> bool {
                return staging_[0].find_pba(pba) != nullptr ||
                       staging_[1].find_pba(pba) != nullptr;
            };
            auto resolve_pba = [&](uint32_t lba) -> uint32_t {
                MapLookup lv = obj.live.lookup(lba);
                if (snap_gen == kGenInfinity)
                    return lv.pba;
                if (lv.pba != kInvalidPba && lv.birth_gen <= snap_gen)
                    return lv.pba;
                return obj.history.lookup(lba, snap_gen);
            };

            uint16_t i = 0;
            while (i < len_aus) {
                uint32_t pba = resolve_pba(lba_au + i);
                if (pba == kInvalidPba) {
                    std::memset(
                        out + static_cast<size_t>(i) * cfg_.au_size, 0,
                        cfg_.au_size
                    );
                    ++i;
                    continue;
                }
                if (lookup_staged_slot(
                        pba, out + static_cast<size_t>(i) * cfg_.au_size
                    )) {
                    ++i;
                    continue;
                }
                uint16_t run = 1;
                while (i + run < len_aus) {
                    uint32_t npba = resolve_pba(lba_au + i + run);
                    if (npba == pba + run && !is_in_any_staging(npba)) {
                        ++run;
                    } else {
                        break;
                    }
                }
                pieces.push_back(
                    {pba_to_disk_offset(pba),
                     static_cast<uint32_t>(run) * cfg_.au_size,
                     out + static_cast<size_t>(i) * cfg_.au_size}
                );
                i = static_cast<uint16_t>(i + run);
            }

            if (!pieces.empty()) {
                active_async_readers_.fetch_add(1, std::memory_order_acq_rel);
                active_disk_readers_.fetch_add(1, std::memory_order_acq_rel);
            }
        }
    }

    if (!valid) {
        cb(false);
        return;
    }
    if (pieces.empty()) {
        reads_total_.fetch_add(1, std::memory_order_relaxed);
        cb(true);
        return;
    }

    struct AsyncReadState {
        Store* store;
        std::function<void(bool)> cb;
        std::atomic<size_t> remaining;
        std::atomic<bool> failed{false};
        std::vector<AlignedBuffer> bounce;
        std::vector<std::pair<uint8_t*, size_t>> copy_targets;
    };

    auto st = std::make_shared<AsyncReadState>();
    st->store = this;
    st->cb = std::move(cb);
    st->remaining.store(pieces.size(), std::memory_order_relaxed);

    if (!aligned) {
        st->bounce.reserve(pieces.size());
        st->copy_targets.reserve(pieces.size());
    }

    for (size_t idx = 0; idx < pieces.size(); ++idx) {
        const auto& p = pieces[idx];
        void* read_dst = p.dst;
        if (!aligned) {
            st->bounce.emplace_back(p.bytes, kBlockAlign);
            st->copy_targets.push_back({p.dst, p.bytes});
            read_dst = st->bounce.back().ptr;
        }
        q->pread(p.disk_off, read_dst, p.bytes, [st, idx, aligned](int err) {
            if (err != 0) {
                st->failed.store(true, std::memory_order_relaxed);
            } else if (!aligned) {
                std::memcpy(
                    st->copy_targets[idx].first, st->bounce[idx].ptr,
                    st->copy_targets[idx].second
                );
            }
            if (st->remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                st->store->active_async_readers_.fetch_sub(
                    1, std::memory_order_acq_rel
                );
                st->store->active_disk_readers_.fetch_sub(
                    1, std::memory_order_acq_rel
                );
                bool ok = !st->failed.load(std::memory_order_relaxed);
                if (ok)
                    st->store->reads_total_.fetch_add(
                        1, std::memory_order_relaxed
                    );
                st->cb(ok);
            }
        });
    }
}

bool Store::swap_write(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
    uint16_t len_aus, void* out_delta_buf
) {
    if (len_aus == 0)
        return false;
    // Lock striped RMW mutexes in ascending index order to serialize concurrent
    // multi-attach writers
    std::vector<size_t> stripes;
    stripes.reserve(len_aus);
    for (uint16_t i = 0; i < len_aus; ++i) {
        stripes.push_back(
            (static_cast<size_t>(obj_id) * 31 + (lba_au + i)) &
            (kNumRmwLocks - 1)
        );
    }
    std::sort(stripes.begin(), stripes.end());
    stripes.erase(std::unique(stripes.begin(), stripes.end()), stripes.end());
    std::vector<std::unique_lock<std::mutex>> guards;
    guards.reserve(stripes.size());
    for (size_t s : stripes)
        guards.emplace_back(rmw_locks_[s]);

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    AlignedBuffer old_buf(nbytes, kBlockAlign);
    if (!read(obj_id, lba_au, old_buf.ptr, len_aus))
        return false;

    // delta = D_old ^ D_new (64-bit word XOR)
    const auto* old64 = reinterpret_cast<const uint64_t*>(old_buf.ptr);
    const auto* new64 = reinterpret_cast<const uint64_t*>(new_buf);
    auto* del64 = reinterpret_cast<uint64_t*>(out_delta_buf);
    size_t words = nbytes / sizeof(uint64_t);
    for (size_t i = 0; i < words; ++i) {
        del64[i] = old64[i] ^ new64[i];
    }

    return prepare(tx_id, obj_id, lba_au, new_buf, len_aus);
}

bool Store::xor_apply(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
    uint16_t len_aus
) {
    if (len_aus == 0)
        return false;
    std::vector<size_t> stripes;
    stripes.reserve(len_aus);
    for (uint16_t i = 0; i < len_aus; ++i) {
        stripes.push_back(
            (static_cast<size_t>(obj_id) * 31 + (lba_au + i)) &
            (kNumRmwLocks - 1)
        );
    }
    std::sort(stripes.begin(), stripes.end());
    stripes.erase(std::unique(stripes.begin(), stripes.end()), stripes.end());
    std::vector<std::unique_lock<std::mutex>> guards;
    guards.reserve(stripes.size());
    for (size_t s : stripes)
        guards.emplace_back(rmw_locks_[s]);

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    AlignedBuffer p_buf(nbytes, kBlockAlign);
    if (!read(obj_id, lba_au, p_buf.ptr, len_aus))
        return false;

    auto* p64 = reinterpret_cast<uint64_t*>(p_buf.ptr);
    const auto* del64 = reinterpret_cast<const uint64_t*>(delta_buf);
    size_t words = nbytes / sizeof(uint64_t);
    for (size_t i = 0; i < words; ++i) {
        p64[i] ^= del64[i];
    }

    return prepare(tx_id, obj_id, lba_au, p_buf.ptr, len_aus);
}

bool Store::prepare(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* buf,
    uint16_t len_aus
) {
    if (len_aus == 0)
        return false;
    const auto* bytes = static_cast<const uint8_t*>(buf);
    uint64_t whole_hash =
        XXH3_64bits(bytes, static_cast<size_t>(len_aus) * cfg_.au_size);

    for (;;) {
        wait_if_compact_quiesced();
        WriteGuard lk(mu_);
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            return false;
        if (lba_au + len_aus > it->second.live.size_aus())
            return false;

        auto& stg = staging_[active_staging_];
        uint32_t reserved_aus = (free_seg_count_ <= kReservedMetaFreeSegs)
                                    ? (free_seg_count_ * cfg_.seg_aus)
                                    : (kReservedMetaFreeSegs * cfg_.seg_aus);
        if (free_aus_ < reserved_aus + len_aus) {
            if (!quarantine_.empty()) {
                stats_.quarantine_flushes++;
                lk.unlock();
                if (!submit_pending_io(
                        /*do_fsync=*/true,
                        staged_seq_.load(std::memory_order_acquire)
                    ))
                    return false;
                WriteGuard lk2(mu_);
                drain_quarantine(/*wait_for_readers=*/true);
                if (active_disk_readers_.load(std::memory_order_acquire) > 0)
                    return false;
                continue;
            }
            return false;
        }
        uint32_t reserved_base = 0;
        const bool use_staging = (len_aus <= kStagingSlots);
        if (use_staging) {
            reserved_base =
                stg.slot_cursor.fetch_add(len_aus, std::memory_order_acq_rel);
            if (reserved_base + len_aus > kStagingSlots) {
                lk.unlock();
                if (!submit_pending_io(/*do_fsync=*/false, 0))
                    return false;
                continue;
            }
        }

        SmallRuns runs;
        if (!alloc_aus_locked(len_aus, runs))
            return false;

        uint32_t cur_lba = lba_au;
        uint32_t cur_slot = reserved_base;
        size_t off = 0;
        auto& tx_vec = pending_txs_[tx_id];

        for (size_t ri = 0; ri < runs.size(); ++ri) {
            const auto& r = runs[ri];
            size_t run_bytes = static_cast<size_t>(r.len) * cfg_.au_size;
            uint64_t dhash = (runs.size() == 1)
                                 ? whole_hash
                                 : XXH3_64bits(bytes + off, run_bytes);

            if (!use_staging) {
                AlignedBuffer big(run_bytes, kBlockAlign);
                std::memcpy(big.ptr, bytes + off, run_bytes);
                if (!dev_->pwrite_exact(
                        pba_to_disk_offset(r.pba), big.ptr, run_bytes
                    ))
                    return false;
            } else {
                std::memcpy(
                    stg.buf.bytes() +
                        static_cast<size_t>(cur_slot) * cfg_.au_size,
                    bytes + off, run_bytes
                );
                for (uint16_t i = 0; i < r.len; ++i) {
                    stg.slot_to_pba[cur_slot + i] = r.pba + i;
                    stg.insert_pba(
                        r.pba + i, cur_slot + i, StagingBuffer::kNoMeta
                    );
                }
                if (cur_slot + r.len > stg.used)
                    stg.used = cur_slot + r.len;
                cur_slot += r.len;
            }

            tx_vec.push_back({obj_id, cur_lba, r.pba, r.len, dhash});

            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::PREPARE);
            rec.len_aus = r.len;
            rec.obj_id = obj_id;
            rec.lba_au = cur_lba;
            rec.pba_au = r.pba;
            rec.aux0 = tx_id;
            rec.data_hash = dhash;
            stg.meta.push_back(rec);

            cur_lba += r.len;
            off += run_bytes;
        }
        record_staged_seq_locked(stg);
        return true;
    }
}

bool Store::commit(uint64_t tx_id) {
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = pending_txs_.find(tx_id);
    if (it == pending_txs_.end())
        return false;

    for (const auto& ext : it->second) {
        auto oit = objects_.find(ext.obj_id);
        if (oit != objects_.end()) {
            apply_live_overwrite(
                oit->second, ext.lba_au, ext.len_aus, ext.pba_au,
                oit->second.cur_gen, true, active_staging_
            );
        } else {
            quarantine_run(ext.pba_au, ext.len_aus, active_staging_);
        }
    }
    pending_txs_.erase(it);

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::COMMIT);
    rec.aux0 = tx_id;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return true;
}

bool Store::abort(uint64_t tx_id) {
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = pending_txs_.find(tx_id);
    if (it == pending_txs_.end())
        return false;

    for (const auto& ext : it->second) {
        quarantine_run(ext.pba_au, ext.len_aus, active_staging_);
    }
    pending_txs_.erase(it);

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::ABORT);
    rec.aux0 = tx_id;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return true;
}

std::vector<uint64_t> Store::list_pending_txs() const {
    ReadGuard lk(mu_);
    std::vector<uint64_t> out;
    out.reserve(pending_txs_.size());
    for (const auto& [tx_id, _] : pending_txs_) {
        out.push_back(tx_id);
    }
    std::sort(out.begin(), out.end());
    return out;
}

bool Store::create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen) {
    if (!flush_sub_au_cache())
        return false;
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    auto& obj = it->second;
    if (obj.cur_gen >= 0xFFFEu)
        return false; // uint16_t generation ceiling (65,534 snaps/chunk)

    uint16_t snap_gen = obj.cur_gen;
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

bool Store::delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    auto& obj = it->second;

    uint16_t sg = static_cast<uint16_t>(snap_gen);
    auto sit = std::find(obj.alive_snaps.begin(), obj.alive_snaps.end(), sg);
    if (sit == obj.alive_snaps.end())
        return false;

    int32_t g_prev = (sit == obj.alive_snaps.begin())
                         ? -1
                         : static_cast<int32_t>(*(sit - 1));
    obj.alive_snaps.erase(sit);

    auto dit = obj.deadlists.find(sg);
    if (dit != obj.deadlists.end()) {
        for (const auto& e : dit->second) {
            if (g_prev < 0 || static_cast<int32_t>(e.birth_gen) > g_prev) {
                obj.history.erase(e.lba_au, e.pba_au, e.birth_gen, e.death_gen);
                quarantine_run(e.pba_au, 1, active_staging_);
            } else {
                obj.deadlists[static_cast<uint16_t>(g_prev)].push_back(e);
            }
        }
        obj.deadlists.erase(dit);
    }
    if (obj.alive_snaps.empty()) {
        obj.live.collapse_birth_gen(obj.cur_gen);
    }

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::SNAP_DELETE);
    rec.obj_id = obj_id;
    rec.aux0 = sg;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return true;
}

std::vector<uint64_t> Store::list_snapshots(uint32_t obj_id) const {
    ReadGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return {};
    std::vector<uint64_t> out;
    out.reserve(it->second.alive_snaps.size());
    for (uint16_t g : it->second.alive_snaps)
        out.push_back(g);
    return out;
}

bool Store::append_meta_batch_under_flush_mu(
    uint32_t flags, const void* payload, uint32_t payload_bytes,
    uint32_t record_count, std::vector<IoRequest>& extra_reqs,
    uint64_t& out_batch_lsn, bool do_submit_now
) {
    uint32_t batch_bytes = align_up(
        static_cast<uint32_t>(sizeof(MetaBatchHeader)) + payload_bytes,
        kBlockAlign
    );
    // Reserve final 4 KiB of every META segment for LINK_NEXT_SEG
    uint32_t usable_seg_bytes = seg_bytes_ - kBlockAlign;
    if (batch_bytes > usable_seg_bytes)
        return false;

    AlignedBuffer link_buf;
    uint32_t cur_seg = meta_chain_.back().seg_id;
    uint64_t cur_durable = 0;

    if (meta_head_off_ + batch_bytes > usable_seg_bytes) {
        // Allocate a new META segment from the unified pool!
        uint32_t new_seg = kInvalidSeg;
        uint64_t link_lsn = 0;
        {
            WriteGuard lk(mu_);
            new_seg = alloc_meta_seg_locked();
            if (new_seg == kInvalidSeg) {
                drain_quarantine(/*wait_for_readers=*/true);
                new_seg = alloc_meta_seg_locked();
            }
            if (new_seg == kInvalidSeg)
                return false;
            cur_durable = durable_lsn_;
            link_lsn = next_lsn_++;
        }

        // Write LINK_NEXT_SEG(new_seg) at end of current META segment
        link_buf = AlignedBuffer(kBlockAlign, kBlockAlign);
        MetaRecord lrec{};
        lrec.op = static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG);
        lrec.aux0 = new_seg;

        MetaBatchHeader lhdr{};
        lhdr.magic = kMetaBatchMagic;
        lhdr.lsn = link_lsn;
        lhdr.durable_lsn = cur_durable;
        lhdr.record_count = 1;
        lhdr.total_bytes = kBlockAlign;
        lhdr.flags = kBatchFlagNormal;
        lhdr.header_and_body_hash =
            compute_batch_hash(lhdr, &lrec, sizeof(lrec));

        std::memcpy(link_buf.bytes(), &lhdr, sizeof(lhdr));
        std::memcpy(link_buf.bytes() + sizeof(lhdr), &lrec, sizeof(lrec));

        extra_reqs.push_back(
            {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
             kBlockAlign, link_buf.ptr}
        );

        // Switch head to new_seg at offset 0
        meta_chain_.push_back({new_seg, next_lsn_});
        meta_head_off_ = 0;
        cur_seg = new_seg;
    }

    uint64_t batch_lsn = 0;
    {
        WriteGuard lk(mu_);
        cur_durable = durable_lsn_;
        batch_lsn = next_lsn_++;
    }

    if (meta_io_buf_.size < batch_bytes) {
        meta_io_buf_ = AlignedBuffer(batch_bytes, kBlockAlign);
    }
    std::memset(meta_io_buf_.ptr, 0, batch_bytes);

    MetaBatchHeader hdr{};
    hdr.magic = kMetaBatchMagic;
    hdr.lsn = batch_lsn;
    hdr.durable_lsn = cur_durable;
    hdr.record_count = record_count;
    hdr.total_bytes = batch_bytes;
    hdr.flags = flags;
    hdr.header_and_body_hash = compute_batch_hash(hdr, payload, payload_bytes);

    std::memcpy(meta_io_buf_.bytes(), &hdr, sizeof(hdr));
    if (payload_bytes > 0 && payload) {
        std::memcpy(meta_io_buf_.bytes() + sizeof(hdr), payload, payload_bytes);
    }

    extra_reqs.push_back(
        {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
         batch_bytes, meta_io_buf_.ptr}
    );

    if (do_submit_now) {
        if (!dev_->submit_batch(extra_reqs))
            return false;
        extra_reqs.clear();
    }

    meta_head_off_ += batch_bytes;
    out_batch_lsn = batch_lsn;
    return true;
}

bool Store::should_auto_compact() const {
    if (meta_chain_.size() < 3)
        return false;
    // Estimate how many segments live metadata actually needs (dense regions =
    // 2 KiB each)
    uint64_t est_live_bytes = 0;
    {
        ReadGuard lk(mu_);
        for (const auto& [_, obj] : objects_) {
            auto ms = obj.live.stats();
            est_live_bytes += ms.dense_regions * sizeof(CompactDenseRegion);
            est_live_bytes += ms.extent_regions * 256;
            est_live_bytes += obj.history.size() * sizeof(MetaRecord);
        }
    }
    uint64_t target_segs =
        std::max<uint64_t>(2, (est_live_bytes / seg_bytes_) * 2 + 2);
    return meta_chain_.size() > target_segs;
}

bool Store::should_force_compact_quiesce() const {
    if (meta_chain_.size() >= 3)
        return true;
    ReadGuard lk(mu_);
    return free_seg_count_ == 0 && meta_chain_.size() >= 2;
}

bool Store::acquire_sync_flush_lane(bool piggyback, uint64_t want_seq) {
    std::unique_lock<std::mutex> lk(flush_lane_mu_);
    for (;;) {
        if (piggyback && want_seq > 0 &&
            flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
            return false; // Already flushed by another wave (sync or async)
        }
        if (!flush_in_progress_) {
            flush_in_progress_ = true;
            active_flush_q_ = nullptr;
            active_flush_thread_ = std::this_thread::get_id();
            return true;
        }
        if (active_flush_q_ != nullptr &&
            active_flush_thread_ == std::this_thread::get_id()) {
            // Same event-loop thread owns the in-flight async flush: pump its
            // queue instead of blocking on flush_lane_cv_ (which would deadlock
            // the event loop!).
            AsyncIoQueue* q = active_flush_q_;
            lk.unlock();
            q->submit_and_poll(1);
            lk.lock();
            continue;
        }
        flush_lane_cv_.wait(lk, [&] {
            if (piggyback && want_seq > 0 &&
                flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
                return true;
            }
            return !flush_in_progress_;
        });
    }
}

void Store::release_flush_lane(
    bool last_ok, uint64_t done_seq, std::function<void(bool)> leader_cb
) {
    std::vector<std::function<void(bool)>> ready;
    if (leader_cb)
        ready.push_back(std::move(leader_cb));
    AsyncFlushWaiter next_leader{};
    bool start_next = false;

    {
        std::lock_guard<std::mutex> lk(flush_lane_mu_);
        std::vector<AsyncFlushWaiter> still_waiting;
        for (auto& w : async_flush_waiters_) {
            if (!last_ok || w.want_seq <= done_seq) {
                ready.push_back(std::move(w.cb));
            } else {
                still_waiting.push_back(std::move(w));
            }
        }
        async_flush_waiters_.clear();
        if (!still_waiting.empty() && active_flush_q_ != nullptr) {
            next_leader = std::move(still_waiting.front());
            for (size_t i = 1; i < still_waiting.size(); ++i) {
                async_flush_waiters_.push_back(std::move(still_waiting[i]));
            }
            active_flush_q_ = next_leader.q;
            active_flush_thread_ = std::this_thread::get_id();
            start_next = true;
            // Notify sync waiters that might piggyback on the updated
            // flushed_seq_
            flush_lane_cv_.notify_all();
        } else {
            flush_in_progress_ = false;
            active_flush_q_ = nullptr;
            active_flush_thread_ = std::thread::id{};
            flush_lane_cv_.notify_all();
        }
    }

    for (auto& fn : ready) {
        if (fn)
            fn(last_ok);
    }
    if (start_next) {
        start_async_flush_wave(next_leader.q, std::move(next_leader.cb));
    }
}

void Store::collect_staging_data_reqs(
    StagingBuffer& flushing, std::vector<IoRequest>& reqs
) const {
    uint32_t s = 0;
    while (s < flushing.used) {
        uint32_t pba = flushing.slot_to_pba[s];
        if (pba == kInvalidPba) {
            ++s;
            continue;
        }
        uint32_t run = 1;
        while (s + run < flushing.used &&
               flushing.slot_to_pba[s + run] == pba + run) {
            ++run;
        }
        reqs.push_back(
            {IoRequest::Op::WRITE, pba_to_disk_offset(pba), run * cfg_.au_size,
             flushing.buf.bytes() + static_cast<size_t>(s) * cfg_.au_size}
        );
        s += run;
    }
}

bool Store::submit_pending_io(bool do_fsync, uint64_t want_seq) {
    if (do_fsync && want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
        return true;
    }

    if (!acquire_sync_flush_lane(do_fsync, want_seq)) {
        return true; // Piggybacked on a concurrent sync or async flush
    }

    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq};

    ok = submit_pending_io_under_flush_lane(
        do_fsync, done_seq, /*allow_auto_compact=*/true
    );
    return ok;
}

bool Store::submit_pending_io_under_flush_lane(
    bool do_fsync, uint64_t& done_seq, bool allow_auto_compact
) {
    if (!do_fsync && allow_auto_compact && meta_chain_.size() >= 3) {
        do_fsync = true; // Promote to durable flush so quarantine & meta
                         // compaction can reclaim segments
    }

    for (;;) {
        uint8_t flushing_idx = 0;
        bool was_retry = false;
        bool nothing_to_write = false;
        uint64_t prev_lsn_if_empty = 0;
        uint64_t batch_seq = 0;

        {
            WriteGuard lk(mu_);
            batch_seq = staged_seq_.load(std::memory_order_acquire);
            if (retry_flushing_idx_ >= 0) {
                flushing_idx = static_cast<uint8_t>(retry_flushing_idx_);
                was_retry = true;
            } else {
                auto& cur = staging_[active_staging_];
                if (cur.meta.empty() && cur.used == 0 &&
                    cur.obj_metas.empty() &&
                    cur.slot_cursor.load(std::memory_order_acquire) == 0 &&
                    cur.writers_in_flight.load(std::memory_order_acquire) ==
                        0) {
                    nothing_to_write = true;
                    prev_lsn_if_empty = next_lsn_ - 1;
                } else {
                    flushing_idx = active_staging_;
                    active_staging_ ^= 1;
                    active_staging_atomic_.store(
                        active_staging_, std::memory_order_release
                    );
                }
            }
        }

        if (nothing_to_write) {
            if (do_fsync) {
                if (!dev_->flush())
                    return false;
                WriteGuard lk(mu_);
                stats_.flushes_total++;
                durable_lsn_ = prev_lsn_if_empty;
                uint64_t prev_flushed =
                    flushed_seq_.load(std::memory_order_relaxed);
                if (batch_seq > prev_flushed) {
                    flushed_seq_.store(batch_seq, std::memory_order_release);
                }
                done_seq = flushed_seq_.load(std::memory_order_relaxed);
                drain_quarantine();
            }
            return true;
        }

        auto& flushing = staging_[flushing_idx];

        // Wait for any concurrent lock-free staging memcpy/registrations in
        // flushing buffer to finish!
        while (flushing.writers_in_flight.load(std::memory_order_acquire) > 0) {
            std::this_thread::yield();
        }
        // Compute exact contiguous prefix guaranteed to be in `flushing` (only
        // needed when do_fsync is true!)
        if (do_fsync) {
            ReadGuard lk(mu_);
            const auto& other = staging_[active_staging_];
            if (other.min_seq > 0) {
                batch_seq = other.min_seq - 1;
            } else {
                batch_seq = staged_seq_.load(std::memory_order_acquire);
            }
        }

        std::vector<IoRequest> reqs;
        collect_staging_data_reqs(flushing, reqs);

        MetaLogCheckpoint cp = save_meta_log_checkpoint();
        auto fail_and_retain = [&]() -> bool {
            rollback_meta_log_checkpoint(cp);
            // Retain failed staging buffer for the next flush retry so live RAM
            // mappings are never silently orphaned from disk!
            retry_flushing_idx_ = static_cast<int8_t>(flushing_idx);
            return false;
        };

        uint64_t batch_lsn = (next_lsn_ > 1) ? (next_lsn_ - 1) : 0;
        if (!flushing.meta.empty() || !reqs.empty()) {
            const uint32_t max_records =
                max_normal_records_per_batch(seg_bytes_);
            size_t off = 0;
            do {
                const uint32_t count = static_cast<uint32_t>(
                    std::min<size_t>(max_records, flushing.meta.size() - off)
                );
                const MetaRecord* batch_records =
                    count == 0 ? nullptr : flushing.meta.data() + off;
                if (!append_meta_batch_under_flush_mu(
                        kBatchFlagNormal, batch_records,
                        count * static_cast<uint32_t>(sizeof(MetaRecord)),
                        count, reqs, batch_lsn,
                        /*do_submit_now=*/true
                    )) {
                    return fail_and_retain();
                }
                off += count;
            } while (off < flushing.meta.size());
            assign_quarantine_lsn(flushing_idx, batch_lsn);
        }

        // Emit any per-chunk OBJ_META blobs
        for (const auto& om : flushing.obj_metas) {
            std::vector<uint8_t> payload(
                sizeof(ObjMetaHeader) + om.blob.size()
            );
            ObjMetaHeader oh{om.obj_id, static_cast<uint32_t>(om.blob.size())};
            std::memcpy(payload.data(), &oh, sizeof(oh));
            if (!om.blob.empty()) {
                std::memcpy(
                    payload.data() + sizeof(oh), om.blob.data(), om.blob.size()
                );
            }
            std::vector<IoRequest> oreqs;
            if (!append_meta_batch_under_flush_mu(
                    kBatchFlagObjMeta, payload.data(),
                    static_cast<uint32_t>(payload.size()), 1, oreqs, batch_lsn,
                    /*do_submit_now=*/true
                )) {
                return fail_and_retain();
            }
        }

        if (do_fsync) {
            if (!dev_->flush())
                return fail_and_retain();
        }

        bool more_staged_after_retry = false;
        {
            WriteGuard lk(mu_);
            flushing.clear();
            retry_flushing_idx_ = -1;
            stats_.meta_batches++;
            if (do_fsync) {
                stats_.flushes_total++;
                durable_lsn_ = batch_lsn;
                uint64_t prev_flushed =
                    flushed_seq_.load(std::memory_order_relaxed);
                if (batch_seq > prev_flushed) {
                    flushed_seq_.store(batch_seq, std::memory_order_release);
                }
                done_seq = flushed_seq_.load(std::memory_order_relaxed);
                drain_quarantine();
            }
            if (was_retry && !staging_[active_staging_].is_empty()) {
                more_staged_after_retry = true;
            }
        }

        // If we just drained a previously failed buffer and newer writes are
        // waiting in active_staging_, loop once to flush them as well before
        // returning!
        if (more_staged_after_retry) {
            continue;
        }

        // Incremental rolling compaction: compact ONLY 1 oldest META segment if
        // chain grew > 2x live!
        if (do_fsync && allow_auto_compact && should_auto_compact()) {
            if (!compact_oldest_meta_seg_under_flush_mu(
                    /*force_quiesce=*/false
                ))
                return false;
        }

        return true;
    }
}

bool Store::flush() {
    if (!flush_sub_au_cache())
        return false;
    uint64_t want_seq = staged_seq_.load(std::memory_order_acquire);
    return submit_pending_io(/*do_fsync=*/true, want_seq);
}

void Store::flush_async(AsyncIoQueue* q, std::function<void(bool ok)> cb) {
    if (!q) {
        cb(false);
        return;
    }
    if (!flush_sub_au_cache()) {
        cb(false);
        return;
    }
    uint64_t want_seq = staged_seq_.load(std::memory_order_acquire);
    if (want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
        cb(true);
        return;
    }

    bool already_flushed = false;
    {
        std::unique_lock<std::mutex> lk(flush_lane_mu_);
        // Never enqueue onto a different thread's AsyncIoQueue or a sync flush
        // lane; wait until either our seq is flushed, the lane is free, or our
        // own event loop owns it.
        auto same_loop = [&]() {
            return active_flush_q_ != nullptr &&
                   (active_flush_q_->loop_key() == q->loop_key() ||
                    active_flush_thread_ == std::this_thread::get_id());
        };
        flush_lane_cv_.wait(lk, [&] {
            if (want_seq > 0 &&
                flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
                return true;
            }
            return !flush_in_progress_ || same_loop();
        });
        if (want_seq > 0 &&
            flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
            already_flushed = true;
        } else if (flush_in_progress_) {
            // Same event loop owns the lane: non-blocking group-commit
            // piggyback!
            async_flush_waiters_.push_back({want_seq, q, std::move(cb)});
            return;
        } else {
            flush_in_progress_ = true;
            active_flush_q_ = q;
            active_flush_thread_ = std::this_thread::get_id();
        }
    }
    if (already_flushed) {
        cb(true);
        return;
    }

    start_async_flush_wave(q, std::move(cb));
}

bool Store::enqueue_meta_batch_async(
    uint32_t flags, const void* payload, uint32_t payload_bytes,
    uint32_t record_count, std::vector<AlignedBuffer>& owned_bufs,
    std::vector<IoRequest>& reqs, uint64_t& out_batch_lsn
) {
    uint32_t batch_bytes = align_up(
        static_cast<uint32_t>(sizeof(MetaBatchHeader)) + payload_bytes,
        kBlockAlign
    );
    uint32_t usable = seg_bytes_ - kBlockAlign;
    if (batch_bytes > usable)
        return false;

    uint32_t cur_seg = meta_chain_.back().seg_id;
    uint64_t cur_durable = 0;

    if (meta_head_off_ + batch_bytes > usable) {
        uint32_t new_seg = kInvalidSeg;
        uint64_t link_lsn = 0;
        {
            WriteGuard lk(mu_);
            new_seg = alloc_meta_seg_locked();
            if (new_seg == kInvalidSeg) {
                drain_quarantine(/*wait_for_readers=*/true);
                new_seg = alloc_meta_seg_locked();
            }
            if (new_seg == kInvalidSeg)
                return false;
            cur_durable = durable_lsn_;
            link_lsn = next_lsn_++;
        }
        owned_bufs.emplace_back(kBlockAlign, kBlockAlign);
        auto& lbuf = owned_bufs.back();
        MetaRecord lrec{};
        lrec.op = static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG);
        lrec.aux0 = new_seg;
        MetaBatchHeader lhdr{};
        lhdr.magic = kMetaBatchMagic;
        lhdr.lsn = link_lsn;
        lhdr.durable_lsn = cur_durable;
        lhdr.record_count = 1;
        lhdr.total_bytes = kBlockAlign;
        lhdr.flags = kBatchFlagNormal;
        lhdr.header_and_body_hash =
            compute_batch_hash(lhdr, &lrec, sizeof(lrec));
        std::memcpy(lbuf.bytes(), &lhdr, sizeof(lhdr));
        std::memcpy(lbuf.bytes() + sizeof(lhdr), &lrec, sizeof(lrec));
        reqs.push_back(
            {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
             kBlockAlign, lbuf.ptr}
        );
        meta_chain_.push_back({new_seg, link_lsn + 1});
        meta_head_off_ = 0;
        cur_seg = new_seg;
    }

    uint64_t blsn = 0;
    {
        WriteGuard lk(mu_);
        cur_durable = durable_lsn_;
        blsn = next_lsn_++;
    }

    owned_bufs.emplace_back(batch_bytes, kBlockAlign);
    auto& mbuf = owned_bufs.back();
    MetaBatchHeader hdr{};
    hdr.magic = kMetaBatchMagic;
    hdr.lsn = blsn;
    hdr.durable_lsn = cur_durable;
    hdr.record_count = record_count;
    hdr.total_bytes = batch_bytes;
    hdr.flags = flags;
    hdr.header_and_body_hash = compute_batch_hash(hdr, payload, payload_bytes);
    std::memcpy(mbuf.bytes(), &hdr, sizeof(hdr));
    if (payload_bytes > 0 && payload) {
        std::memcpy(mbuf.bytes() + sizeof(hdr), payload, payload_bytes);
    }
    reqs.push_back(
        {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
         batch_bytes, mbuf.ptr}
    );
    meta_head_off_ += batch_bytes;
    out_batch_lsn = blsn;
    return true;
}

void Store::start_async_flush_wave(
    AsyncIoQueue* q, std::function<void(bool)> cb, bool allow_auto_compact,
    bool release_lane
) {
    auto finish = [this, release_lane](
                      bool ok, uint64_t done_seq, std::function<void(bool)> cb
                  ) {
        if (release_lane) {
            release_flush_lane(ok, done_seq, std::move(cb));
        } else {
            cb(ok);
        }
    };

    uint8_t flushing_idx = 0;
    bool was_retry = false;
    bool nothing_to_write = false;
    uint64_t prev_lsn_if_empty = 0;
    uint64_t batch_seq = 0;

    {
        WriteGuard lk(mu_);
        batch_seq = staged_seq_.load(std::memory_order_acquire);
        if (retry_flushing_idx_ >= 0) {
            flushing_idx = static_cast<uint8_t>(retry_flushing_idx_);
            was_retry = true;
        } else {
            auto& cur = staging_[active_staging_];
            if (cur.meta.empty() && cur.used == 0 && cur.obj_metas.empty() &&
                cur.slot_cursor.load(std::memory_order_acquire) == 0 &&
                cur.writers_in_flight.load(std::memory_order_acquire) == 0) {
                nothing_to_write = true;
                prev_lsn_if_empty = next_lsn_ - 1;
            } else {
                flushing_idx = active_staging_;
                active_staging_ ^= 1;
                active_staging_atomic_.store(
                    active_staging_, std::memory_order_release
                );
            }
        }
    }

    if (nothing_to_write) {
        q->fsync([this, prev_lsn_if_empty, batch_seq, finish,
                  cb = std::move(cb)](int err) mutable {
            bool ok = (err == 0);
            uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
            if (ok) {
                WriteGuard lk(mu_);
                stats_.flushes_total++;
                durable_lsn_ = prev_lsn_if_empty;
                uint64_t prev_flushed =
                    flushed_seq_.load(std::memory_order_relaxed);
                if (batch_seq > prev_flushed) {
                    flushed_seq_.store(batch_seq, std::memory_order_release);
                }
                done_seq = flushed_seq_.load(std::memory_order_relaxed);
                drain_quarantine();
            }
            finish(ok, done_seq, std::move(cb));
        });
        return;
    }

    auto& flushing = staging_[flushing_idx];
    while (flushing.writers_in_flight.load(std::memory_order_acquire) > 0) {
        std::this_thread::yield();
    }
    // Compute exact contiguous prefix guaranteed to be in `flushing` (never
    // include ops in new active buffer!)
    {
        ReadGuard lk(mu_);
        const auto& other = staging_[active_staging_];
        if (other.min_seq > 0) {
            batch_seq = other.min_seq - 1;
        } else {
            batch_seq = staged_seq_.load(std::memory_order_acquire);
        }
    }

    struct AsyncFlushCtx {
        Store* store;
        AsyncIoQueue* q;
        uint8_t flushing_idx;
        bool was_retry = false;
        uint64_t batch_seq;
        uint64_t batch_lsn;
        MetaLogCheckpoint cp;
        std::atomic<size_t> remaining{0};
        std::atomic<bool> failed{false};
        std::vector<AlignedBuffer> owned_meta_bufs;
        std::function<void(bool)> leader_cb;
    };

    auto ctx = std::make_shared<AsyncFlushCtx>();
    ctx->store = this;
    ctx->q = q;
    ctx->flushing_idx = flushing_idx;
    ctx->was_retry = was_retry;
    ctx->batch_seq = batch_seq;
    ctx->batch_lsn = (next_lsn_ > 1) ? (next_lsn_ - 1) : 0;
    ctx->cp = save_meta_log_checkpoint();
    ctx->leader_cb = std::move(cb);

    std::vector<IoRequest> reqs;
    collect_staging_data_reqs(flushing, reqs);

    bool prep_ok = true;
    if (!flushing.meta.empty() || !reqs.empty()) {
        const uint32_t max_records = max_normal_records_per_batch(seg_bytes_);
        size_t off = 0;
        do {
            const uint32_t count = static_cast<uint32_t>(
                std::min<size_t>(max_records, flushing.meta.size() - off)
            );
            const MetaRecord* batch_records =
                count == 0 ? nullptr : flushing.meta.data() + off;
            prep_ok = enqueue_meta_batch_async(
                kBatchFlagNormal, batch_records,
                count * static_cast<uint32_t>(sizeof(MetaRecord)), count,
                ctx->owned_meta_bufs, reqs, ctx->batch_lsn
            );
            off += count;
        } while (prep_ok && off < flushing.meta.size());
        if (prep_ok)
            assign_quarantine_lsn(flushing_idx, ctx->batch_lsn);
    }
    for (const auto& om : flushing.obj_metas) {
        if (!prep_ok)
            break;
        std::vector<uint8_t> payload(sizeof(ObjMetaHeader) + om.blob.size());
        ObjMetaHeader oh{om.obj_id, static_cast<uint32_t>(om.blob.size())};
        std::memcpy(payload.data(), &oh, sizeof(oh));
        if (!om.blob.empty())
            std::memcpy(
                payload.data() + sizeof(oh), om.blob.data(), om.blob.size()
            );
        prep_ok = enqueue_meta_batch_async(
            kBatchFlagObjMeta, payload.data(),
            static_cast<uint32_t>(payload.size()), 1, ctx->owned_meta_bufs,
            reqs, ctx->batch_lsn
        );
    }

    if (!prep_ok || reqs.empty()) {
        if (!prep_ok) {
            rollback_meta_log_checkpoint(ctx->cp);
            retry_flushing_idx_ = static_cast<int8_t>(flushing_idx);
        } else {
            WriteGuard lk(mu_);
            flushing.clear();
            retry_flushing_idx_ = -1;
        }
        finish(
            prep_ok, flushed_seq_.load(std::memory_order_acquire),
            std::move(ctx->leader_cb)
        );
        return;
    }

    ctx->remaining.store(reqs.size(), std::memory_order_relaxed);
    for (const auto& r : reqs) {
        q->pwrite(
            r.offset, r.buf, r.length,
            [ctx, allow_auto_compact, release_lane, finish](int err) mutable {
                if (err != 0)
                    ctx->failed.store(true, std::memory_order_relaxed);
                if (ctx->remaining.fetch_sub(1, std::memory_order_acq_rel) ==
                    1) {
                    if (ctx->failed.load(std::memory_order_relaxed)) {
                        ctx->store->rollback_meta_log_checkpoint(ctx->cp);
                        ctx->store->retry_flushing_idx_ =
                            static_cast<int8_t>(ctx->flushing_idx);
                        finish(
                            false,
                            ctx->store->flushed_seq_.load(
                                std::memory_order_acquire
                            ),
                            std::move(ctx->leader_cb)
                        );
                        return;
                    }
                    // All data + meta pwrites done -> issue 1 async FSYNC!
                    ctx->q->fsync([ctx, allow_auto_compact, release_lane,
                                   finish](int ferr) mutable {
                        bool ok = (ferr == 0);
                        uint64_t done_seq = ctx->store->flushed_seq_.load(
                            std::memory_order_acquire
                        );
                        bool more_staged_after_retry = false;
                        if (!ok) {
                            ctx->store->rollback_meta_log_checkpoint(ctx->cp);
                            ctx->store->retry_flushing_idx_ =
                                static_cast<int8_t>(ctx->flushing_idx);
                        } else {
                            WriteGuard lk(ctx->store->mu_);
                            ctx->store->staging_[ctx->flushing_idx].clear();
                            ctx->store->retry_flushing_idx_ = -1;
                            ctx->store->stats_.meta_batches++;
                            ctx->store->stats_.flushes_total++;
                            ctx->store->durable_lsn_ = ctx->batch_lsn;
                            uint64_t prev_flushed =
                                ctx->store->flushed_seq_.load(
                                    std::memory_order_relaxed
                                );
                            if (ctx->batch_seq > prev_flushed) {
                                ctx->store->flushed_seq_.store(
                                    ctx->batch_seq, std::memory_order_release
                                );
                            }
                            done_seq = ctx->store->flushed_seq_.load(
                                std::memory_order_relaxed
                            );
                            ctx->store->drain_quarantine();
                            if (ctx->was_retry &&
                                !ctx->store
                                     ->staging_[ctx->store->active_staging_]
                                     .is_empty()) {
                                more_staged_after_retry = true;
                            }
                        }
                        if (more_staged_after_retry) {
                            ctx->store->start_async_flush_wave(
                                ctx->q, std::move(ctx->leader_cb),
                                allow_auto_compact, release_lane
                            );
                            return;
                        }
                        if (ok && allow_auto_compact &&
                            ctx->store->should_auto_compact()) {
                            ctx->store->compact_oldest_meta_seg_async(
                                ctx->q,
                                [ctx, done_seq, finish](bool cok) mutable {
                                    finish(
                                        cok, done_seq, std::move(ctx->leader_cb)
                                    );
                                }
                            );
                            return;
                        }
                        finish(ok, done_seq, std::move(ctx->leader_cb));
                    });
                }
            }
        );
    }
}

Superblock Store::make_superblock(const MetaSegEntry& tail) {
    Superblock sb{};
    sb.magic = kSuperblockMagic;
    sb.version = kFormatVersion;
    sb.au_size = cfg_.au_size;
    sb.seg_aus = cfg_.seg_aus;
    sb.total_segments = total_segments_;
    sb.total_bytes = cfg_.total_bytes;
    sb.data_offset = data_offset_;
    sb.sb_seqno = sb_seqno_++;
    sb.meta_tail_seg = tail.seg_id;
    sb.meta_tail_lsn = tail.first_lsn;
    sb.checksum = compute_sb_checksum(sb);
    return sb;
}

bool Store::write_superblock(const MetaSegEntry* override_tail) {
    const MetaSegEntry& tail =
        override_tail ? *override_tail : meta_chain_.front();
    Superblock sb = make_superblock(tail);

    AlignedBuffer blk(kBlockAlign, kBlockAlign);
    std::memcpy(blk.ptr, &sb, sizeof(sb));
    uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;
    return dev_->pwrite_exact(slot_off, blk.ptr, kBlockAlign);
}

bool Store::compact_meta_log() {
    (void)acquire_sync_flush_lane(/*piggyback=*/false, 0);
    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq};

    if (!submit_pending_io_under_flush_lane(/*do_fsync=*/true, done_seq,
                                            /*allow_auto_compact=*/false)) {
        return false;
    }

    // Compact all old closed META segments one by one (leaving the active head
    // segment)
    size_t to_compact = (meta_chain_.size() > 1) ? (meta_chain_.size() - 1) : 0;
    for (size_t i = 0; i < to_compact; ++i) {
        bool skipped_dirty = false;
        if (!compact_oldest_meta_seg_under_flush_mu(/*force_quiesce=*/true,
                                                    &skipped_dirty))
            return false;
        if (skipped_dirty)
            break;
    }
    ok = true;
    return true;
}

Store::FilteredMetaSeg
Store::parse_and_filter_meta_seg(const uint8_t* seg_data, uint64_t start_lsn) {
    FilteredMetaSeg out;

    // Parse batches in old_seg (OUTSIDE mu_)
    std::vector<MetaRecord> old_recs;
    std::vector<CompactDenseRegion> old_dense;
    std::vector<uint32_t> old_obj_meta_ids;
    uint32_t pos = 0;
    uint64_t expected_lsn = start_lsn;
    bool closed = false;

    while (pos + kBlockAlign <= seg_bytes_) {
        MetaBatchHeader hdr{};
        std::memcpy(&hdr, seg_data + pos, sizeof(hdr));
        if (hdr.magic != kMetaBatchMagic || hdr.lsn != expected_lsn ||
            hdr.total_bytes < kBlockAlign ||
            (hdr.total_bytes % kBlockAlign) != 0 ||
            pos + hdr.total_bytes > seg_bytes_) {
            out.corrupt = true;
            return out;
        }

        if (hdr.flags == kBatchFlagNormal) {
            size_t pbytes =
                static_cast<size_t>(hdr.record_count) * sizeof(MetaRecord);
            if (sizeof(MetaBatchHeader) + pbytes > hdr.total_bytes) {
                out.corrupt = true;
                return out;
            }
            const auto* recs_ptr = reinterpret_cast<const MetaRecord*>(
                seg_data + pos + sizeof(hdr)
            );
            if (compute_batch_hash(hdr, recs_ptr, pbytes) !=
                hdr.header_and_body_hash) {
                out.corrupt = true;
                return out;
            }
            bool linked = false;
            for (uint32_t i = 0; i < hdr.record_count; ++i) {
                if (static_cast<MetaOp>(recs_ptr[i].op) ==
                    MetaOp::LINK_NEXT_SEG) {
                    if (i != 0 || hdr.record_count != 1) {
                        out.corrupt = true;
                        return out;
                    }
                    linked = true;
                    break;
                }
                old_recs.push_back(recs_ptr[i]);
            }
            if (linked)
                closed = true;
        } else if (hdr.flags == kBatchFlagDenseRegion) {
            size_t pbytes = static_cast<size_t>(hdr.record_count) *
                            sizeof(CompactDenseRegion);
            if (sizeof(MetaBatchHeader) + pbytes > hdr.total_bytes) {
                out.corrupt = true;
                return out;
            }
            const auto* d_ptr = reinterpret_cast<const CompactDenseRegion*>(
                seg_data + pos + sizeof(hdr)
            );
            if (compute_batch_hash(hdr, d_ptr, pbytes) !=
                hdr.header_and_body_hash) {
                out.corrupt = true;
                return out;
            }
            for (uint32_t i = 0; i < hdr.record_count; ++i) {
                old_dense.push_back(d_ptr[i]);
            }
        } else if (hdr.flags == kBatchFlagObjMeta) {
            if (sizeof(MetaBatchHeader) + sizeof(ObjMetaHeader) >
                hdr.total_bytes) {
                out.corrupt = true;
                return out;
            }
            ObjMetaHeader oh{};
            std::memcpy(&oh, seg_data + pos + sizeof(hdr), sizeof(oh));
            size_t pbytes = sizeof(ObjMetaHeader) + oh.blob_len;
            if (sizeof(MetaBatchHeader) + pbytes > hdr.total_bytes) {
                out.corrupt = true;
                return out;
            }
            if (compute_batch_hash(hdr, seg_data + pos + sizeof(hdr), pbytes) !=
                hdr.header_and_body_hash) {
                out.corrupt = true;
                return out;
            }
            old_obj_meta_ids.push_back(oh.obj_id);
        } else {
            out.corrupt = true;
            return out;
        }

        pos += hdr.total_bytes;
        expected_lsn++;
        if (closed)
            break;
    }
    if (!closed) {
        out.corrupt = true;
        return out;
    }

    // Short ReadGuard(mu_): filter ONLY records still alive in RAM!
    std::vector<MetaRecord> keep_recs;
    std::unordered_set<uint64_t> emitted_dense; // (obj_id << 32) | reg_idx
    std::unordered_set<uint32_t> emitted_objs;
    std::unordered_set<uint32_t> emitted_obj_metas;
    std::unordered_set<uint64_t> emitted_snaps; // (obj_id << 32) | snap_gen
    std::unordered_set<uint64_t> emitted_hist;  // (obj_id << 32) | pba
    std::unordered_map<uint64_t, size_t> pending_tx_cursors;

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
                    maybe_emit_dense(obj, reg_idx);
                } else {
                    MetaRecord lr{};
                    lr.op = static_cast<uint8_t>(MetaOp::COMPACT_LIVE);
                    lr.flags = 1;
                    lr.len_aus = 1;
                    lr.obj_id = obj.id;
                    lr.lba_au = lba;
                    lr.pba_au = pba;
                    lr.aux0 = cur.birth_gen;
                    keep_recs.push_back(lr);
                }
                return;
            }
            uint16_t hb = 0, hd = 0;
            if (obj.history.find_pba(lba, pba, hb, hd)) {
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

        for (const auto& dr : old_dense) {
            auto oit = objects_.find(dr.obj_id);
            if (oit == objects_.end())
                continue;
            uint32_t base_lba = dr.reg_idx * kRegionAus;
            if (oit->second.live.is_dense_region(dr.reg_idx)) {
                maybe_emit_dense(oit->second, dr.reg_idx);
                for (uint32_t i = 0; i < kRegionAus; ++i) {
                    if (dr.pba[i] == kInvalidPba)
                        continue;
                    uint32_t lba = base_lba + i;
                    uint16_t hb = 0, hd = 0;
                    if (oit->second.history.find_pba(lba, dr.pba[i], hb, hd)) {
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

        for (const auto& rec : old_recs) {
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
                        }
                    }
                }
                break;
            }
            case MetaOp::PUT:
            case MetaOp::COMPACT_LIVE: {
                auto oit = objects_.find(rec.obj_id);
                if (oit == objects_.end())
                    break;
                const auto& obj = oit->second;
                for (uint16_t i = 0; i < rec.len_aus; ++i) {
                    check_pba_in_live_or_hist(
                        obj, rec.lba_au + i, rec.pba_au + i
                    );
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
            case MetaOp::PREPARE: {
                uint64_t tx_id = rec.aux0;
                auto tit = pending_txs_.find(tx_id);
                if (tit != pending_txs_.end()) {
                    const auto& extents = tit->second;
                    size_t& cursor = pending_tx_cursors[tx_id];
                    while (cursor < extents.size()) {
                        const auto& e = extents[cursor];
                        if (e.obj_id == rec.obj_id && e.lba_au == rec.lba_au &&
                            e.pba_au == rec.pba_au &&
                            e.len_aus == rec.len_aus) {
                            break;
                        }
                        ++cursor;
                    }
                    if (cursor < extents.size()) {
                        MetaRecord pr = rec;
                        pr.flags = 1;
                        pr.data_hash = extents[cursor].data_hash;
                        keep_recs.push_back(pr);
                        ++cursor;
                    }
                } else {
                    auto oit = objects_.find(rec.obj_id);
                    if (oit != objects_.end()) {
                        for (uint16_t i = 0; i < rec.len_aus; ++i) {
                            check_pba_in_live_or_hist(
                                oit->second, rec.lba_au + i, rec.pba_au + i
                            );
                        }
                    }
                }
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

        for (uint32_t oid : old_obj_meta_ids) {
            auto oit = objects_.find(oid);
            if (oit != objects_.end() && !oit->second.meta_blob.empty() &&
                emitted_obj_metas.insert(oid).second) {
                out.keep_obj_metas.push_back({oid, oit->second.meta_blob});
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

bool Store::compact_oldest_meta_seg_under_flush_mu(
    bool force_quiesce, bool* out_skipped_dirty
) {
    if (out_skipped_dirty)
        *out_skipped_dirty = false;
    if (meta_chain_.size() < 2)
        return true;

    // Fast pre-check BEFORE reading the full META segment from disk:
    // if active staging is dirty and we are not at the urgent threshold, skip
    // with zero disk I/O!
    bool dirty_now = false;
    {
        ReadGuard lk(mu_);
        dirty_now = !staging_[active_staging_].is_empty();
    }
    bool need_quiesce = force_quiesce || should_force_compact_quiesce();
    if (dirty_now && !need_quiesce) {
        if (out_skipped_dirty)
            *out_skipped_dirty = true;
        return true;
    }

    uint32_t old_seg = meta_chain_[0].seg_id;
    uint64_t start_lsn = meta_chain_[0].first_lsn;
    MetaSegEntry next_entry = meta_chain_[1];

    // 1. Read ONLY the single oldest META segment from disk (OUTSIDE mu_ and
    // BEFORE quiescing writers!)
    AlignedBuffer seg_buf(seg_bytes_, kBlockAlign);
    if (!dev_->pread_exact(
            seg_to_disk_offset(old_seg), seg_buf.ptr, seg_bytes_
        ))
        return false;

    // 2-3. Parse & filter live records (if urgent and dirty, briefly quiesce
    // writers & drain staging)
    FilteredMetaSeg f = parse_and_filter_meta_seg(seg_buf.bytes(), start_lsn);
    if (f.corrupt)
        return false;
    if (f.skipped_dirty) {
        if (!need_quiesce) {
            if (out_skipped_dirty)
                *out_skipped_dirty = true;
            return true;
        }
        struct QuiesceGuard {
            Store* s;
            explicit QuiesceGuard(Store* st) : s(st) {
                s->compact_quiesce_.store(true, std::memory_order_release);
            }
            ~QuiesceGuard() {
                {
                    std::lock_guard<std::mutex> qlk(s->quiesce_mu_);
                    s->compact_quiesce_.store(false, std::memory_order_release);
                }
                s->quiesce_cv_.notify_all();
            }
        } qg{this};

        uint64_t dummy_seq = flushed_seq_.load(std::memory_order_acquire);
        if (!submit_pending_io_under_flush_lane(/*do_fsync=*/true, dummy_seq,
                                                /*allow_auto_compact=*/false)) {
            return false;
        }
        f = parse_and_filter_meta_seg(seg_buf.bytes(), start_lsn);
        if (f.corrupt)
            return false;
        if (f.skipped_dirty) {
            if (out_skipped_dirty)
                *out_skipped_dirty = true;
            return true;
        }
    }

    // 4. Append surviving records + dense regions to head of META chain
    // (OUTSIDE mu_!)
    MetaLogCheckpoint cp = save_meta_log_checkpoint();
    uint64_t last_lsn = durable_lsn_;
    const uint32_t max_normal_per_batch =
        max_normal_records_per_batch(seg_bytes_);
    const uint32_t max_dense_per_batch =
        (std::min<uint32_t>(256 * 1024, seg_bytes_ - 2 * kBlockAlign) -
         static_cast<uint32_t>(sizeof(MetaBatchHeader))) /
        static_cast<uint32_t>(sizeof(CompactDenseRegion));

    std::vector<IoRequest> reqs;
    for (size_t off = 0; off < f.coalesced_recs.size();
         off += max_normal_per_batch) {
        uint32_t cnt = static_cast<uint32_t>(std::min<size_t>(
            max_normal_per_batch, f.coalesced_recs.size() - off
        ));
        if (!append_meta_batch_under_flush_mu(
                kBatchFlagNormal, f.coalesced_recs.data() + off,
                cnt * static_cast<uint32_t>(sizeof(MetaRecord)), cnt, reqs,
                last_lsn, /*do_submit_now=*/true
            )) {
            rollback_meta_log_checkpoint(cp);
            return false;
        }
    }
    for (size_t off = 0; off < f.keep_dense.size();
         off += max_dense_per_batch) {
        uint32_t cnt = static_cast<uint32_t>(
            std::min<size_t>(max_dense_per_batch, f.keep_dense.size() - off)
        );
        if (!append_meta_batch_under_flush_mu(
                kBatchFlagDenseRegion, f.keep_dense.data() + off,
                cnt * static_cast<uint32_t>(sizeof(CompactDenseRegion)), cnt,
                reqs, last_lsn, /*do_submit_now=*/true
            )) {
            rollback_meta_log_checkpoint(cp);
            return false;
        }
    }
    for (const auto& om : f.keep_obj_metas) {
        std::vector<uint8_t> payload(sizeof(ObjMetaHeader) + om.blob.size());
        ObjMetaHeader oh{om.obj_id, static_cast<uint32_t>(om.blob.size())};
        std::memcpy(payload.data(), &oh, sizeof(oh));
        std::memcpy(
            payload.data() + sizeof(oh), om.blob.data(), om.blob.size()
        );
        if (!append_meta_batch_under_flush_mu(
                kBatchFlagObjMeta, payload.data(),
                static_cast<uint32_t>(payload.size()), 1, reqs, last_lsn,
                /*do_submit_now=*/true
            )) {
            rollback_meta_log_checkpoint(cp);
            return false;
        }
    }

    if (!f.coalesced_recs.empty() || !f.keep_dense.empty() ||
        !f.keep_obj_metas.empty()) {
        if (!dev_->flush()) {
            rollback_meta_log_checkpoint(cp);
            return false;
        }
    }

    // 5. Persist Superblock pointing to next_entry + FSYNC before popping
    // old_seg!
    if (!write_superblock(&next_entry))
        return false;
    if (!dev_->flush())
        return false;
    meta_chain_.pop_front();
    assert(
        !meta_chain_.empty() && meta_chain_.front().seg_id == next_entry.seg_id
    );

    // 6. Free old_seg back to the unified FREE segment pool!
    {
        WriteGuard lk(mu_);
        if (last_lsn > durable_lsn_)
            durable_lsn_ = last_lsn;
        free_meta_seg_locked(old_seg);
        stats_.meta_compactions++;
        stats_.dense_compactions += f.keep_dense.size();
    }
    return true;
}

Store::AsyncQuiesceGuard::~AsyncQuiesceGuard() {
    {
        std::lock_guard<std::mutex> lk(store->quiesce_mu_);
        store->compact_quiesce_.store(false, std::memory_order_release);
    }
    store->quiesce_cv_.notify_all();
}

void Store::compact_oldest_meta_seg_async(
    AsyncIoQueue* q, std::function<void(bool)> done_cb,
    std::shared_ptr<AsyncQuiesceGuard> quiesce_guard
) {
    if (quiesce_guard) {
        done_cb = [quiesce_guard, cb = std::move(done_cb)](bool ok) mutable {
            cb(ok);
        };
    }
    if (meta_chain_.size() < 2) {
        done_cb(true);
        return;
    }
    // Fast pre-check BEFORE issuing a full META segment pread!
    bool dirty_now = false;
    {
        ReadGuard lk(mu_);
        dirty_now = !staging_[active_staging_].is_empty();
    }
    if (dirty_now) {
        if (!should_force_compact_quiesce()) {
            done_cb(true);
            return;
        }
        if (!quiesce_guard) {
            compact_quiesce_.store(true, std::memory_order_release);
            quiesce_guard = std::make_shared<AsyncQuiesceGuard>(this);
            done_cb = [quiesce_guard,
                       cb = std::move(done_cb)](bool ok) mutable { cb(ok); };
        }
        start_async_flush_wave(
            q,
            [this, q, quiesce_guard, cb = std::move(done_cb)](bool ok) mutable {
                if (!ok) {
                    cb(false);
                    return;
                }
                compact_oldest_meta_seg_async(
                    q, std::move(cb), std::move(quiesce_guard)
                );
            },
            /*allow_auto_compact=*/false, /*release_lane=*/false
        );
        return;
    }

    struct AsyncCompactCtx {
        Store* store;
        AsyncIoQueue* q;
        uint32_t old_seg;
        uint64_t start_lsn;
        MetaSegEntry next_entry;
        MetaLogCheckpoint cp;
        AlignedBuffer seg_buf;
        std::vector<AlignedBuffer> owned_bufs;
        AlignedBuffer sb_buf;
        uint64_t last_lsn = 0;
        size_t dense_cnt = 0;
        std::atomic<size_t> remaining{0};
        std::atomic<bool> failed{false};
        std::function<void(bool)> cb;

        AsyncCompactCtx(
            Store* s, AsyncIoQueue* qq, uint32_t oseg, uint64_t slsn,
            MetaSegEntry ne, uint32_t sbytes, std::function<void(bool)> c
        ) :
            store(s),
            q(qq),
            old_seg(oseg),
            start_lsn(slsn),
            next_entry(ne),
            cp(s->save_meta_log_checkpoint()),
            seg_buf(sbytes, kBlockAlign),
            sb_buf(kBlockAlign, kBlockAlign),
            last_lsn(s->durable_lsn_),
            cb(std::move(c)) {}
    };

    auto ctx = std::make_shared<AsyncCompactCtx>(
        this, q, meta_chain_[0].seg_id, meta_chain_[0].first_lsn,
        meta_chain_[1], seg_bytes_, std::move(done_cb)
    );

    auto write_sb_and_finish = [ctx]() {
        auto* s = ctx->store;
        Superblock sb = s->make_superblock(ctx->next_entry);

        std::memcpy(ctx->sb_buf.ptr, &sb, sizeof(sb));
        uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;

        ctx->q->pwrite(
            slot_off, ctx->sb_buf.ptr, kBlockAlign, [ctx](int err) mutable {
                if (err != 0) {
                    ctx->cb(false);
                    return;
                }
                ctx->q->fsync([ctx](int ferr) mutable {
                    if (ferr != 0) {
                        ctx->cb(false);
                        return;
                    }
                    ctx->store->meta_chain_.pop_front();
                    assert(
                        !ctx->store->meta_chain_.empty() &&
                        ctx->store->meta_chain_.front().seg_id ==
                            ctx->next_entry.seg_id
                    );
                    {
                        WriteGuard lk(ctx->store->mu_);
                        if (ctx->last_lsn > ctx->store->durable_lsn_) {
                            ctx->store->durable_lsn_ = ctx->last_lsn;
                        }
                        ctx->store->free_meta_seg_locked(ctx->old_seg);
                        ctx->store->stats_.meta_compactions++;
                        ctx->store->stats_.dense_compactions += ctx->dense_cnt;
                    }
                    ctx->cb(true);
                });
            }
        );
    };

    // Step 1: non-blocking read of the single oldest META segment
    q->pread(
        seg_to_disk_offset(ctx->old_seg), ctx->seg_buf.ptr, seg_bytes_,
        [ctx, write_sb_and_finish, quiesce_guard](int rerr) mutable {
            if (rerr != 0) {
                ctx->cb(false);
                return;
            }
            auto* s = ctx->store;
            auto f = s->parse_and_filter_meta_seg(
                ctx->seg_buf.bytes(), ctx->start_lsn
            );
            if (f.corrupt) {
                ctx->cb(false);
                return;
            }
            if (f.skipped_dirty) {
                if (!s->should_force_compact_quiesce()) {
                    ctx->cb(true);
                    return;
                }
                if (!quiesce_guard) {
                    s->compact_quiesce_.store(true, std::memory_order_release);
                    quiesce_guard = std::make_shared<AsyncQuiesceGuard>(s);
                }
                s->compact_oldest_meta_seg_async(
                    ctx->q, std::move(ctx->cb), std::move(quiesce_guard)
                );
                return;
            }
            ctx->dense_cnt = f.keep_dense.size();
            ctx->cp = s->save_meta_log_checkpoint();

            const uint32_t max_normal_per_batch =
                max_normal_records_per_batch(s->seg_bytes_);
            const uint32_t max_dense_per_batch =
                (std::min<uint32_t>(
                     256 * 1024, s->seg_bytes_ - 2 * kBlockAlign
                 ) -
                 static_cast<uint32_t>(sizeof(MetaBatchHeader))) /
                static_cast<uint32_t>(sizeof(CompactDenseRegion));

            std::vector<IoRequest> reqs;
            bool prep_ok = true;
            for (size_t off = 0; off < f.coalesced_recs.size() && prep_ok;
                 off += max_normal_per_batch) {
                uint32_t cnt = static_cast<uint32_t>(std::min<size_t>(
                    max_normal_per_batch, f.coalesced_recs.size() - off
                ));
                prep_ok = s->enqueue_meta_batch_async(
                    kBatchFlagNormal, f.coalesced_recs.data() + off,
                    cnt * static_cast<uint32_t>(sizeof(MetaRecord)), cnt,
                    ctx->owned_bufs, reqs, ctx->last_lsn
                );
            }
            for (size_t off = 0; off < f.keep_dense.size() && prep_ok;
                 off += max_dense_per_batch) {
                uint32_t cnt = static_cast<uint32_t>(std::min<size_t>(
                    max_dense_per_batch, f.keep_dense.size() - off
                ));
                prep_ok = s->enqueue_meta_batch_async(
                    kBatchFlagDenseRegion, f.keep_dense.data() + off,
                    cnt * static_cast<uint32_t>(sizeof(CompactDenseRegion)),
                    cnt, ctx->owned_bufs, reqs, ctx->last_lsn
                );
            }
            for (const auto& om : f.keep_obj_metas) {
                if (!prep_ok)
                    break;
                std::vector<uint8_t> payload(
                    sizeof(ObjMetaHeader) + om.blob.size()
                );
                ObjMetaHeader oh{
                    om.obj_id, static_cast<uint32_t>(om.blob.size())
                };
                std::memcpy(payload.data(), &oh, sizeof(oh));
                if (!om.blob.empty())
                    std::memcpy(
                        payload.data() + sizeof(oh), om.blob.data(),
                        om.blob.size()
                    );
                prep_ok = s->enqueue_meta_batch_async(
                    kBatchFlagObjMeta, payload.data(),
                    static_cast<uint32_t>(payload.size()), 1, ctx->owned_bufs,
                    reqs, ctx->last_lsn
                );
            }

            if (!prep_ok) {
                s->rollback_meta_log_checkpoint(ctx->cp);
                ctx->cb(false);
                return;
            }
            if (reqs.empty()) {
                write_sb_and_finish();
                return;
            }

            ctx->remaining.store(reqs.size(), std::memory_order_relaxed);
            for (const auto& r : reqs) {
                ctx->q->pwrite(
                    r.offset, r.buf, r.length,
                    [ctx, write_sb_and_finish](int werr) mutable {
                        if (werr != 0)
                            ctx->failed.store(true, std::memory_order_relaxed);
                        if (ctx->remaining.fetch_sub(
                                1, std::memory_order_acq_rel
                            ) == 1) {
                            if (ctx->failed.load(std::memory_order_relaxed)) {
                                ctx->store->rollback_meta_log_checkpoint(
                                    ctx->cp
                                );
                                ctx->cb(false);
                                return;
                            }
                            ctx->q->fsync([ctx, write_sb_and_finish](
                                              int ferr
                                          ) mutable {
                                if (ferr != 0) {
                                    ctx->store->rollback_meta_log_checkpoint(
                                        ctx->cp
                                    );
                                    ctx->cb(false);
                                    return;
                                }
                                write_sb_and_finish();
                            });
                        }
                    }
                );
            }
        }
    );
}

bool Store::verify_batch_data_hashes(const std::vector<MetaRecord>& recs) {
    for (const auto& rec : recs) {
        auto op = static_cast<MetaOp>(rec.op);
        if (op == MetaOp::PUT || (op == MetaOp::PREPARE && rec.flags == 0)) {
            size_t nbytes = static_cast<size_t>(rec.len_aus) * cfg_.au_size;
            AlignedBuffer tmp(nbytes, kBlockAlign);
            if (!dev_->pread_exact(
                    pba_to_disk_offset(rec.pba_au), tmp.ptr, nbytes
                ))
                return false;
            uint64_t actual = XXH3_64bits(tmp.ptr, nbytes);
            if (actual != rec.data_hash)
                return false;
        }
    }
    return true;
}

void Store::apply_replay_record(
    const MetaRecord& rec,
    std::unordered_map<uint32_t, std::vector<uint8_t>>& deferred_obj_metas
) {
    auto ensure_obj = [&](uint32_t obj_id,
                          uint32_t min_size_aus) -> ObjectState& {
        auto it = objects_.find(obj_id);
        if (it == objects_.end()) {
            ObjectState obj;
            obj.id = obj_id;
            obj.cur_gen = 0;
            obj.live.resize_aus(min_size_aus);
            auto dit = deferred_obj_metas.find(obj_id);
            if (dit != deferred_obj_metas.end()) {
                obj.meta_blob = std::move(dit->second);
                deferred_obj_metas.erase(dit);
            }
            it = objects_.emplace(obj_id, std::move(obj)).first;
        } else if (min_size_aus > it->second.live.size_aus()) {
            it->second.live.resize_aus(min_size_aus);
        }
        return it->second;
    };

    auto op = static_cast<MetaOp>(rec.op);
    switch (op) {
    case MetaOp::OBJ_CREATE: {
        auto& obj = ensure_obj(rec.obj_id, static_cast<uint32_t>(rec.aux1));
        if (rec.aux0 > obj.cur_gen)
            obj.cur_gen = static_cast<uint16_t>(rec.aux0);
        break;
    }
    case MetaOp::OBJ_DELETE: {
        objects_.erase(rec.obj_id);
        deferred_obj_metas.erase(rec.obj_id);
        for (auto tx_it = pending_txs_.begin(); tx_it != pending_txs_.end();) {
            auto& extents = tx_it->second;
            extents.erase(
                std::remove_if(
                    extents.begin(), extents.end(),
                    [&](const PendingTxExtent& ext) {
                        return ext.obj_id == rec.obj_id;
                    }
                ),
                extents.end()
            );
            if (extents.empty()) {
                tx_it = pending_txs_.erase(tx_it);
            } else {
                ++tx_it;
            }
        }
        break;
    }
    case MetaOp::PUT: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + rec.len_aus);
        apply_live_overwrite(
            obj, rec.lba_au, rec.len_aus, rec.pba_au,
            static_cast<uint16_t>(rec.aux0), false, 0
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
    case MetaOp::PREPARE: {
        pending_txs_[rec.aux0].push_back(
            {rec.obj_id, rec.lba_au, rec.pba_au, rec.len_aus, rec.data_hash}
        );
        break;
    }
    case MetaOp::COMMIT: {
        auto it = pending_txs_.find(rec.aux0);
        if (it != pending_txs_.end()) {
            for (const auto& ext : it->second) {
                auto& obj = ensure_obj(ext.obj_id, ext.lba_au + ext.len_aus);
                apply_live_overwrite(
                    obj, ext.lba_au, ext.len_aus, ext.pba_au, obj.cur_gen,
                    false, 0
                );
            }
            pending_txs_.erase(it);
        }
        break;
    }
    case MetaOp::ABORT: {
        pending_txs_.erase(rec.aux0);
        break;
    }
    case MetaOp::SNAP_CREATE: {
        auto& obj = ensure_obj(rec.obj_id, 1);
        uint16_t sg = static_cast<uint16_t>(rec.aux0);
        if (std::find(obj.alive_snaps.begin(), obj.alive_snaps.end(), sg) ==
            obj.alive_snaps.end()) {
            obj.alive_snaps.push_back(sg);
            std::sort(obj.alive_snaps.begin(), obj.alive_snaps.end());
        }
        if (obj.cur_gen <= sg) {
            obj.cur_gen = static_cast<uint16_t>(sg + 1);
        }
        break;
    }
    case MetaOp::SNAP_DELETE: {
        auto it = objects_.find(rec.obj_id);
        if (it != objects_.end()) {
            auto& obj = it->second;
            uint16_t sg = static_cast<uint16_t>(rec.aux0);
            auto sit =
                std::find(obj.alive_snaps.begin(), obj.alive_snaps.end(), sg);
            if (sit != obj.alive_snaps.end()) {
                int32_t g_prev = (sit == obj.alive_snaps.begin())
                                     ? -1
                                     : static_cast<int32_t>(*(sit - 1));
                obj.alive_snaps.erase(sit);
                auto dit = obj.deadlists.find(sg);
                if (dit != obj.deadlists.end()) {
                    for (const auto& e : dit->second) {
                        if (g_prev < 0 ||
                            static_cast<int32_t>(e.birth_gen) > g_prev) {
                            obj.history.erase(
                                e.lba_au, e.pba_au, e.birth_gen, e.death_gen
                            );
                        } else {
                            obj.deadlists[static_cast<uint16_t>(g_prev)]
                                .push_back(e);
                        }
                    }
                    obj.deadlists.erase(dit);
                }
            }
        }
        break;
    }
    case MetaOp::COMPACT_LIVE: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + rec.len_aus);
        obj.live.set_range(
            rec.lba_au, rec.len_aus, rec.pba_au,
            static_cast<uint16_t>(rec.aux0), nullptr
        );
        break;
    }
    case MetaOp::COMPACT_HIST: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + 1);
        uint16_t bgen = static_cast<uint16_t>(rec.aux0);
        uint16_t dgen = static_cast<uint16_t>(rec.aux1);
        obj.history.insert(rec.lba_au, rec.pba_au, bgen, dgen, /*dedup=*/true);
        break;
    }
    case MetaOp::LINK_NEXT_SEG:
    case MetaOp::OBJ_META:
        break;
    }
}

bool Store::replay_meta_log(const Superblock& sb) {
    if (sb.meta_tail_seg >= total_segments_)
        return false;

    struct ParsedBatch {
        uint64_t lsn;
        uint64_t durable_lsn;
        uint32_t seg_id;
        uint32_t next_off;
        uint32_t flags;
        uint32_t linked_next_seg = kInvalidSeg;
        std::vector<MetaRecord> recs;
        std::vector<CompactDenseRegion> dense;
        PendingObjMeta obj_meta;
    };
    std::vector<ParsedBatch> batches;
    meta_chain_.clear();

    // Streaming read: 1 META segment at a time (e.g. 4 MiB buffer, never
    // allocates full log!)
    AlignedBuffer seg_buf(seg_bytes_, kBlockAlign);
    uint32_t cur_seg = sb.meta_tail_seg;
    uint64_t expected_lsn = sb.meta_tail_lsn;
    uint64_t first_gap_lsn = UINT64_MAX;
    std::unordered_set<uint32_t> visited_segs;

    while (cur_seg < total_segments_ && visited_segs.insert(cur_seg).second) {
        meta_chain_.push_back({cur_seg, expected_lsn});
        if (!dev_->pread_exact(
                seg_to_disk_offset(cur_seg), seg_buf.ptr, seg_bytes_
            ))
            return false;

        uint32_t pos = 0;
        uint32_t next_seg = kInvalidSeg;

        auto find_valid_next_lsn_after = [&](uint32_t from_pos,
                                             uint64_t next_lsn_target,
                                             uint32_t& found_pos) -> bool {
            for (uint32_t scan = from_pos; scan + kBlockAlign <= seg_bytes_;
                 scan += kBlockAlign) {
                MetaBatchHeader nhdr{};
                std::memcpy(&nhdr, seg_buf.bytes() + scan, sizeof(nhdr));
                if (nhdr.magic != kMetaBatchMagic ||
                    nhdr.lsn != next_lsn_target)
                    continue;
                if (nhdr.total_bytes < kBlockAlign ||
                    (nhdr.total_bytes % kBlockAlign) != 0)
                    continue;
                if (scan + nhdr.total_bytes > seg_bytes_)
                    continue;

                size_t pbytes = 0;
                if (nhdr.flags == kBatchFlagNormal) {
                    pbytes = static_cast<size_t>(nhdr.record_count) *
                             sizeof(MetaRecord);
                } else if (nhdr.flags == kBatchFlagDenseRegion) {
                    pbytes = static_cast<size_t>(nhdr.record_count) *
                             sizeof(CompactDenseRegion);
                } else if (nhdr.flags == kBatchFlagObjMeta) {
                    if (sizeof(MetaBatchHeader) + sizeof(ObjMetaHeader) >
                        nhdr.total_bytes)
                        continue;
                    ObjMetaHeader oh{};
                    std::memcpy(
                        &oh, seg_buf.bytes() + scan + sizeof(nhdr), sizeof(oh)
                    );
                    pbytes = sizeof(ObjMetaHeader) + oh.blob_len;
                } else {
                    continue;
                }
                if (sizeof(MetaBatchHeader) + pbytes > nhdr.total_bytes)
                    continue;
                if (compute_batch_hash(
                        nhdr, seg_buf.bytes() + scan + sizeof(nhdr), pbytes
                    ) == nhdr.header_and_body_hash) {
                    found_pos = scan;
                    return true;
                }
            }
            return false;
        };

        while (pos + kBlockAlign <= seg_bytes_) {
            MetaBatchHeader hdr{};
            std::memcpy(&hdr, seg_buf.bytes() + pos, sizeof(hdr));
            if (hdr.magic != kMetaBatchMagic || hdr.lsn != expected_lsn ||
                hdr.total_bytes < kBlockAlign ||
                (hdr.total_bytes % kBlockAlign) != 0 ||
                pos + hdr.total_bytes > seg_bytes_) {
                if (cur_seg == sb.meta_tail_seg && pos == 0 &&
                    sb.meta_tail_lsn > 1) {
                    return false; // Tail segment's first batch was fsynced
                                  // before SB update -> corrupt!
                }
                uint32_t next_pos = 0;
                if (find_valid_next_lsn_after(
                        pos + kBlockAlign, expected_lsn + 1, next_pos
                    )) {
                    first_gap_lsn = std::min(first_gap_lsn, expected_lsn);
                    expected_lsn++;
                    pos = next_pos;
                    continue;
                }
                break;
            }

            ParsedBatch pb;
            pb.lsn = hdr.lsn;
            pb.durable_lsn = hdr.durable_lsn;
            pb.seg_id = cur_seg;
            pb.next_off = pos + hdr.total_bytes;
            pb.flags = hdr.flags;

            bool hash_ok = false;
            if (hdr.flags == kBatchFlagNormal) {
                size_t pbytes =
                    static_cast<size_t>(hdr.record_count) * sizeof(MetaRecord);
                if (sizeof(MetaBatchHeader) + pbytes <= hdr.total_bytes) {
                    const auto* recs_ptr = reinterpret_cast<const MetaRecord*>(
                        seg_buf.bytes() + pos + sizeof(hdr)
                    );
                    hash_ok =
                        (compute_batch_hash(hdr, recs_ptr, pbytes) ==
                         hdr.header_and_body_hash);
                    if (hash_ok && hdr.record_count > 0) {
                        pb.recs.assign(recs_ptr, recs_ptr + hdr.record_count);
                        if (static_cast<MetaOp>(pb.recs[0].op) ==
                            MetaOp::LINK_NEXT_SEG) {
                            next_seg = static_cast<uint32_t>(pb.recs[0].aux0);
                            pb.linked_next_seg = next_seg;
                        }
                    }
                }
            } else if (hdr.flags == kBatchFlagDenseRegion) {
                size_t pbytes = static_cast<size_t>(hdr.record_count) *
                                sizeof(CompactDenseRegion);
                if (sizeof(MetaBatchHeader) + pbytes <= hdr.total_bytes) {
                    const auto* d_ptr =
                        reinterpret_cast<const CompactDenseRegion*>(
                            seg_buf.bytes() + pos + sizeof(hdr)
                        );
                    hash_ok =
                        (compute_batch_hash(hdr, d_ptr, pbytes) ==
                         hdr.header_and_body_hash);
                    if (hash_ok && hdr.record_count > 0) {
                        pb.dense.assign(d_ptr, d_ptr + hdr.record_count);
                    }
                }
            } else if (hdr.flags == kBatchFlagObjMeta) {
                if (sizeof(MetaBatchHeader) + sizeof(ObjMetaHeader) <=
                    hdr.total_bytes) {
                    ObjMetaHeader oh{};
                    std::memcpy(
                        &oh, seg_buf.bytes() + pos + sizeof(hdr), sizeof(oh)
                    );
                    size_t pbytes = sizeof(ObjMetaHeader) + oh.blob_len;
                    if (sizeof(MetaBatchHeader) + pbytes <= hdr.total_bytes) {
                        hash_ok =
                            (compute_batch_hash(
                                 hdr, seg_buf.bytes() + pos + sizeof(hdr),
                                 pbytes
                             ) == hdr.header_and_body_hash);
                        if (hash_ok) {
                            pb.obj_meta.obj_id = oh.obj_id;
                            const uint8_t* bptr = seg_buf.bytes() + pos +
                                                  sizeof(hdr) + sizeof(oh);
                            pb.obj_meta.blob.assign(bptr, bptr + oh.blob_len);
                        }
                    }
                }
            }

            if (!hash_ok) {
                if (cur_seg == sb.meta_tail_seg && pos == 0 &&
                    sb.meta_tail_lsn > 1) {
                    return false;
                }
                uint32_t next_pos = 0;
                if (find_valid_next_lsn_after(
                        pos + kBlockAlign, expected_lsn + 1, next_pos
                    )) {
                    first_gap_lsn = std::min(first_gap_lsn, expected_lsn);
                    expected_lsn++;
                    pos = next_pos;
                    continue;
                }
                break;
            }

            batches.push_back(std::move(pb));
            pos += hdr.total_bytes;
            expected_lsn++;
            if (next_seg != kInvalidSeg)
                break;
        }

        if (next_seg == kInvalidSeg)
            break;
        cur_seg = next_seg;
    }

    uint64_t proven_durable = 0;
    for (const auto& b : batches) {
        if (b.durable_lsn > proven_durable)
            proven_durable = b.durable_lsn;
    }
    if (first_gap_lsn <= proven_durable)
        return false;

    uint32_t final_seg = sb.meta_tail_seg;
    uint32_t final_off = 0;
    uint64_t final_lsn = sb.meta_tail_lsn;

    std::unordered_map<uint32_t, std::vector<uint8_t>> deferred_obj_metas;

    for (const auto& b : batches) {
        if (b.lsn >= first_gap_lsn)
            break;
        if (b.lsn > proven_durable && b.flags == kBatchFlagNormal) {
            if (!verify_batch_data_hashes(b.recs)) {
                break;
            }
        }
        if (b.flags == kBatchFlagNormal) {
            for (const auto& rec : b.recs) {
                apply_replay_record(rec, deferred_obj_metas);
            }
        } else if (b.flags == kBatchFlagDenseRegion) {
            for (const auto& dr : b.dense) {
                auto it = objects_.find(dr.obj_id);
                if (it == objects_.end()) {
                    ObjectState obj;
                    obj.id = dr.obj_id;
                    auto dit = deferred_obj_metas.find(dr.obj_id);
                    if (dit != deferred_obj_metas.end()) {
                        obj.meta_blob = std::move(dit->second);
                        deferred_obj_metas.erase(dit);
                    }
                    it = objects_.emplace(dr.obj_id, std::move(obj)).first;
                }
                it->second.live.import_dense_region(dr);
            }
        } else if (b.flags == kBatchFlagObjMeta) {
            auto it = objects_.find(b.obj_meta.obj_id);
            if (it != objects_.end()) {
                it->second.meta_blob = b.obj_meta.blob;
                deferred_obj_metas.erase(b.obj_meta.obj_id);
            } else {
                deferred_obj_metas[b.obj_meta.obj_id] = b.obj_meta.blob;
            }
        }

        if (b.linked_next_seg != kInvalidSeg) {
            final_seg = b.linked_next_seg;
            final_off = 0;
        } else {
            final_seg = b.seg_id;
            final_off = b.next_off;
        }
        final_lsn = b.lsn + 1;
    }

    // Trim meta_chain_ to only segments up through final_seg (discard any
    // unreached tail link)
    while (meta_chain_.size() > 1 && meta_chain_.back().seg_id != final_seg) {
        meta_chain_.pop_back();
    }

    // Rebuild deadlists cleanly from surviving (alive_snaps, history)
    for (auto& [_, obj] : objects_) {
        obj.deadlists.clear();
        obj.history.for_each([&](uint32_t lba, uint32_t pba, uint16_t bgen,
                                 uint16_t dgen) {
            uint16_t owner_snap = 0;
            bool found_snap = false;
            for (uint16_t sg : obj.alive_snaps) {
                if (sg < dgen) {
                    owner_snap = sg;
                    found_snap = true;
                }
            }
            if (found_snap) {
                obj.deadlists[owner_snap].push_back({lba, pba, bgen, dgen});
            }
        });
    }

    meta_head_off_ = final_off;
    next_lsn_ = final_lsn;
    durable_lsn_ = (final_lsn > 1) ? (final_lsn - 1) : 0;
    return true;
}

void Store::rebuild_allocator_from_ram() {
    std::fill(used_bitmap_.begin(), used_bitmap_.end(), 0ULL);
    for (auto& s : segments_) {
        s.live_aus = 0;
        s.is_meta = false;
    }
    free_aus_ = total_data_aus_;

    // Mark active META segments first
    for (const auto& me : meta_chain_) {
        uint32_t seg = me.seg_id;
        segments_[seg].is_meta = true;
        segments_[seg].live_aus = cfg_.seg_aus;
        uint32_t w_start = (seg * cfg_.seg_aus) >> 6;
        uint32_t w_count = cfg_.seg_aus >> 6;
        for (uint32_t w = 0; w < w_count; ++w) {
            used_bitmap_[w_start + w] = ~0ULL;
        }
        free_aus_ -= cfg_.seg_aus;
    }

    auto mark_live = [&](uint32_t pba_au, uint16_t len_aus) {
        uint32_t seg = pba_au / cfg_.seg_aus;
        for (uint16_t i = 0; i < len_aus; ++i) {
            uint32_t p = pba_au + i;
            uint64_t mask = 1ULL << (p & 63);
            if ((used_bitmap_[p >> 6] & mask) == 0) {
                used_bitmap_[p >> 6] |= mask;
                segments_[seg].live_aus++;
                --free_aus_;
            }
        }
    };

    for (const auto& [obj_id, obj] : objects_) {
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint16_t) { mark_live(pba, len); });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint16_t, uint16_t) {
            mark_live(pba, 1);
        });
    }
    for (const auto& [tx_id, exts] : pending_txs_) {
        for (const auto& e : exts) {
            mark_live(e.pba_au, e.len_aus);
        }
    }

    rebuild_segment_buckets();
    threaded_seg_ = kInvalidSeg;
    threaded_word_cursor_ = 0;

    if (free_seg_count_ > kReservedMetaFreeSegs &&
        (nonempty_bucket_mask_ & 1u)) {
        active_seg_ = bucket_head_[0];
        active_cursor_ = 0;
    } else {
        active_seg_ = 0;
        active_cursor_ = cfg_.seg_aus;
    }
}

StoreStats Store::stats() const {
    ReadGuard lk(mu_);
    StoreStats s = stats_;
    s.reads_total = reads_total_.load(std::memory_order_relaxed);
    s.meta_segments = meta_chain_.size();
    s.free_segments = free_seg_count_;
    s.live_aus = total_data_aus_ - free_aus_;
    s.quarantined_aus = quarantined_aus_;
    s.bitmap_ram_bytes = used_bitmap_.capacity() * sizeof(uint64_t) +
                         segments_.capacity() * sizeof(SegmentInfo);

    for (const auto& [_, obj] : objects_) {
        auto ms = obj.live.stats();
        s.extent_regions += ms.extent_regions;
        s.dense_regions += ms.dense_regions;
        s.map_ram_bytes += ms.ram_bytes;
        s.history_entries += obj.history.size();
        s.history_ram_bytes += obj.history.ram_bytes();
    }
    return s;
}

} // namespace rawlog
