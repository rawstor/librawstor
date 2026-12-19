#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstring>
#include <random>
#include <thread>
#include <xxhash.h>

namespace rawlog {

namespace {

uint64_t compute_sb_checksum(const Superblock& sb) {
    Superblock tmp = sb;
    tmp.checksum = 0;
    return XXH3_64bits(&tmp, sizeof(tmp));
}

} // namespace

Store::Impl::Impl::Impl(BlockDevice* dev, const StoreFormatConfig& cfg) :
    dev_(dev),
    cfg_(cfg),
    staging_slots_(std::min(kMaxStagingSlots, kStagingBytes / cfg.au_size)),
    meta_io_buf_(256ULL * 1024, kBlockAlign) {
    staging_[0].init(staging_slots_, cfg.au_size);
    staging_[1].init(staging_slots_, cfg.au_size);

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
    if (!dev || !cfg.valid() || cfg.total_bytes > dev->size())
        return nullptr;

    auto store = std::make_unique<Store>(dev, cfg);
    auto& impl = *store->impl_;

    // Allocate segment 0 as the initial META segment
    uint32_t first_meta_seg = impl.alloc_meta_seg_locked();
    if (first_meta_seg == Impl::kInvalidSeg)
        return nullptr;

    // A previous journal can match both the LSN and the physical offset,
    // including after a LINK. Bind every batch to this format instead.
    std::random_device random;
    impl.journal_seed_ = std::uniform_int_distribution<uint64_t>(1)(random);
    impl.meta_chain_.clear();
    impl.meta_chain_.push_back({first_meta_seg, 1});
    impl.meta_head_off_ = 0;
    impl.next_lsn_ = 1;
    impl.durable_lsn_ = 0;

    // Replace both slots, including a previous higher sequence number.
    if (!impl.write_superblock() || !impl.write_superblock())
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
        if (cand.magic ==
            0x5241574C4F475330ULL) { // Experimental RAWLOGS0 images
            saw_unsupported_version = true;
            continue;
        }
        if (cand.magic == kSuperblockMagic) {
            if (cand.version != kFormatVersion) {
                saw_unsupported_version = true;
                continue;
            }
            if (!cand.journal_seed)
                continue;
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
    if (!cfg.valid() || cfg.total_bytes > dev->size())
        return set_status(OpenStatus::Corrupt);

    auto store = std::make_unique<Store>(dev, cfg);
    auto& impl = *store->impl_;
    impl.sb_seqno_ = best.sb_seqno + 1;
    impl.journal_seed_ = best.journal_seed;

    if (!impl.replay_meta_log(best)) {
        return set_status(
            impl.replay_io_error_ ? OpenStatus::IoError : OpenStatus::Corrupt
        );
    }
    if (impl.recovery_barrier_needed_) {
        if (!impl.write_recovery_barrier())
            return set_status(OpenStatus::IoError);
    } else {
        if (!dev->flush())
            return set_status(OpenStatus::IoError);
        impl.durable_lsn_ = impl.next_lsn_ - 1;
        impl.reusable_lsn_ = impl.durable_lsn_ - 1;
        impl.post_open_rollover_fence_ = true;
    }
    impl.rebuild_allocator_from_ram();
    if (out_status)
        *out_status = OpenStatus::Ok;
    return store;
}

uint64_t Store::Impl::pba_to_disk_offset(uint32_t pba_au) const {
    return data_offset_ + static_cast<uint64_t>(pba_au) * cfg_.au_size;
}

uint64_t Store::Impl::seg_to_disk_offset(uint32_t seg_id) const {
    return data_offset_ + static_cast<uint64_t>(seg_id) * seg_bytes_;
}

uint8_t Store::Impl::compute_seg_bucket(uint32_t seg) const {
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

void Store::Impl::bucket_insert(uint32_t seg, uint8_t b) {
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

void Store::Impl::bucket_remove(uint32_t seg) {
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

void Store::Impl::update_seg_bucket(uint32_t seg) {
    uint8_t new_b = compute_seg_bucket(seg);
    if (new_b != segments_[seg].bucket) {
        bucket_remove(seg);
        bucket_insert(seg, new_b);
    }
}

void Store::Impl::rebuild_segment_buckets() {
    bucket_head_.fill(kInvalidSeg);
    nonempty_bucket_mask_ = 0;
    free_seg_count_ = 0;
    for (uint32_t s = total_segments_; s-- > 0;) {
        uint8_t b = compute_seg_bucket(s);
        bucket_insert(s, b);
    }
}

void Store::Impl::set_used_bits(uint32_t pba_au, uint16_t len_aus) {
    uint32_t remaining = len_aus;
    while (remaining > 0) {
        uint32_t seg = pba_au / cfg_.seg_aus;
        uint32_t count =
            std::min(remaining, cfg_.seg_aus - (pba_au % cfg_.seg_aus));
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t p = pba_au + i;
            uint64_t mask = 1ULL << (p & 63);
            if ((used_bitmap_[p >> 6] & mask) == 0) {
                used_bitmap_[p >> 6] |= mask;
                segments_[seg].live_aus++;
                --free_aus_;
            }
        }
        update_seg_bucket(seg);
        pba_au += count;
        remaining -= count;
    }
}

void Store::Impl::clear_used_bits(uint32_t pba_au, uint16_t len_aus) {
    uint32_t remaining = len_aus;
    while (remaining > 0) {
        uint32_t seg = pba_au / cfg_.seg_aus;
        uint32_t count =
            std::min(remaining, cfg_.seg_aus - (pba_au % cfg_.seg_aus));
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t p = pba_au + i;
            uint64_t mask = 1ULL << (p & 63);
            if ((used_bitmap_[p >> 6] & mask) != 0) {
                used_bitmap_[p >> 6] &= ~mask;
                segments_[seg].live_aus--;
                ++free_aus_;
            }
        }
        update_seg_bucket(seg);
        pba_au += count;
        remaining -= count;
    }
}

bool Store::Impl::is_used_bit(uint32_t pba_au) const {
    return (used_bitmap_[pba_au >> 6] & (1ULL << (pba_au & 63))) != 0;
}

uint32_t Store::Impl::alloc_meta_seg_locked() {
    if ((nonempty_bucket_mask_ & 1u) == 0)
        return kInvalidSeg;
    uint32_t seg = bucket_head_[0];
    mark_meta_segment(seg);
    update_seg_bucket(seg);
    return seg;
}

void Store::Impl::mark_meta_segment(uint32_t seg) {
    segments_[seg].is_meta = true;
    uint32_t base_pba = seg * cfg_.seg_aus;
    uint32_t w_start = base_pba >> 6;
    uint32_t w_count = cfg_.seg_aus >> 6;
    for (uint32_t w = 0; w < w_count; ++w) {
        used_bitmap_[w_start + w] = ~0ULL;
    }
    free_aus_ -= (cfg_.seg_aus - segments_[seg].live_aus);
    segments_[seg].live_aus = cfg_.seg_aus;
}

void Store::Impl::free_meta_seg_locked(uint32_t seg_id) {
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

void Store::Impl::quarantine_run(
    uint32_t pba_au, uint16_t len_aus, uint8_t staging_idx
) {
    quarantine_.push_back({pba_au, len_aus, UINT64_MAX, staging_idx});
    quarantined_aus_ += len_aus;
}

void Store::Impl::assign_quarantine_lsn(
    uint8_t staging_idx, uint64_t batch_lsn
) {
    WriteGuard lk(mu_);
    for (size_t i = quarantine_lsn_scan_begin_; i < quarantine_.size(); ++i) {
        auto& q = quarantine_[i];
        if (q.staging_idx == staging_idx && q.free_after_lsn == UINT64_MAX)
            q.free_after_lsn = batch_lsn;
    }
    while (quarantine_lsn_scan_begin_ < quarantine_.size() &&
           quarantine_[quarantine_lsn_scan_begin_].free_after_lsn !=
               UINT64_MAX) {
        ++quarantine_lsn_scan_begin_;
    }
}

void Store::Impl::drain_quarantine(bool wait_for_readers) {
    if (quarantine_.empty() ||
        quarantine_.front().free_after_lsn > reusable_lsn_)
        return;

    uint64_t readers = active_readers_.load(std::memory_order_acquire);
    if ((readers & 0xFFFFFFFFULL) > 0) {
        if (!wait_for_readers || (readers >> 32) > 0) {
            return;
        }
        while ((readers = active_readers_.load(std::memory_order_acquire)) !=
               0) {
            if ((readers >> 32) > 0)
                return;
            std::this_thread::yield();
        }
    }

    while (!quarantine_.empty() &&
           quarantine_.front().free_after_lsn <= reusable_lsn_) {
        const auto& q = quarantine_.front();
        clear_used_bits(q.pba, q.len);
        quarantined_aus_ -= q.len;
        quarantine_.pop_front();
        if (quarantine_lsn_scan_begin_ > 0)
            --quarantine_lsn_scan_begin_;
    }
}

bool Store::Impl::alloc_aus_locked(uint16_t want_aus, SmallRuns& out_runs) {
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
        // (and not a META seg, and keeping reclaimed segments in META reserve)
        if (active_cursor_ < cfg_.seg_aus && !segments_[active_seg_].is_meta &&
            (segments_[active_seg_].live_aus > 0 ||
             free_seg_count_ > kReservedMetaFreeSegs)) {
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
            segments_[threaded_seg_].live_aus == 0 ||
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

TryStatus Store::Impl::try_create_object(uint32_t obj_id, uint32_t size_aus) {
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    WriteGuard lk(mu_);
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    if (faulted())
        return TryStatus::Error;
    if (objects_.contains(obj_id) || size_aus == 0)
        return TryStatus::Error;
    ObjectState obj;
    obj.id = obj_id;
    obj.cur_gen = 0;
    obj.incarnation = next_incarnation_++;
    obj.live.resize_aus(size_aus);
    objects_.emplace(obj_id, std::move(obj));

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::OBJ_CREATE);
    rec.obj_id = obj_id;
    rec.aux1 = size_aus;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    record_staged_seq_locked(stg);
    return TryStatus::Ok;
}

TryStatus Store::Impl::try_create_object_with_meta(
    uint32_t obj_id, uint32_t size_aus, const void* data, uint32_t len,
    uint64_t* sequence
) {
    if (len > seg_bytes_ - 2 * kBlockAlign)
        return TryStatus::Error;
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    WriteGuard lk(mu_);
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    if (faulted())
        return TryStatus::Error;
    if (objects_.contains(obj_id) || size_aus == 0)
        return TryStatus::Error;

    ObjectState obj;
    obj.id = obj_id;
    obj.cur_gen = 0;
    obj.incarnation = next_incarnation_++;
    obj.live.resize_aus(size_aus);
    const auto* bytes = static_cast<const uint8_t*>(data);
    obj.meta.blob.assign(bytes, bytes + len);
    auto [it, inserted] = objects_.emplace(obj_id, std::move(obj));
    (void)inserted;

    MetaRecord rec{};
    rec.op = static_cast<uint8_t>(MetaOp::OBJ_CREATE);
    rec.obj_id = obj_id;
    rec.aux1 = size_aus;
    auto& stg = staging_[active_staging_];
    stg.meta.push_back(rec);
    stg.obj_metas[obj_id].blob = it->second.meta.blob;
    record_staged_seq_locked(stg);
    if (sequence)
        *sequence = staged_seq_.load(std::memory_order_relaxed);
    return TryStatus::Ok;
}

bool Store::Impl::create_object(uint32_t obj_id, uint32_t size_aus) {
    for (;;) {
        auto st = try_create_object(obj_id, size_aus);
        if (st != TryStatus::Busy)
            return st == TryStatus::Ok;
        wait_compact_quiesce_slow();
    }
}

TryStatus
Store::Impl::try_delete_object(uint32_t obj_id, bool require_pristine) {
    if (compact_quiesce_.load(std::memory_order_acquire))
        return TryStatus::Busy;
    std::vector<size_t> rmw_stripes;
    if (sub_au_active_.load(std::memory_order_acquire) != 0) {
        std::lock_guard<std::mutex> slk(sub_au_mu_);
        for (const auto& [key, _] : sub_au_cache_) {
            if (static_cast<uint32_t>(key >> 32) == obj_id) {
                rmw_stripes.push_back(
                    rmw_stripe(obj_id, static_cast<uint32_t>(key & 0xFFFFFFFFu))
                );
            }
        }
        std::sort(rmw_stripes.begin(), rmw_stripes.end());
        rmw_stripes.erase(
            std::unique(rmw_stripes.begin(), rmw_stripes.end()),
            rmw_stripes.end()
        );
    }
    RmwStripeSetLock rlk(rmw_locks_, std::move(rmw_stripes));
    {
        WriteGuard lk(mu_);
        if (compact_quiesce_.load(std::memory_order_acquire))
            return TryStatus::Busy;
        if (faulted())
            return TryStatus::Error;
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            return TryStatus::Error;

        auto& obj = it->second;
        // A catalog create cannot have accepted data before publication.
        // Fail closed on unexpected state during exclusive recovery.
        if (require_pristine &&
            (!obj.meta.blob.empty() || obj.cur_gen || obj.compact_bytes() ||
             !pending_txs_.empty() || sub_au_active_.load()))
            return TryStatus::Error;
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint32_t) {
            quarantine_run(pba, len, active_staging_);
        });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint32_t, uint32_t) {
            quarantine_run(pba, 1, active_staging_);
        });
        compact_bytes_ -= obj.compact_bytes();
        objects_.erase(it);
        for (auto& [tx_id, exts] : pending_txs_) {
            (void)tx_id;
            for (const auto& ext : exts) {
                if (ext.obj_id == obj_id) {
                    quarantine_run(ext.pba_au, ext.len_aus, active_staging_);
                }
            }
            exts.erase(
                std::remove_if(
                    exts.begin(), exts.end(),
                    [obj_id](const PendingTxExtent& ext) {
                        return ext.obj_id == obj_id;
                    }
                ),
                exts.end()
            );
        }

        MetaRecord rec{};
        rec.op = static_cast<uint8_t>(MetaOp::OBJ_DELETE);
        rec.obj_id = obj_id;
        auto& stg = staging_[active_staging_];
        // Drop any pending OBJ_META for this deleted object in the same staging
        // batch so replay cannot emit stale metadata after OBJ_DELETE.
        stg.obj_metas.erase(obj_id);
        stg.meta.push_back(rec);
        record_staged_seq_locked(stg);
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
        for (size_t s : rlk.stripes) {
            rmw_gen_[s].fetch_add(1, std::memory_order_release);
        }
    }
    return TryStatus::Ok;
}

bool Store::Impl::delete_object(uint32_t obj_id, bool require_pristine) {
    for (;;) {
        auto st = try_delete_object(obj_id, require_pristine);
        if (st != TryStatus::Busy)
            return st == TryStatus::Ok;
        wait_compact_quiesce_slow();
    }
}

TryStatus Store::Impl::try_set_object_meta(
    uint32_t obj_id, const void* data, uint32_t len, uint64_t* sequence
) {
    if (len > seg_bytes_ - 2 * kBlockAlign)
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

    const auto* bytes = static_cast<const uint8_t*>(data);
    it->second.meta.blob.assign(bytes, bytes + len);
    auto& stg = staging_[active_staging_];
    // Only the last value per object is visible after the wave. Keep the
    // sequence of every update, including replacements, for flush waiters.
    stg.obj_metas[obj_id].blob = it->second.meta.blob;
    record_staged_seq_locked(stg);
    if (sequence)
        *sequence = staged_seq_.load(std::memory_order_relaxed);
    return TryStatus::Ok;
}

bool Store::Impl::set_object_meta(
    uint32_t obj_id, const void* data, uint32_t len, uint64_t* sequence
) {
    for (;;) {
        auto st = try_set_object_meta(obj_id, data, len, sequence);
        if (st != TryStatus::Busy)
            return st == TryStatus::Ok;
        wait_compact_quiesce_slow();
    }
}

bool Store::Impl::get_object_meta(
    uint32_t obj_id, std::vector<uint8_t>& out
) const {
    ReadGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (faulted() || it == objects_.end())
        return false;
    out = it->second.meta.blob;
    return true;
}

std::vector<uint32_t> Store::Impl::list_objects() const {
    ReadGuard lk(mu_);
    std::vector<uint32_t> out;
    out.reserve(objects_.size());
    for (const auto& [id, _] : objects_) {
        out.push_back(id);
    }
    std::sort(out.begin(), out.end());
    return out;
}

Superblock Store::Impl::make_superblock(const MetaSegEntry& tail) {
    Superblock sb{};
    sb.magic = kSuperblockMagic;
    sb.version = kFormatVersion;
    sb.journal_seed = journal_seed_;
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

bool Store::Impl::write_superblock() {
    Superblock sb = make_superblock(meta_chain_.front());

    AlignedBuffer blk(kBlockAlign, kBlockAlign);
    std::memcpy(blk.ptr, &sb, sizeof(sb));
    uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;
    return dev_->pwrite_exact(slot_off, blk.ptr, kBlockAlign);
}

StoreStats Store::Impl::stats() const {
    ReadGuard lk(mu_);
#ifdef RAWLOG_TESTING
    check_allocator();
#endif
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
    assert(
        compact_bytes_ == s.extent_regions * 256 +
                              s.dense_regions * sizeof(CompactDenseRegion) +
                              s.history_entries * sizeof(MetaRecord)
    );
    return s;
}

Store::Store(BlockDevice* dev, const StoreFormatConfig& cfg) :
    impl_(std::make_unique<Impl>(dev, cfg)) {
}

Store::~Store() = default;

bool Store::create_object(uint32_t obj_id, uint32_t size_aus) {
    return impl_->create_object(obj_id, size_aus);
}
bool Store::delete_object(uint32_t obj_id, bool require_pristine) {
    return impl_->delete_object(obj_id, require_pristine);
}
std::vector<uint32_t> Store::list_objects() const {
    return impl_->list_objects();
}
bool Store::set_object_meta(
    uint32_t obj_id, const void* data, uint32_t len, uint64_t* sequence
) {
    return impl_->set_object_meta(obj_id, data, len, sequence);
}
TryStatus Store::try_create_object(uint32_t obj_id, uint32_t size_aus) {
    return impl_->try_create_object(obj_id, size_aus);
}
TryStatus Store::try_create_object_with_meta(
    uint32_t obj_id, uint32_t size_aus, const void* data, uint32_t len,
    uint64_t* sequence
) {
    return impl_->try_create_object_with_meta(
        obj_id, size_aus, data, len, sequence
    );
}
TryStatus Store::try_delete_object(uint32_t obj_id, bool require_pristine) {
    return impl_->try_delete_object(obj_id, require_pristine);
}
TryStatus Store::try_set_object_meta(
    uint32_t obj_id, const void* data, uint32_t len, uint64_t* sequence
) {
    return impl_->try_set_object_meta(obj_id, data, len, sequence);
}
bool Store::is_flushed(uint64_t sequence) const {
    return impl_->is_flushed(sequence);
}
bool Store::get_object_meta(uint32_t obj_id, std::vector<uint8_t>& out) const {
    return impl_->get_object_meta(obj_id, out);
}
WriteResult Store::write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    return impl_->write_bytes(obj_id, byte_off, buf, len);
}
bool Store::read_bytes(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len, uint64_t snap_gen
) {
    return impl_->read_bytes(obj_id, byte_off, buf, len, snap_gen);
}
void Store::write_bytes_async(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, std::function<void(WriteResult)> cb
) {
    impl_->write_bytes_async(q, obj_id, byte_off, buf, len, std::move(cb));
}
std::optional<WriteResult> Store::try_write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    return impl_->try_write_bytes(obj_id, byte_off, buf, len);
}
void Store::read_bytes_async(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    std::function<void(IoResult)> cb, uint64_t snap_gen
) {
    impl_->read_bytes_async(
        q, obj_id, byte_off, buf, len, std::move(cb), snap_gen
    );
}
Store::DirectReadPlan::DirectReadPlan(DirectReadPlan&& o) noexcept :
    status(o.status),
    error(o.error),
    disk_off(o.disk_off),
    bytes(o.bytes),
    owner_(o.owner_) {
    o.owner_ = nullptr;
    o.status = Status::Fallback;
}
Store::DirectReadPlan&
Store::DirectReadPlan::operator=(DirectReadPlan&& o) noexcept {
    if (this != &o) {
        if (owner_) {
            owner_->unpin_reader(/*async_reader=*/true);
        }
        status = o.status;
        error = o.error;
        disk_off = o.disk_off;
        bytes = o.bytes;
        owner_ = o.owner_;
        o.owner_ = nullptr;
        o.status = Status::Fallback;
    }
    return *this;
}
Store::DirectReadPlan::~DirectReadPlan() {
    if (owner_) {
        owner_->unpin_reader(/*async_reader=*/true);
        owner_ = nullptr;
    }
}
IoResult Store::DirectReadPlan::finish(bool io_ok) noexcept {
    Store::Impl* owner = owner_;
    if (!owner) {
        return {io_ok ? 0 : EIO};
    }
    owner_ = nullptr;
    owner->unpin_reader(/*async_reader=*/true);
    bool ok = io_ok && !owner->faulted();
    if (ok) {
        owner->reads_total_.fetch_add(1, std::memory_order_relaxed);
    }
    return {ok ? 0 : EIO};
}
Store::DirectReadPlan Store::begin_direct_read(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len, uint64_t snap_gen
) {
    return impl_->begin_direct_read(obj_id, byte_off, buf, len, snap_gen);
}
bool Store::discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    return impl_->discard(obj_id, lba_au, len_aus);
}
TryStatus
Store::try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    return impl_->try_discard(obj_id, lba_au, len_aus);
}
bool Store::read(
    uint32_t obj_id, uint32_t lba_au, void* buf, uint16_t len_aus,
    uint64_t snap_gen
) {
    return impl_->read(obj_id, lba_au, buf, len_aus, snap_gen);
}
void Store::read_async(
    AsyncIoQueue* q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, std::function<void(IoResult)> cb, uint64_t snap_gen
) {
    impl_->read_async(q, obj_id, lba_au, buf, len_aus, std::move(cb), snap_gen);
}
bool Store::prepare(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* buf,
    uint16_t len_aus
) {
    return impl_->prepare(tx_id, obj_id, lba_au, buf, len_aus);
}
bool Store::swap_write(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
    uint16_t len_aus, void* out_delta_buf
) {
    return impl_->swap_write(
        tx_id, obj_id, lba_au, new_buf, len_aus, out_delta_buf
    );
}
bool Store::xor_apply(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* delta_buf,
    uint16_t len_aus
) {
    return impl_->xor_apply(tx_id, obj_id, lba_au, delta_buf, len_aus);
}
bool Store::commit(uint64_t tx_id) {
    return impl_->commit(tx_id);
}
bool Store::abort(uint64_t tx_id) {
    return impl_->abort(tx_id);
}
std::vector<uint64_t> Store::list_pending_txs() const {
    return impl_->list_pending_txs();
}
bool Store::create_snapshot(uint32_t obj_id, uint64_t& out_snap_gen) {
    return impl_->create_snapshot(obj_id, out_snap_gen);
}
void Store::create_snapshot_async(
    AsyncIoQueue* q, uint32_t obj_id,
    std::function<void(bool ok, uint64_t snap_gen)> cb
) {
    impl_->create_snapshot_async(q, obj_id, std::move(cb));
}
bool Store::delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
    return impl_->delete_snapshot(obj_id, snap_gen);
}
TryStatus Store::try_delete_snapshot(uint32_t obj_id, uint64_t snap_gen) {
    return impl_->try_delete_snapshot(obj_id, snap_gen);
}
std::vector<uint64_t> Store::list_snapshots(uint32_t obj_id) const {
    return impl_->list_snapshots(obj_id);
}
void Store::on_writable(AsyncIoQueue* q, std::function<void()> cb) {
    impl_->on_writable(q, std::move(cb));
}
bool Store::faulted() const {
    return impl_->faulted();
}
bool Store::flush() {
    return impl_->flush();
}
void Store::flush_async(AsyncIoQueue* q, std::function<void(bool ok)> cb) {
    impl_->flush_async(q, std::move(cb));
}
bool Store::compact_meta_log() {
    return impl_->compact_meta_log();
}
const StoreFormatConfig& Store::config() const {
    return impl_->config();
}
StoreStats Store::stats() const {
    return impl_->stats();
}

} // namespace rawlog
