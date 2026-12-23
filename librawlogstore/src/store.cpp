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

Store::Impl::Impl(int fd, uint64_t size_bytes, const StoreFormatConfig& cfg) :
    fd_(fd),
    dev_size_(size_bytes),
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
    reset_open_heads();
}

rawstd::Task<std::unique_ptr<Store>> Store::format(
    rawio::Queue& q, int fd, uint64_t size_bytes, const StoreFormatConfig& cfg
) {
    if (fd < 0 || !cfg.valid() || cfg.total_bytes > size_bytes)
        co_return nullptr;

    auto store = std::unique_ptr<Store>(new Store(fd, size_bytes, cfg));
    auto& impl = *store->impl_;

    // Allocate segment 0 as the initial META segment
    uint32_t first_meta_seg = impl.alloc_meta_seg_locked();
    if (first_meta_seg == Impl::kInvalidSeg)
        co_return nullptr;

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
    if (!co_await impl.write_superblock(q) ||
        !co_await impl.write_superblock(q))
        co_return nullptr;
    if (!co_await fsync_device(q, fd))
        co_return nullptr;
    co_return store;
}

rawstd::Task<std::unique_ptr<Store>> Store::open(
    rawio::Queue& q, int fd, uint64_t size_bytes, OpenStatus* out_status
) {
    auto set_status = [&](OpenStatus st) -> std::unique_ptr<Store> {
        if (out_status)
            *out_status = st;
        return nullptr;
    };
    if (fd < 0 || size_bytes < 2 * kBlockAlign)
        co_return set_status(OpenStatus::InvalidDevice);

    AlignedBuffer sb_buf(2 * kBlockAlign, kBlockAlign);
    if (!co_await pread_exact(q, fd, 0, sb_buf.ptr, 2 * kBlockAlign))
        co_return set_status(OpenStatus::IoError);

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
            co_return set_status(OpenStatus::UnsupportedVersion);
        bool all_zero = true;
        const uint8_t* p = sb_buf.bytes();
        for (size_t i = 0; i < 2 * kBlockAlign; ++i) {
            if (p[i] != 0) {
                all_zero = false;
                break;
            }
        }
        co_return set_status(
            all_zero ? OpenStatus::Unformatted : OpenStatus::Corrupt
        );
    }

    StoreFormatConfig cfg;
    cfg.au_size = best.au_size;
    cfg.seg_aus = best.seg_aus;
    cfg.total_bytes = best.total_bytes;
    if (!cfg.valid() || cfg.total_bytes > size_bytes)
        co_return set_status(OpenStatus::Corrupt);

    auto store = std::unique_ptr<Store>(new Store(fd, size_bytes, cfg));
    auto& impl = *store->impl_;
    impl.sb_seqno_ = best.sb_seqno + 1;
    impl.journal_seed_ = best.journal_seed;

    if (!co_await impl.replay_meta_log(q, best)) {
        co_return set_status(
            impl.replay_io_error_ ? OpenStatus::IoError : OpenStatus::Corrupt
        );
    }
    if (impl.recovery_barrier_needed_) {
        if (!co_await impl.write_recovery_barrier(q))
            co_return set_status(OpenStatus::IoError);
    } else {
        if (!co_await fsync_device(q, fd))
            co_return set_status(OpenStatus::IoError);
        impl.durable_lsn_ = impl.next_lsn_ - 1;
        impl.reusable_lsn_ = impl.durable_lsn_ - 1;
        impl.post_open_rollover_fence_ = true;
    }
    impl.rebuild_allocator_from_ram();
    if (out_status)
        *out_status = OpenStatus::Ok;
    co_return store;
}

uint64_t Store::Impl::pba_to_disk_offset(uint32_t pba_au) const {
    return data_offset_ + static_cast<uint64_t>(pba_au) * cfg_.au_size;
}

uint64_t Store::Impl::seg_to_disk_offset(uint32_t seg_id) const {
    return data_offset_ + static_cast<uint64_t>(seg_id) * seg_bytes_;
}

void Store::Impl::reset_open_heads() {
    for (auto& h : open_heads_) {
        h = OpenHead{};
    }
    open_head_clock_ = 0;
}

uint16_t
Store::Impl::count_free_aligned_slots(uint32_t seg, uint8_t cls) const {
    if (cls == 0 || cls >= kNumSlabClasses)
        return 0;
    const uint16_t slot_aus = slab_class_aus(cls);
    const uint64_t slot_mask_base = (1ULL << slot_aus) - 1ULL;
    const uint32_t word_start = (seg * cfg_.seg_aus) >> 6;
    const uint32_t word_count = cfg_.seg_aus >> 6;
    uint16_t free_cnt = 0;
    for (uint32_t w = 0; w < word_count; ++w) {
        const uint64_t word = used_bitmap_[word_start + w];
        if (word == 0) {
            free_cnt = static_cast<uint16_t>(free_cnt + (64u / slot_aus));
            continue;
        }
        if (word == ~0ULL)
            continue;
        for (uint32_t shift = 0; shift < 64; shift += slot_aus) {
            if ((word & (slot_mask_base << shift)) == 0)
                ++free_cnt;
        }
    }
    return free_cnt;
}

bool Store::Impl::find_free_aligned_slot(
    uint32_t seg, uint8_t cls, uint16_t max_aus, uint32_t& out_pba,
    uint16_t& out_len
) const {
    const uint16_t slot_aus = slab_class_aus(cls);
    const uint64_t slot_mask_base = (1ULL << slot_aus) - 1ULL;
    const uint32_t seg_base = seg * cfg_.seg_aus;
    const uint32_t word_start = seg_base >> 6;
    const uint32_t word_count = cfg_.seg_aus >> 6;
    for (uint32_t w = 0; w < word_count; ++w) {
        const uint64_t word = used_bitmap_[word_start + w];
        if (word == ~0ULL)
            continue;
        for (uint32_t shift = 0; shift < 64; shift += slot_aus) {
            if ((word & (slot_mask_base << shift)) == 0) {
                uint32_t pba = seg_base + (w << 6) + shift;
                uint32_t seg_rem = cfg_.seg_aus - (pba - seg_base);
                uint16_t limit =
                    static_cast<uint16_t>(std::min<uint32_t>(max_aus, seg_rem));
                uint16_t run_len = std::min(slot_aus, limit);
                while (run_len < limit && !is_used_bit(pba + run_len)) {
                    ++run_len;
                }
                out_pba = pba;
                out_len = run_len;
                return true;
            }
        }
    }
    return false;
}

uint8_t Store::Impl::compute_seg_bucket(uint32_t seg) const {
    const auto& s = segments_[seg];
    if (s.is_meta())
        return static_cast<uint8_t>(kFullBucket);
    uint32_t live = s.live_aus;
    if (live == 0)
        return 0;
    if (live >= cfg_.seg_aus)
        return static_cast<uint8_t>(kFullBucket);
    uint8_t cls = s.slab_class();
    if (cls >= kNumSlabClasses)
        cls = 0;
    if (cls >= 1 && s.free_slots == 0)
        return static_cast<uint8_t>(kHoleyBucketBase + cls);
    uint32_t occ = std::min<uint32_t>(
        kSlabOccBuckets - 1, (live * kSlabOccBuckets) / cfg_.seg_aus
    );
    return static_cast<uint8_t>(1u + cls * kSlabOccBuckets + occ);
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
        auto& s = segments_[seg];
        if (!s.is_meta() && s.slab_class() >= kNumSlabClasses) {
            s.set_slab_class(0);
            s.free_slots = 0;
        }
        const uint8_t cls = s.slab_class();
        const bool track_slots =
            !s.is_meta() && cls >= 1 && cls < kNumSlabClasses;
        const uint32_t slot_aus = track_slots ? slab_class_aus(cls) : 1u;
        const uint64_t slot_mask_base =
            track_slots ? ((1ULL << slot_aus) - 1ULL) : 0ULL;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t p = pba_au + i;
            uint64_t mask = 1ULL << (p & 63);
            if ((used_bitmap_[p >> 6] & mask) == 0) {
                if (track_slots) {
                    uint32_t slot_shift = (p & 63) & ~(slot_aus - 1u);
                    if ((used_bitmap_[p >> 6] &
                         (slot_mask_base << slot_shift)) == 0) {
                        --s.free_slots;
                    }
                }
                used_bitmap_[p >> 6] |= mask;
                s.live_aus++;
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
        auto& s = segments_[seg];
        const uint8_t cls = s.slab_class();
        const bool track_slots =
            !s.is_meta() && cls >= 1 && cls < kNumSlabClasses;
        const uint32_t slot_aus = track_slots ? slab_class_aus(cls) : 1u;
        const uint64_t slot_mask_base =
            track_slots ? ((1ULL << slot_aus) - 1ULL) : 0ULL;
        for (uint32_t i = 0; i < count; ++i) {
            uint32_t p = pba_au + i;
            uint64_t mask = 1ULL << (p & 63);
            if ((used_bitmap_[p >> 6] & mask) != 0) {
                used_bitmap_[p >> 6] &= ~mask;
                if (track_slots) {
                    uint32_t slot_shift = (p & 63) & ~(slot_aus - 1u);
                    if ((used_bitmap_[p >> 6] &
                         (slot_mask_base << slot_shift)) == 0) {
                        ++s.free_slots;
                    }
                }
                s.live_aus--;
                ++free_aus_;
            }
        }
        if (!s.is_meta() && s.live_aus == 0) {
            s.reset_free();
            for (auto& h : open_heads_) {
                if (h.seg == seg)
                    h = OpenHead{};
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
    segments_[seg].set_meta(true);
    segments_[seg].free_slots = 0;
    for (auto& h : open_heads_) {
        if (h.seg == seg)
            h = OpenHead{};
    }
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
    assert(seg_id < total_segments_ && segments_[seg_id].is_meta());
    uint32_t base_pba = seg_id * cfg_.seg_aus;
    uint32_t w_start = base_pba >> 6;
    uint32_t w_count = cfg_.seg_aus >> 6;
    for (uint32_t w = 0; w < w_count; ++w) {
        used_bitmap_[w_start + w] = 0ULL;
    }
    free_aus_ += segments_[seg_id].live_aus;
    segments_[seg_id].reset_free();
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
        if (!wait_for_readers || tls_pinned_readers() > 0) {
            return;
        }
        while ((readers = active_readers_.load(std::memory_order_acquire)) !=
               0) {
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

bool Store::Impl::alloc_aus_locked(
    uint32_t obj_id, uint16_t want_aus, SmallRuns& out_runs
) {
    out_runs.clear();
    if (want_aus == 0)
        return true;

    // Reserve AUs belonging to reserved metadata segments so meta-log growth
    // never starves!
    uint32_t reserved_aus = reserved_meta_aus_locked();
    if (free_aus_ < reserved_aus + want_aus)
        return false;

    auto slab_bucket_mask = [](uint8_t cls) -> uint32_t {
        return ((1u << kSlabOccBuckets) - 1u) << (1u + cls * kSlabOccBuckets);
    };

    auto install_open_head = [&](uint32_t oid, uint8_t cls, uint32_t seg,
                                 uint32_t cur) {
        size_t victim = 0;
        uint64_t oldest = UINT64_MAX;
        for (size_t i = 0; i < kNumOpenHeads; ++i) {
            if (open_heads_[i].seg == seg ||
                (open_heads_[i].seg != kInvalidSeg &&
                 open_heads_[i].obj_id == oid &&
                 open_heads_[i].slab_class == cls)) {
                victim = i;
                break;
            }
            if (open_heads_[i].seg == kInvalidSeg) {
                victim = i;
                break;
            }
            if (open_heads_[i].last_use < oldest) {
                oldest = open_heads_[i].last_use;
                victim = i;
            }
        }
        open_heads_[victim] = {oid, cls, seg, cur, ++open_head_clock_};
    };

    auto scan_seg_any_runs = [&](uint32_t seg, uint16_t& rem, bool degraded,
                                 uint8_t req_cls) -> bool {
        uint32_t seg_base = seg * cfg_.seg_aus;
        uint32_t word_start = seg_base >> 6;
        uint32_t word_count = cfg_.seg_aus >> 6;
        bool found_any = false;
        for (uint32_t w = 0; w < word_count && rem > 0; ++w) {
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
                if (degraded && req_cls < segments_[seg].slab_class()) {
                    segments_[seg].set_degraded(true);
                }
                set_used_bits(run_start, run_len);
                out_runs.push_back({run_start, run_len});
                rem = static_cast<uint16_t>(rem - run_len);
                stats_.threaded_allocs++;
                if (degraded)
                    stats_.degraded_allocs++;
                found_any = true;

                uint32_t end_in_seg = (run_start - seg_base) + run_len;
                uint32_t new_w = end_in_seg >> 6;
                if (new_w > w) {
                    w = new_w - 1;
                    break;
                }
                free_mask = ~used_bitmap_[word_start + w];
            }
        }
        return found_any;
    };

    uint16_t rem = want_aus;

    while (rem > 0) {
        const uint8_t cls = want_slab_class(rem);
        const uint16_t slot_aus = slab_class_aus(cls);
        const uint32_t reserve_segs = reserved_meta_free_segs_locked();
        const bool can_alloc_free_seg = (free_seg_count_ > reserve_segs) &&
                                        ((nonempty_bucket_mask_ & 1u) != 0);
        const bool tight_free_segs = free_seg_count_ <= reserve_segs + 4;

        // 1. O(1) Append mode in matching OpenHead (soft per-object +
        // slab-class affinity; shares by slab_class when free segments are
        // tight)
        OpenHead* best_head = nullptr;
        OpenHead* fallback_cls_head = nullptr;
        for (auto& h : open_heads_) {
            if (h.seg == kInvalidSeg || h.slab_class != cls)
                continue;
            const auto& seg_info = segments_[h.seg];
            if (seg_info.is_meta() || seg_info.slab_class() != cls ||
                (seg_info.live_aus == 0 && !can_alloc_free_seg)) {
                h = OpenHead{};
                continue;
            }
            uint32_t aligned_cur =
                ((h.cursor + slot_aus - 1u) / slot_aus) * slot_aus;
            uint32_t need = std::min<uint32_t>(rem, cfg_.seg_aus);
            if (aligned_cur + need > cfg_.seg_aus)
                continue;
            if (h.obj_id == obj_id) {
                best_head = &h;
                break;
            }
            if (tight_free_segs && (!fallback_cls_head ||
                                    h.last_use > fallback_cls_head->last_use)) {
                fallback_cls_head = &h;
            }
        }
        OpenHead* head = best_head ? best_head : fallback_cls_head;
        if (head) {
            uint32_t aligned_cur =
                ((head->cursor + slot_aus - 1u) / slot_aus) * slot_aus;
            uint32_t base_pba = head->seg * cfg_.seg_aus + aligned_cur;
            uint16_t limit = static_cast<uint16_t>(
                std::min<uint32_t>(rem, cfg_.seg_aus - aligned_cur)
            );
            uint16_t run_len = 0;
            while (run_len < limit && !is_used_bit(base_pba + run_len)) {
                ++run_len;
            }
            if (run_len == limit) {
                set_used_bits(base_pba, run_len);
                out_runs.push_back({base_pba, run_len});
                head->cursor = aligned_cur + run_len;
                head->last_use = ++open_head_clock_;
                rem = static_cast<uint16_t>(rem - run_len);
                stats_.append_allocs++;
                stats_.slab_allocs++;
                continue;
            }
        }

        // 2. O(1) switch to a FREE segment (if > kReservedMetaFreeSegs remain)
        if (can_alloc_free_seg) {
            uint32_t seg = bucket_head_[0];
            segments_[seg].set_slab_class(cls);
            segments_[seg].set_degraded(false);
            segments_[seg].free_slots =
                (cls >= 1) ? static_cast<uint16_t>(cfg_.seg_aus >> cls) : 0;
            uint16_t take =
                static_cast<uint16_t>(std::min<uint32_t>(rem, cfg_.seg_aus));
            uint32_t base_pba = seg * cfg_.seg_aus;
            set_used_bits(base_pba, take);
            out_runs.push_back({base_pba, take});
            install_open_head(obj_id, cls, seg, take);
            rem = static_cast<uint16_t>(rem - take);
            stats_.append_allocs++;
            stats_.slab_allocs++;
            continue;
        }

        // 3. Tier 1: Exact-slab threaded allocation (guaranteed free aligned
        // slot)
        uint32_t avail_exact = nonempty_bucket_mask_ & slab_bucket_mask(cls);
        if (avail_exact != 0) {
            unsigned best_b =
                static_cast<unsigned>(std::countr_zero(avail_exact));
            uint32_t seg = bucket_head_[best_b];
            uint32_t pba = 0;
            uint16_t got = 0;
            if (find_free_aligned_slot(seg, cls, rem, pba, got)) {
                set_used_bits(pba, got);
                out_runs.push_back({pba, got});
                rem = static_cast<uint16_t>(rem - got);
                stats_.threaded_allocs++;
                stats_.slab_allocs++;
                continue;
            }
        }

        // 3b. Promote/demote a HOLEY larger-slab segment into class `cls` if it
        // has free aligned slots of size `cls` (e.g., 128K prefilled segment
        // overwritten by 8K Postgres or 16K InnoDB -> cleanly becomes an 8K/16K
        // slab without raiding other clean slabs!).
        bool demoted_holey = false;
        for (uint8_t hc = cls + 1; hc < kNumSlabClasses; ++hc) {
            uint32_t hb = kHoleyBucketBase + hc;
            if ((nonempty_bucket_mask_ & (1u << hb)) == 0)
                continue;
            for (uint32_t seg = bucket_head_[hb]; seg != kInvalidSeg;
                 seg = segments_[seg].next) {
                uint16_t slots =
                    (cls >= 1) ? count_free_aligned_slots(seg, cls)
                               : static_cast<uint16_t>(
                                     cfg_.seg_aus - segments_[seg].live_aus
                                 );
                if (slots == 0)
                    continue;
                segments_[seg].set_slab_class(cls);
                segments_[seg].free_slots = (cls >= 1) ? slots : 0;
                update_seg_bucket(seg);
                uint32_t pba = 0;
                uint16_t got = 0;
                if (find_free_aligned_slot(seg, cls, rem, pba, got)) {
                    set_used_bits(pba, got);
                    out_runs.push_back({pba, got});
                    rem = static_cast<uint16_t>(rem - got);
                    stats_.threaded_allocs++;
                    stats_.slab_allocs++;
                    demoted_holey = true;
                }
                break;
            }
            if (demoted_holey)
                break;
        }
        if (demoted_holey)
            continue;

        // 4. Tier 2: Degraded fallback
        bool allocated_tier2 = false;
        if (cls > 0) {
            // Step down to smaller slab classes (preferring aligned slots)
            for (int c = static_cast<int>(cls) - 1; c >= 0; --c) {
                uint32_t avail_c = nonempty_bucket_mask_ &
                                   slab_bucket_mask(static_cast<uint8_t>(c));
                if (avail_c == 0)
                    continue;
                unsigned best_b =
                    static_cast<unsigned>(std::countr_zero(avail_c));
                uint32_t seg = bucket_head_[best_b];
                uint32_t pba = 0;
                uint16_t got = 0;
                if (find_free_aligned_slot(
                        seg, static_cast<uint8_t>(c), rem, pba, got
                    )) {
                    set_used_bits(pba, got);
                    out_runs.push_back({pba, got});
                    rem = static_cast<uint16_t>(rem - got);
                    stats_.threaded_allocs++;
                    stats_.degraded_allocs++;
                    allocated_tier2 = true;
                    break;
                }
            }
        } else {
            // cls == 0 (4K): first reclaim holes in HOLEY larger-slab segments
            uint32_t holey_mask = ((1u << kNumSlabClasses) - 1u)
                                  << kHoleyBucketBase;
            uint32_t avail_h = nonempty_bucket_mask_ & holey_mask;
            if (avail_h != 0) {
                unsigned best_b =
                    static_cast<unsigned>(std::countr_zero(avail_h));
                uint32_t seg = bucket_head_[best_b];
                if (scan_seg_any_runs(seg, rem, /*degraded=*/true, cls)) {
                    allocated_tier2 = true;
                }
            }
        }
        if (allocated_tier2)
            continue;

        // 5. Tier 3: Emergency threaded scan across ANY partial segment
        // (1..30). Guarantees zero false ENOSPC when free_aus_ >= reserved +
        // want_aus.
        uint32_t all_partial =
            nonempty_bucket_mask_ & (((1u << kFullBucket) - 1u) & ~1u);
        if (all_partial == 0)
            return false;
        unsigned best_b = static_cast<unsigned>(std::countr_zero(all_partial));
        uint32_t seg = bucket_head_[best_b];
        if (!scan_seg_any_runs(seg, rem, /*degraded=*/true, cls))
            return false;
    }

    if (out_runs.size() > 1)
        stats_.gang_allocs++;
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

rawstd::Task<bool> Store::Impl::create_object(
    rawio::Queue& q, uint32_t obj_id, uint32_t size_aus
) {
    for (;;) {
        auto st = try_create_object(obj_id, size_aus);
        if (st != TryStatus::Busy)
            co_return st == TryStatus::Ok;
        co_await wait_writable(q);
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
        for (auto& [tx_id, tx] : pending_txs_) {
            (void)tx_id;
            auto& exts = tx.extents;
            const size_t before = exts.size();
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
            if (exts.size() != before)
                tx.generation = ++next_tx_generation_;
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

rawstd::Task<bool> Store::Impl::delete_object(
    rawio::Queue& q, uint32_t obj_id, bool require_pristine
) {
    for (;;) {
        auto st = try_delete_object(obj_id, require_pristine);
        if (st != TryStatus::Busy)
            co_return st == TryStatus::Ok;
        co_await wait_writable(q);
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

rawstd::Task<bool> Store::Impl::set_object_meta(
    rawio::Queue& q, uint32_t obj_id, const void* data, uint32_t len,
    uint64_t* sequence
) {
    for (;;) {
        auto st = try_set_object_meta(obj_id, data, len, sequence);
        if (st != TryStatus::Busy)
            co_return st == TryStatus::Ok;
        co_await wait_writable(q);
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

bool Store::Impl::list_objects(std::vector<uint32_t>& out) const {
    ReadGuard lk(mu_);
    out.clear();
    if (faulted())
        return false;
    out.reserve(objects_.size());
    for (const auto& [id, _] : objects_) {
        out.push_back(id);
    }
    std::sort(out.begin(), out.end());
    return true;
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
    sb.recovery_epoch = next_recovery_epoch_;
    sb.meta_tail_lsn = tail.first_lsn;
    sb.checksum = compute_sb_checksum(sb);
    return sb;
}

rawstd::Task<bool> Store::Impl::write_superblock(rawio::Queue& q) {
    Superblock sb = make_superblock(meta_chain_.front());

    AlignedBuffer blk(kBlockAlign, kBlockAlign);
    std::memcpy(blk.ptr, &sb, sizeof(sb));
    uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;
    co_return co_await pwrite_exact(q, fd_, slot_off, blk.ptr, kBlockAlign);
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
    s.holey_segments = 0;
    s.degraded_segments = 0;
    for (const auto& seg : segments_) {
        if (seg.is_meta() || seg.live_aus == 0)
            continue;
        if (seg.live_aus < cfg_.seg_aus && seg.slab_class() >= 1 &&
            seg.free_slots == 0)
            ++s.holey_segments;
        if (seg.is_degraded())
            ++s.degraded_segments;
    }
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

Store::Store(int fd, uint64_t size_bytes, const StoreFormatConfig& cfg) :
    impl_(std::make_unique<Impl>(fd, size_bytes, cfg)) {
}

Store::~Store() = default;

rawstd::Task<bool>
Store::create_object(rawio::Queue& q, uint32_t obj_id, uint32_t size_aus) {
    return impl_->create_object(q, obj_id, size_aus);
}
rawstd::Task<bool>
Store::delete_object(rawio::Queue& q, uint32_t obj_id, bool require_pristine) {
    return impl_->delete_object(q, obj_id, require_pristine);
}
bool Store::list_objects(std::vector<uint32_t>& out) const {
    return impl_->list_objects(out);
}
rawstd::Task<bool> Store::set_object_meta(
    rawio::Queue& q, uint32_t obj_id, const void* data, uint32_t len,
    uint64_t* sequence
) {
    return impl_->set_object_meta(q, obj_id, data, len, sequence);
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
std::optional<WriteResult> Store::try_write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    return impl_->try_write_bytes(obj_id, byte_off, buf, len);
}
rawstd::Task<WriteResult> Store::write_bytes(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len
) {
    return impl_->write_bytes(q, obj_id, byte_off, buf, len);
}
rawstd::Task<IoResult> Store::read_bytes(
    rawio::Queue& q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    uint64_t snap_gen
) {
    return impl_->read_bytes(q, obj_id, byte_off, buf, len, snap_gen);
}
rawstd::Task<bool> Store::discard(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, uint16_t len_aus
) {
    return impl_->discard(q, obj_id, lba_au, len_aus);
}
TryStatus
Store::try_discard(uint32_t obj_id, uint32_t lba_au, uint16_t len_aus) {
    return impl_->try_discard(obj_id, lba_au, len_aus);
}
rawstd::Task<IoResult> Store::read(
    rawio::Queue& q, uint32_t obj_id, uint32_t lba_au, void* buf,
    uint16_t len_aus, uint64_t snap_gen
) {
    return impl_->read(q, obj_id, lba_au, buf, len_aus, snap_gen);
}
rawstd::Task<void> Store::Impl::wait_writable(rawio::Queue&) {
    co_return;
}

bool Store::Impl::should_auto_compact(bool) const {
    return false;
}

rawstd::Task<bool>
Store::Impl::compact_oldest_meta_seg(rawio::Queue&, bool, bool*) {
    co_return true;
}

void Store::Impl::apply_live_overwrite(
    ObjectState& obj, uint32_t lba_au, uint16_t len_aus, uint32_t pba_au,
    uint32_t birth_gen, bool track_quarantine, uint8_t staging_idx
) {
    const auto previous = obj.compact_bytes();
    obj.live.set_range(
        lba_au, len_aus, pba_au, birth_gen,
        [&](uint32_t /*old_lba*/, uint32_t old_pba, uint16_t old_len,
            uint32_t /*old_birth*/) {
            if (track_quarantine)
                quarantine_run(old_pba, old_len, staging_idx);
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
        [&](uint32_t /*old_lba*/, uint32_t old_pba, uint16_t old_len,
            uint32_t /*old_birth*/) {
            if (track_quarantine)
                quarantine_run(old_pba, old_len, staging_idx);
        }
    );
    if (track_quarantine)
        compact_bytes_ += obj.compact_bytes() - previous;
}

bool Store::faulted() const {
    return impl_->faulted();
}
rawstd::Task<bool> Store::flush(rawio::Queue& q) {
    return impl_->flush(q);
}
const StoreFormatConfig& Store::config() const {
    return impl_->config();
}
StoreStats Store::stats() const {
    return impl_->stats();
}

} // namespace rawlog
