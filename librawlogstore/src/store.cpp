#include <rawlogstore/store.hpp>

#include <algorithm>
#include <bit>
#include <cassert>
#include <cstring>
#include <ranges>
#include <span>
#include <thread>
#include <unordered_set>
#include <xxhash.h>

namespace rawlog {

namespace {

class AsyncOpAwaitable {
public:
    bool await_ready() const noexcept { return done_; }
    void await_suspend(std::coroutine_handle<> h) noexcept { h_ = h; }
    int await_resume() const noexcept { return err_; }

    void complete(int err) noexcept {
        err_ = err;
        done_ = true;
        if (h_)
            h_.resume();
    }

private:
    std::coroutine_handle<> h_{};
    int err_ = 0;
    bool done_ = false;
};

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

struct DecodedMetaBatch {
    MetaBatchHeader hdr{};
    const MetaRecord* recs = nullptr;
    const CompactDenseRegion* dense = nullptr;
    ObjMetaHeader obj_meta{};
    const uint8_t* obj_meta_blob = nullptr;
};

bool decode_meta_batch(
    const uint8_t* seg_data, uint32_t seg_bytes, uint32_t pos,
    uint64_t expected_lsn, DecodedMetaBatch& out
) {
    std::memcpy(&out.hdr, seg_data + pos, sizeof(out.hdr));
    if (out.hdr.magic != kMetaBatchMagic || out.hdr.lsn != expected_lsn ||
        out.hdr.total_bytes < kBlockAlign ||
        (out.hdr.total_bytes % kBlockAlign) != 0 ||
        out.hdr.total_bytes > seg_bytes - pos) {
        return false;
    }

    const size_t payload_offset = pos + sizeof(MetaBatchHeader);
    const uint8_t* payload = seg_data + payload_offset;
    const size_t payload_capacity =
        out.hdr.total_bytes - sizeof(MetaBatchHeader);
    size_t payload_bytes = 0;
    if (out.hdr.flags == kBatchFlagNormal) {
        if (out.hdr.record_count > payload_capacity / sizeof(MetaRecord)) {
            return false;
        }
        payload_bytes =
            static_cast<size_t>(out.hdr.record_count) * sizeof(MetaRecord);
        out.recs = reinterpret_cast<const MetaRecord*>(payload);
    } else if (out.hdr.flags == kBatchFlagDenseRegion) {
        if (out.hdr.record_count >
            payload_capacity / sizeof(CompactDenseRegion)) {
            return false;
        }
        payload_bytes = static_cast<size_t>(out.hdr.record_count) *
                        sizeof(CompactDenseRegion);
        out.dense = reinterpret_cast<const CompactDenseRegion*>(payload);
    } else if (out.hdr.flags == kBatchFlagObjMeta) {
        if (payload_capacity < sizeof(ObjMetaHeader)) {
            return false;
        }
        std::memcpy(&out.obj_meta, payload, sizeof(out.obj_meta));
        if (out.obj_meta.blob_len > payload_capacity - sizeof(ObjMetaHeader)) {
            return false;
        }
        payload_bytes = sizeof(ObjMetaHeader) + out.obj_meta.blob_len;
        const size_t blob_offset = payload_offset + sizeof(ObjMetaHeader);
        out.obj_meta_blob = seg_data + blob_offset;
    } else {
        return false;
    }

    return compute_batch_hash(out.hdr, payload, payload_bytes) ==
           out.hdr.header_and_body_hash;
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

    if (!store->replay_meta_log(best)) {
        return set_status(
            store->replay_io_error_ ? OpenStatus::IoError : OpenStatus::Corrupt
        );
    }
    if (store->recovery_barrier_needed_) {
        if (!store->write_recovery_barrier())
            return set_status(OpenStatus::IoError);
    } else {
        store->durable_lsn_ = store->next_lsn_ - 1;
        store->reusable_lsn_ = store->durable_lsn_ - 1;
    }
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

void Store::clear_used_bits(uint32_t pba_au, uint16_t len_aus) {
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

bool Store::is_used_bit(uint32_t pba_au) const {
    return (used_bitmap_[pba_au >> 6] & (1ULL << (pba_au & 63))) != 0;
}

uint32_t Store::alloc_meta_seg_locked() {
    if ((nonempty_bucket_mask_ & 1u) == 0)
        return kInvalidSeg;
    uint32_t seg = bucket_head_[0];
    mark_meta_segment(seg);
    update_seg_bucket(seg);
    return seg;
}

void Store::mark_meta_segment(uint32_t seg) {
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

void Store::drain_quarantine(bool wait_for_readers) {
    if (quarantine_.empty() ||
        quarantine_.front().free_after_lsn > reusable_lsn_)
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
           quarantine_.front().free_after_lsn <= reusable_lsn_) {
        const auto& q = quarantine_.front();
        clear_used_bits(q.pba, q.len);
        quarantined_aus_ -= q.len;
        quarantine_.pop_front();
        if (quarantine_lsn_scan_begin_ > 0)
            --quarantine_lsn_scan_begin_;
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
        WriteGuard lk(mu_);
        auto it = objects_.find(obj_id);
        if (it == objects_.end())
            return false;

        auto& obj = it->second;
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint16_t) {
            quarantine_run(pba, len, active_staging_);
        });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint16_t, uint16_t) {
            quarantine_run(pba, 1, active_staging_);
        });
        compact_bytes_ -= obj.compact_bytes();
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
                [obj_id](const PendingObjMeta& om) {
                    return om.obj_id == obj_id;
                }
            ),
            stg.obj_metas.end()
        );
        stg.meta.push_back(rec);
        record_staged_seq_locked(stg);
    }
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
    return true;
}

bool Store::set_object_meta(
    uint32_t obj_id, const void* data, uint32_t len, uint64_t* sequence
) {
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
    if (sequence)
        *sequence = staged_seq_.load(std::memory_order_relaxed);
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
    const auto previous = obj.compact_bytes();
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
    if (track_quarantine)
        compact_bytes_ += obj.compact_bytes() - previous;
}

void Store::apply_live_discard(
    ObjectState& obj, uint32_t lba_au, uint16_t len_aus, bool track_quarantine,
    uint8_t staging_idx
) {
    const auto previous = obj.compact_bytes();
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
    if (track_quarantine)
        compact_bytes_ += obj.compact_bytes() - previous;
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

void Store::reserve_retry(
    StagingReservation& retry, uint64_t generation, uint16_t count
) {
    // Let short bursts use the whole buffer. Reserving on every miss
    // leaves slots idle while the owning event loops are still asleep.
    // A request larger than half a buffer cannot share it with another
    // request of the same size, so allow a longer burst in that case.
    const unsigned max_misses = count > kStagingSlots / 2 ? 16 : 8;
    if (++retry.misses < max_misses || retry.generation == generation + 1)
        return;

    WriteGuard lk(mu_);
    if (staging_generation_.load(std::memory_order_relaxed) != generation ||
        count > kStagingSlots - next_reserved_slots_)
        return;

    // Assign disjoint ranges before publishing the next buffer. A stalled
    // event loop may waste its range but cannot hold up a flush.
    retry.generation = generation + 1;
    retry.slot = next_reserved_slots_;
    next_reserved_slots_ += count;
}

bool Store::write(
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus
) {
    WriteAction action;
    return write(
        obj_id, lba_au, buf, len_aus, /*allow_sync_flush=*/true, action
    );
}

bool Store::write(
    uint32_t obj_id, uint32_t lba_au, const void* buf, uint16_t len_aus,
    bool allow_sync_flush, WriteAction& action, StagingReservation* reservation
) {
    action = WriteAction::Error;
    if (len_aus == 0)
        return false;
    const auto* bytes = static_cast<const uint8_t*>(buf);

    // A physical run cannot span segments. Larger writes use per-run hashes.
    auto hash_whole = [&]() -> uint64_t {
        if (len_aus > cfg_.seg_aus)
            return 0;
        return XXH3_64bits(bytes, static_cast<size_t>(len_aus) * cfg_.au_size);
    };

    for (;;) {
        wait_if_compact_quiesced();
        if (len_aus <= kStagingSlots) {
            const auto generation =
                staging_generation_.load(std::memory_order_acquire);
            const uint8_t sidx = generation & 1;
            auto& stg = staging_[sidx];
            stg.writers_in_flight.fetch_add(1, std::memory_order_acq_rel);
            if (staging_generation_.load(std::memory_order_acquire) !=
                generation) {
                stg.writers_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                continue;
            }

            // Only a writer pinned in the designated generation may use
            // the reserved range. An intervening flush expires the ticket.
            uint32_t base_slot;
            if (reservation && reservation->generation == generation &&
                reservation->slot < kStagingSlots) {
                base_slot = reservation->slot;
            } else {
                base_slot = stg.slot_cursor.fetch_add(
                    len_aus, std::memory_order_acq_rel
                );
            }
            if (base_slot + len_aus > kStagingSlots) {
                stg.writers_in_flight.fetch_sub(1, std::memory_order_acq_rel);
                if (!allow_sync_flush) {
                    if (reservation)
                        reserve_retry(*reservation, generation, len_aus);
                    action = WriteAction::Submit;
                    return false;
                }
                if (!submit_pending_io(/*do_fsync=*/false, 0))
                    return false;
                continue;
            }

            // A full buffer forces an async retry of this same range.
            // Hash only after the reservation succeeds, still outside mu_.
            const uint64_t whole_hash = hash_whole();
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

                    // Replace a complete staged PUT only. A partial overwrite
                    // or discard may have broken the mapping in its middle.
                    auto coalesce = [&]() {
                        const auto cur = obj.live.lookup(lba_au);
                        if (cur.pba == kInvalidPba ||
                            cur.birth_gen != obj.cur_gen)
                            return false;
                        const auto* entry = stg.find_pba(cur.pba);
                        if (!entry || entry->meta_idx == StagingBuffer::kNoMeta)
                            return false;
                        const auto midx = entry->meta_idx;
                        auto& rec = stg.meta[midx];
                        if (rec.op != static_cast<uint8_t>(MetaOp::PUT) ||
                            rec.obj_id != obj_id || rec.lba_au != lba_au ||
                            rec.len_aus != len_aus || rec.pba_au != cur.pba ||
                            rec.aux0 != obj.cur_gen)
                            return false;
                        for (uint32_t i = 1; i < len_aus; ++i) {
                            if (obj.live.lookup(lba_au + i).pba != cur.pba + i)
                                return false;
                        }
                        const auto old_slot = entry->slot;
                        for (uint32_t i = 0; i < len_aus; ++i) {
                            stg.slot_to_pba[old_slot + i] = kInvalidPba;
                            stg.slot_to_pba[base_slot + i] = cur.pba + i;
                            stg.insert_pba(cur.pba + i, base_slot + i, midx);
                        }
                        stg.used = std::max(stg.used, base_slot + len_aus);
                        rec.data_hash = whole_hash;
                        record_staged_seq_locked(stg);
                        stats_.writes_total++;
                        stats_.write_aus_total += len_aus;
                        return true;
                    };
                    ok = coalesce();

                    if (!ok) {
                        uint32_t reserved_aus =
                            (free_seg_count_ <= kReservedMetaFreeSegs)
                                ? (free_seg_count_ * cfg_.seg_aus)
                                : (kReservedMetaFreeSegs * cfg_.seg_aus);
                        if (free_aus_ < reserved_aus + len_aus) {
                            if (!quarantine_.empty()) {
                                stats_.quarantine_flushes++;
                                need_quarantine_flush = true;
                            } else {
                                action = WriteAction::NoSpace;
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
                                    for (uint16_t i = 0; i < r.len; ++i) {
                                        stg.slot_to_pba[cur_slot + i] =
                                            r.pba + i;
                                        stg.insert_pba(
                                            r.pba + i, cur_slot + i, meta_idx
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
                if (!allow_sync_flush) {
                    if (reservation)
                        *reservation = {};
                    action = WriteAction::Flush;
                    return false;
                }
                if (!submit_pending_io(
                        /*do_fsync=*/true,
                        staged_seq_.load(std::memory_order_acquire),
                        /*reclaim_quarantine=*/true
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
        const uint64_t whole_hash = hash_whole();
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
                if (!allow_sync_flush) {
                    action = WriteAction::Flush;
                    return false;
                }
                lk.unlock();
                if (!submit_pending_io(
                        /*do_fsync=*/true,
                        staged_seq_.load(std::memory_order_acquire),
                        /*reclaim_quarantine=*/true
                    ))
                    return false;
                WriteGuard lk2(mu_);
                drain_quarantine(/*wait_for_readers=*/true);
                if (active_disk_readers_.load(std::memory_order_acquire) > 0)
                    return false;
                continue;
            }
            action = WriteAction::NoSpace;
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
        std::lock_guard<RmwMutex> rlk(rmw_locks_[rmw_stripe(obj_id, lba_au)]);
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

rawstd::Task<bool> Store::flush_sub_au_cache_async(AsyncIoQueue* q) {
    if (sub_au_active_.load(std::memory_order_acquire) == 0)
        co_return true;

    std::vector<uint64_t> keys;
    {
        std::lock_guard<std::mutex> lk(sub_au_mu_);
        if (sub_au_cache_.empty())
            co_return true;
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
        bool flushed_for_retry = false;

        for (;;) {
            std::unique_lock<RmwMutex> rlk(
                rmw_locks_[rmw_stripe(obj_id, lba_au)]
            );
            SubAuEntry snapshot;
            {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto it = sub_au_cache_.find(key);
                if (it == sub_au_cache_.end())
                    break;
                snapshot = it->second;
            }

            if (snapshot.dirty_count != slices_per_au) {
                rlk.unlock();
                AsyncOpAwaitable op;
                read_async(q, obj_id, lba_au, base_buf.ptr, 1, [&op](bool ok) {
                    op.complete(ok ? 0 : -EIO);
                });
                if (co_await op != 0)
                    co_return false;
                rlk.lock();
                {
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    auto it = sub_au_cache_.find(key);
                    if (it == sub_au_cache_.end())
                        break;
                    if (it->second.generation != snapshot.generation)
                        continue;
                }
                for (uint32_t s = 0; s < slices_per_au; ++s) {
                    if (snapshot.test(s)) {
                        std::memcpy(
                            base_buf.bytes() +
                                static_cast<size_t>(s) * kBlockAlign,
                            snapshot.data.data() +
                                static_cast<size_t>(s) * kBlockAlign,
                            kBlockAlign
                        );
                    }
                }
            }

            const void* data = snapshot.dirty_count == slices_per_au
                                   ? snapshot.data.data()
                                   : base_buf.ptr;
            WriteAction action;
            bool ok = write(
                obj_id, lba_au, data, 1, /*allow_sync_flush=*/false, action
            );
            if (ok) {
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto it = sub_au_cache_.find(key);
                if (it != sub_au_cache_.end()) {
                    sub_au_cache_bytes_ -= it->second.data.size();
                    sub_au_cache_.erase(it);
                    sub_au_active_.fetch_sub(1, std::memory_order_release);
                }
                break;
            }
            if (flushed_for_retry ||
                (action != WriteAction::Flush && action != WriteAction::Submit))
                co_return false;

            flushed_for_retry = true;
            rlk.unlock();
            uint64_t dummy_seq = flushed_seq_.load(std::memory_order_acquire);
            if (!co_await flush_wave(
                    q, /*do_fsync=*/true, dummy_seq,
                    /*allow_auto_compact=*/false
                )) {
                co_return false;
            }
        }
    }
    co_return true;
}

bool Store::write_unaligned_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len,
    WriteAction& action
) {
    const auto* bytes = static_cast<const uint8_t*>(buf);
    size_t pos = 0;
    while (pos < len) {
        uint64_t cur_off = byte_off + pos;
        uint64_t sector_off = (cur_off / kBlockAlign) * kBlockAlign;
        uint32_t in_sector = static_cast<uint32_t>(cur_off - sector_off);
        uint32_t take = static_cast<uint32_t>(
            std::min<size_t>(len - pos, kBlockAlign - in_sector)
        );
        if (in_sector == 0 && take == kBlockAlign) {
            if (!write_bytes_impl(
                    obj_id, sector_off, bytes + pos, take, true, action
                )) {
                return false;
            }
            pos += take;
            continue;
        }

        uint32_t lba_au = static_cast<uint32_t>(sector_off / cfg_.au_size);
        uint64_t key = (static_cast<uint64_t>(obj_id) << 32) | lba_au;
        for (;;) {
            bool need_drain = false;
            {
                std::lock_guard<RmwMutex> rlk(
                    rmw_locks_[rmw_stripe(obj_id, lba_au)]
                );
                AlignedBuffer sector(kBlockAlign, kBlockAlign);
                if (!read_bytes(obj_id, sector_off, sector.ptr, kBlockAlign)) {
                    return false;
                }
                std::memcpy(sector.bytes() + in_sector, bytes + pos, take);

                if (cfg_.au_size == kBlockAlign) {
                    if (!write(obj_id, lba_au, sector.ptr, 1, true, action)) {
                        return false;
                    }
                } else {
                    std::lock_guard<std::mutex> lk(sub_au_mu_);
                    auto it = sub_au_cache_.find(key);
                    if (it == sub_au_cache_.end() &&
                        sub_au_cache_bytes_ + cfg_.au_size >
                            kMaxSubAuCacheBytes) {
                        need_drain = true;
                    } else {
                        if (it == sub_au_cache_.end()) {
                            it = sub_au_cache_.emplace(key, SubAuEntry{}).first;
                            it->second.init(
                                cfg_.au_size, cfg_.au_size / kBlockAlign
                            );
                            sub_au_cache_bytes_ += it->second.data.size();
                            sub_au_active_.fetch_add(
                                1, std::memory_order_release
                            );
                        }
                        it->second.generation = ++next_sub_au_generation_;
                        std::memcpy(
                            it->second.data.data() +
                                (sector_off % cfg_.au_size),
                            sector.ptr, kBlockAlign
                        );
                        it->second.set(
                            static_cast<uint32_t>(
                                (sector_off % cfg_.au_size) / kBlockAlign
                            )
                        );
                    }
                }
            }
            if (!need_drain) {
                break;
            }
            if (!flush_sub_au_cache()) {
                return false;
            }
        }
        pos += take;
    }
    return true;
}

WriteResult Store::write_bytes(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len
) {
    WriteAction action;
    if (write_bytes_impl(obj_id, byte_off, buf, len, true, action))
        return {0};
    return {action == WriteAction::NoSpace ? ENOSPC : EIO};
}

bool Store::valid_byte_range(
    uint32_t obj_id, uint64_t offset, size_t len
) const {
    ReadGuard lk(mu_);
    auto it = objects_.find(obj_id);
    if (it == objects_.end())
        return false;
    const uint64_t bytes =
        static_cast<uint64_t>(it->second.live.size_aus()) * cfg_.au_size;
    return offset <= bytes && len <= bytes - offset;
}

bool Store::write_bytes_impl(
    uint32_t obj_id, uint64_t byte_off, const void* buf, size_t len,
    bool allow_sync_flush, WriteAction& action, size_t* completed_bytes,
    StagingReservation* reservation
) {
    action = WriteAction::Error;
    if (completed_bytes)
        *completed_bytes = 0;
    if (len == 0 || len > UINT64_MAX - byte_off) {
        return false;
    }
    // A single aligned AU is validated under the write lock in write().
    // Larger requests must validate the entire range before the first batch.
    const bool single = cfg_.au_size == kBlockAlign && len == kBlockAlign &&
                        byte_off % kBlockAlign == 0;
    if (single) {
        if (byte_off / kBlockAlign >= UINT32_MAX)
            return false;
    } else if (!valid_byte_range(obj_id, byte_off, len)) {
        return false;
    }

    if ((byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0) {
        return write_unaligned_bytes(obj_id, byte_off, buf, len, action);
    }

    const auto* bytes = static_cast<const uint8_t*>(buf);

    // Reserve the entire request whenever it fits in one staging buffer.
    // Splitting it earlier can expose a prefix on ENOSPC or submit failure.
    if (cfg_.au_size == kBlockAlign) {
        static_assert(kStagingSlots <= UINT16_MAX);
        size_t pos = 0;
        while (pos < len) {
            uint32_t lba =
                static_cast<uint32_t>((byte_off + pos) / kBlockAlign);
            auto count = static_cast<uint16_t>(
                std::min<size_t>(kStagingSlots, (len - pos) / kBlockAlign)
            );
            size_t first = rmw_stripe(obj_id, lba);
            if (count == 1) {
                std::lock_guard<RmwMutex> lock(rmw_locks_[first]);
                if (!write(
                        obj_id, lba, bytes + pos, 1, allow_sync_flush, action,
                        reservation
                    ))
                    return false;
            } else {
                auto locks = lock_rmw_range(obj_id, lba, count);
                if (!write(
                        obj_id, lba, bytes + pos, count, allow_sync_flush,
                        action, reservation
                    ))
                    return false;
            }
            if (reservation)
                *reservation = {};
            pos += count * kBlockAlign;
            if (completed_bytes)
                *completed_bytes = pos;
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
            std::lock_guard<RmwMutex> rlk(
                rmw_locks_[rmw_stripe(obj_id, lba_au)]
            );
            if (!write(
                    obj_id, lba_au, bytes + pos, 1, allow_sync_flush, action
                ))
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
                if (!allow_sync_flush) {
                    action = WriteAction::Drain;
                    return false;
                }
                if (!flush_sub_au_cache())
                    return false;
            }

            std::lock_guard<RmwMutex> rlk(
                rmw_locks_[rmw_stripe(obj_id, lba_au)]
            );
            std::vector<uint8_t> ready_full_au;
            {
                ReadGuard olk(mu_);
                auto obj = objects_.find(obj_id);
                if (obj == objects_.end() ||
                    lba_au >= obj->second.live.size_aus()) {
                    return false;
                }
                std::lock_guard<std::mutex> lk(sub_au_mu_);
                auto& entry = sub_au_cache_[key];
                if (entry.data.empty()) {
                    entry.init(cfg_.au_size, slices_per_au);
                    sub_au_cache_bytes_ += entry.data.size();
                    sub_au_active_.fetch_add(1, std::memory_order_release);
                }
                entry.generation = ++next_sub_au_generation_;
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
                if (!write(
                        obj_id, lba_au, ready_full_au.data(), 1,
                        allow_sync_flush, action
                    ))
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
        if (completed_bytes)
            *completed_bytes = pos;
    }
    return true;
}

void Store::write_bytes_async(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, std::function<void(WriteResult)> cb
) {
    if (!q || (byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0) {
        cb({EINVAL});
        return;
    }
    WriteAction action;
    size_t completed = 0;
    if (write_bytes_impl(
            obj_id, byte_off, buf, len, false, action, &completed
        )) {
        cb({0});
        return;
    }
    if (action == WriteAction::Error || action == WriteAction::NoSpace) {
        cb({action == WriteAction::NoSpace ? ENOSPC : EIO});
        return;
    }
    (void)run_async_write_bytes(
        q, obj_id, byte_off, buf, len, completed, action, std::move(cb)
    );
    rawstd::DetachedTask::rethrow_if_pending();
}

rawstd::DetachedTask Store::run_async_write_bytes(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, const void* buf,
    size_t len, size_t pos, WriteAction action,
    std::function<void(WriteResult)> cb
) {
    WriteResult result{EIO};
    try {
        const auto* bytes = static_cast<const uint8_t*>(buf);
        StagingReservation reservation;
        for (;;) {
            AsyncOpAwaitable op;
            auto completion =
                q->make_completion([&op](int err) { op.complete(err); });
            try {
                submit_async(
                    q, action == WriteAction::Flush,
                    action == WriteAction::Drain, 0, [completion](bool ok) {
                        completion->complete(ok ? 0 : -EIO);
                    }
                );
            } catch (...) {
                completion->complete(-EIO);
            }
            if (co_await op != 0)
                break;
            size_t completed = 0;
            if (write_bytes_impl(
                    obj_id, byte_off + pos, bytes + pos, len - pos, false,
                    action, &completed, &reservation
                )) {
                result = {0};
                break;
            }
            pos += completed;
            if (action == WriteAction::NoSpace) {
                result = {ENOSPC};
                break;
            }
            if (action == WriteAction::Error)
                break;
        }
    } catch (...) {
        result = {EIO};
    }
    cb(result);
    co_return;
}

bool Store::read_bytes(
    uint32_t obj_id, uint64_t byte_off, void* buf, size_t len, uint64_t snap_gen
) {
    if (len == 0 || (byte_off % kBlockAlign) != 0 || (len % kBlockAlign) != 0 ||
        len > UINT64_MAX - byte_off)
        return false;

    auto* out = static_cast<uint8_t*>(buf);

    if ((byte_off % cfg_.au_size) == 0 && (len % cfg_.au_size) == 0) {
        uint64_t start_au = byte_off / cfg_.au_size;
        uint64_t rem_aus = len / cfg_.au_size;
        if (start_au + rem_aus > UINT32_MAX)
            return false;

        bool has_overlay = (snap_gen == kGenInfinity) &&
                           (sub_au_active_.load(std::memory_order_acquire) > 0);
        if (!has_overlay) {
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

    if (!valid_byte_range(obj_id, byte_off, len))
        return false;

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
            apply_sub_au_overlay(obj_id, lba_au, tmp.ptr);
        }

        std::memcpy(out + pos, tmp.bytes() + in_au, take);
        pos += take;
    }
    return true;
}

void Store::apply_sub_au_overlay(
    uint32_t obj_id, uint32_t lba_au, void* buf
) const {
    std::lock_guard<std::mutex> lk(sub_au_mu_);
    auto it =
        sub_au_cache_.find((static_cast<uint64_t>(obj_id) << 32) | lba_au);
    if (it == sub_au_cache_.end()) {
        return;
    }
    auto* out = static_cast<uint8_t*>(buf);
    uint32_t slices_per_au = cfg_.au_size / kBlockAlign;
    for (uint32_t s = 0; s < slices_per_au; ++s) {
        if (it->second.test(s)) {
            std::memcpy(
                out + static_cast<size_t>(s) * kBlockAlign,
                it->second.data.data() + static_cast<size_t>(s) * kBlockAlign,
                kBlockAlign
            );
        }
    }
}

void Store::read_bytes_async(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    std::function<void(bool ok)> cb, uint64_t snap_gen
) {
    if (!q || len == 0 || (byte_off % kBlockAlign) != 0 ||
        (len % kBlockAlign) != 0 || !valid_byte_range(obj_id, byte_off, len)) {
        cb(false);
        return;
    }
    // Direct I/O needs an aligned destination. Let read_async merge
    // contiguous PBAs and split holes, staging slots and fragmented runs.
    if (byte_off % cfg_.au_size == 0 && len % cfg_.au_size == 0 &&
        reinterpret_cast<uintptr_t>(buf) % kBlockAlign == 0 &&
        len / cfg_.au_size <= UINT16_MAX &&
        (snap_gen != kGenInfinity ||
         sub_au_active_.load(std::memory_order_acquire) == 0)) {
        read_async(
            q, obj_id, static_cast<uint32_t>(byte_off / cfg_.au_size), buf,
            static_cast<uint16_t>(len / cfg_.au_size), std::move(cb), snap_gen
        );
        return;
    }
    (void)run_async_read_bytes(
        q, obj_id, byte_off, buf, len, std::move(cb), snap_gen
    );
    rawstd::DetachedTask::rethrow_if_pending();
}

rawstd::DetachedTask Store::run_async_read_bytes(
    AsyncIoQueue* q, uint32_t obj_id, uint64_t byte_off, void* buf, size_t len,
    std::function<void(bool ok)> cb, uint64_t snap_gen
) {
    bool ok = true;
    try {
        auto* out = static_cast<uint8_t*>(buf);
        AlignedBuffer tmp(cfg_.au_size, kBlockAlign);
        size_t pos = 0;
        while (pos < len) {
            uint64_t cur_off = byte_off + pos;
            uint64_t au_off = (cur_off / cfg_.au_size) * cfg_.au_size;
            uint32_t lba_au = static_cast<uint32_t>(au_off / cfg_.au_size);
            uint32_t in_au = static_cast<uint32_t>(cur_off - au_off);
            uint32_t take = static_cast<uint32_t>(
                std::min<size_t>(len - pos, cfg_.au_size - in_au)
            );

            AsyncOpAwaitable op;
            read_async(
                q, obj_id, lba_au, tmp.ptr, 1,
                [&op](bool result) { op.complete(result ? 0 : -EIO); }, snap_gen
            );
            if (co_await op != 0) {
                ok = false;
                break;
            }
            if (snap_gen == kGenInfinity) {
                apply_sub_au_overlay(obj_id, lba_au, tmp.ptr);
            }
            std::memcpy(out + pos, tmp.bytes() + in_au, take);
            pos += take;
        }
    } catch (...) {
        ok = false;
    }
    cb(ok);
    co_return;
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
                const uint16_t max_run = static_cast<uint16_t>(
                    std::min<uint64_t>(UINT16_MAX, UINT32_MAX / cfg_.au_size)
                );
                while (run < max_run && i + run < op.len_aus) {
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
                const uint16_t max_run = static_cast<uint16_t>(
                    std::min<uint64_t>(UINT16_MAX, UINT32_MAX / cfg_.au_size)
                );
                while (run < max_run && i + run < len_aus) {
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

std::vector<std::unique_lock<RmwMutex>>
Store::lock_rmw_range(uint32_t obj_id, uint32_t lba, uint16_t count) {
    // Acquire each stripe once, in ascending order even on wraparound.
    const size_t first = rmw_stripe(obj_id, lba);
    const size_t n = std::min<size_t>(count, kNumRmwLocks);
    const size_t end = first + n;
    std::vector<std::unique_lock<RmwMutex>> guards;
    guards.reserve(n);
    for (size_t i = kNumRmwLocks; i < end; ++i)
        guards.emplace_back(rmw_locks_[i - kNumRmwLocks]);
    for (size_t i = first; i < std::min(end, kNumRmwLocks); ++i)
        guards.emplace_back(rmw_locks_[i]);
    return guards;
}

bool Store::swap_write(
    uint64_t tx_id, uint32_t obj_id, uint32_t lba_au, const void* new_buf,
    uint16_t len_aus, void* out_delta_buf
) {
    if (len_aus == 0)
        return false;
    auto guards = lock_rmw_range(obj_id, lba_au, len_aus);

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    AlignedBuffer old_buf(nbytes, kBlockAlign);
    if (!read_bytes(
            obj_id, static_cast<uint64_t>(lba_au) * cfg_.au_size, old_buf.ptr,
            nbytes
        ))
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
    auto guards = lock_rmw_range(obj_id, lba_au, len_aus);

    size_t nbytes = static_cast<size_t>(len_aus) * cfg_.au_size;
    AlignedBuffer p_buf(nbytes, kBlockAlign);
    if (!read_bytes(
            obj_id, static_cast<uint64_t>(lba_au) * cfg_.au_size, p_buf.ptr,
            nbytes
        ))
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
                        staged_seq_.load(std::memory_order_acquire),
                        /*reclaim_quarantine=*/true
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

            const auto ordinal = tx_vec.empty() ? 1 : tx_vec.back().ordinal + 1;
            tx_vec.push_back({obj_id, cur_lba, r.pba, r.len, dhash, ordinal});

            MetaRecord rec{};
            rec.op = static_cast<uint8_t>(MetaOp::PREPARE);
            rec.len_aus = r.len;
            rec.obj_id = obj_id;
            rec.lba_au = cur_lba;
            rec.pba_au = r.pba;
            rec.aux0 = tx_id;
            rec.aux1 = ordinal;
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
    // Drain acknowledged slices before replacing the entire AU. A drain
    // serializes with the RMW stripe and invalidates outstanding async reads.
    if (!flush_sub_au_cache())
        return false;
    wait_if_compact_quiesced();
    WriteGuard lk(mu_);
    auto it = pending_txs_.find(tx_id);
    if (it == pending_txs_.end())
        return false;

    // A concurrent partial write may have arrived after the drain.
    // Leave the transaction pending so a retry can drain it safely.
    if (sub_au_active_.load(std::memory_order_acquire)) {
        std::lock_guard<std::mutex> cache_lock(sub_au_mu_);
        for (const auto& ext : it->second) {
            uint64_t key =
                (static_cast<uint64_t>(ext.obj_id) << 32) | ext.lba_au;
            for (uint32_t i = 0; i < ext.len_aus; ++i)
                if (sub_au_cache_.contains(key + i))
                    return false;
        }
    }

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
    if (snap_gen > 0xFFFEu)
        return false;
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

    const auto previous = obj.compact_bytes();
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

bool Store::should_auto_compact() const {
    if (meta_chain_.size() < 3)
        return false;
    ReadGuard lk(mu_);
    const uint64_t est_live_bytes = compact_bytes_;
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

bool Store::has_pending_quarantine() const {
    ReadGuard lk(mu_);
    return !quarantine_.empty();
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
    bool last_ok, uint64_t done_seq, std::function<void(bool)> leader_cb,
    bool did_fsync
) {
    std::vector<std::function<void(bool)>> ready;
    if (leader_cb)
        ready.push_back(std::move(leader_cb));
    AsyncFlushWaiter next_leader{};
    AsyncIoQueue* next_q = nullptr;
    bool start_next = false;
    bool run_sync_next = false;

    {
        std::lock_guard<std::mutex> lk(flush_lane_mu_);
        std::vector<AsyncFlushWaiter> still_waiting;
        for (auto& w : async_flush_waiters_) {
            bool seq_done =
                !w.do_fsync || (did_fsync && w.want_seq <= done_seq);
            bool drain_done =
                !w.drain_sub_au ||
                sub_au_active_.load(std::memory_order_acquire) == 0;
            if (!last_ok || (seq_done && drain_done)) {
                ready.push_back(std::move(w.cb));
            } else {
                still_waiting.push_back(std::move(w));
            }
        }
        async_flush_waiters_.clear();
        if (!still_waiting.empty()) {
            next_leader = std::move(still_waiting.front());
            for (size_t i = 1; i < still_waiting.size(); ++i) {
                async_flush_waiters_.push_back(std::move(still_waiting[i]));
            }
            next_q = active_flush_q_;
            active_flush_thread_ = std::this_thread::get_id();
            start_next = next_q != nullptr;
            run_sync_next = next_q == nullptr;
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
        start_async_flush_wave(
            next_q, next_leader.do_fsync, next_leader.drain_sub_au,
            std::move(next_leader.cb)
        );
    } else if (run_sync_next) {
        bool ok = last_ok;
        uint64_t next_done_seq = done_seq;
        try {
            SyncAsyncQueueAdapter q(dev_);
            if (next_leader.drain_sub_au) {
                auto drain_task = flush_sub_au_cache_async(&q);
                if (!drain_task.done())
                    std::terminate();
                ok = drain_task.get();
            }
            if (ok) {
                auto task = flush_wave(
                    &q, next_leader.do_fsync, next_done_seq,
                    /*allow_auto_compact=*/true
                );
                if (!task.done())
                    std::terminate();
                ok = task.get();
            }
        } catch (...) {
            ok = false;
        }
        release_flush_lane(
            ok, next_done_seq, std::move(next_leader.cb), next_leader.do_fsync
        );
    }
}

void Store::collect_staging_data_reqs(
    StagingBuffer& flushing, std::vector<IoRequest>& reqs
) const {
    // Limit individual data writes to 1 MiB for 4 KiB AUs. Keep the
    // staging capacity and the metadata batch unchanged.
    const uint32_t max_run =
        cfg_.au_size == kBlockAlign ? (1u << 20) / kBlockAlign : kStagingSlots;
    uint32_t s = 0;
    while (s < flushing.used) {
        uint32_t pba = flushing.slot_to_pba[s];
        if (pba == kInvalidPba) {
            ++s;
            continue;
        }
        uint32_t run = 1;
        while (run < max_run && s + run < flushing.used &&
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

bool Store::submit_pending_io(
    bool do_fsync, uint64_t want_seq, bool reclaim_quarantine
) {
    if (do_fsync && want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq &&
        (!reclaim_quarantine || !has_pending_quarantine())) {
        return true;
    }

    if (!acquire_sync_flush_lane(do_fsync && !reclaim_quarantine, want_seq)) {
        return true;
    }

    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq, do_fsync};
    SyncAsyncQueueAdapter q(dev_);
    auto task = flush_wave(&q, do_fsync, done_seq, /*allow_auto_compact=*/true);
    if (!task.done())
        std::terminate();
    try {
        ok = task.get();
    } catch (...) {
        ok = false;
    }
    return ok;
}

rawstd::Task<bool> Store::flush_wave(
    AsyncIoQueue* q, bool do_fsync, uint64_t& done_seq, bool allow_auto_compact
) {
    if (!do_fsync && allow_auto_compact && meta_chain_.size() >= 3) {
        do_fsync = true;
    }

    for (;;) {
        uint8_t flushing_idx = 0;
        bool was_retry = false;
        bool nothing_to_write = false;
        uint64_t prev_lsn_if_empty = 0;
        uint64_t batch_seq = 0;
        bool needs_quarantine_barrier = false;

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
                    needs_quarantine_barrier =
                        !quarantine_.empty() &&
                        quarantine_.front().free_after_lsn > reusable_lsn_;
                } else {
                    flushing_idx = active_staging_;
                    active_staging_ ^= 1;
                    staging_[active_staging_].slot_cursor.store(
                        next_reserved_slots_, std::memory_order_relaxed
                    );
                    next_reserved_slots_ = 0;
                    staging_generation_.fetch_add(1, std::memory_order_release);
                }
            }
        }

        if (nothing_to_write) {
            if (do_fsync) {
                uint64_t barrier_lsn = prev_lsn_if_empty;
                MetaLogCheckpoint cp = save_meta_log_checkpoint();
                std::vector<IoRequest> reqs;
                std::vector<AlignedBuffer> owned_meta_bufs;
                meta_io_buf_in_reqs_ = false;
                try {
                    if (needs_quarantine_barrier) {
                        if (!enqueue_meta_batch(
                                kBatchFlagNormal, nullptr, 0, 0,
                                owned_meta_bufs, reqs, barrier_lsn
                            )) {
                            rollback_meta_log_checkpoint(cp);
                            co_return false;
                        }
                        AsyncOpAwaitable op;
                        q->submit_batch(reqs, [&op](int err) {
                            op.complete(err);
                        });
                        if (co_await op != 0) {
                            rollback_meta_log_checkpoint(cp);
                            co_return false;
                        }
                    }
                    AsyncOpAwaitable op;
                    q->fsync([&op](int err) { op.complete(err); });
                    if (co_await op != 0) {
                        rollback_meta_log_checkpoint(cp);
                        co_return false;
                    }
                } catch (...) {
                    rollback_meta_log_checkpoint(cp);
                    co_return false;
                }
                WriteGuard lk(mu_);
                stats_.flushes_total++;
                if (needs_quarantine_barrier)
                    reusable_lsn_ = std::max(reusable_lsn_, durable_lsn_);
                durable_lsn_ = barrier_lsn;
                uint64_t prev_flushed =
                    flushed_seq_.load(std::memory_order_relaxed);
                if (batch_seq > prev_flushed) {
                    flushed_seq_.store(batch_seq, std::memory_order_release);
                }
                done_seq = flushed_seq_.load(std::memory_order_relaxed);
                drain_quarantine();
            }
            co_return true;
        }

        auto& flushing = staging_[flushing_idx];
        while (flushing.writers_in_flight.load(std::memory_order_acquire) > 0) {
            std::this_thread::yield();
        }
        if (do_fsync) {
            ReadGuard lk(mu_);
            const auto& other = staging_[active_staging_];
            if (other.min_seq > 0) {
                batch_seq = other.min_seq - 1;
            } else {
                batch_seq = staged_seq_.load(std::memory_order_acquire);
            }
        }

        MetaLogCheckpoint cp = save_meta_log_checkpoint();
        auto fail_and_retain = [&]() -> bool {
            rollback_meta_log_checkpoint(cp);
            retry_flushing_idx_ = static_cast<int8_t>(flushing_idx);
            return false;
        };
        bool more_staged_after_retry = false;
        try {
            std::vector<IoRequest> reqs;
            std::vector<AlignedBuffer> owned_meta_bufs;
            meta_io_buf_in_reqs_ = false;
            collect_staging_data_reqs(flushing, reqs);

            uint64_t batch_lsn = (next_lsn_ > 1) ? (next_lsn_ - 1) : 0;
            bool wrote_meta_batch = false;
            if (!flushing.meta.empty() || !reqs.empty()) {
                const uint32_t max_records =
                    max_normal_records_per_batch(seg_bytes_);
                size_t off = 0;
                do {
                    uint32_t count = static_cast<uint32_t>(std::min<size_t>(
                        max_records, flushing.meta.size() - off
                    ));
                    // Replay validates a whole batch. Keep consecutive staged
                    // PUTs together so a fragmented write cannot be torn.
                    // At most kStagingSlots such records fit in a wave.
                    if (off + count < flushing.meta.size()) {
                        auto staged_put = [&](size_t i) {
                            const auto& rec = flushing.meta[i];
                            return static_cast<MetaOp>(rec.op) == MetaOp::PUT &&
                                   flushing.find_pba(rec.pba_au);
                        };
                        while (count > 1 && staged_put(off + count) &&
                               staged_put(off + count - 1))
                            --count;
                    }
                    const MetaRecord* batch_records =
                        count == 0 ? nullptr : flushing.meta.data() + off;
                    if (!enqueue_meta_batch(
                            kBatchFlagNormal, batch_records,
                            count * static_cast<uint32_t>(sizeof(MetaRecord)),
                            count, owned_meta_bufs, reqs, batch_lsn
                        )) {
                        co_return fail_and_retain();
                    }
                    wrote_meta_batch = true;
                    off += count;
                } while (off < flushing.meta.size());
                assign_quarantine_lsn(flushing_idx, batch_lsn);
            }

            for (const auto& om : flushing.obj_metas) {
                std::vector<uint8_t> payload(
                    sizeof(ObjMetaHeader) + om.blob.size()
                );
                ObjMetaHeader oh{
                    om.obj_id, static_cast<uint32_t>(om.blob.size())
                };
                std::memcpy(payload.data(), &oh, sizeof(oh));
                if (!om.blob.empty()) {
                    const size_t blob_offset = sizeof(oh);
                    std::memcpy(
                        payload.data() + blob_offset, om.blob.data(),
                        om.blob.size()
                    );
                }
                if (!enqueue_meta_batch(
                        kBatchFlagObjMeta, payload.data(),
                        static_cast<uint32_t>(payload.size()), 1,
                        owned_meta_bufs, reqs, batch_lsn
                    )) {
                    co_return fail_and_retain();
                }
                wrote_meta_batch = true;
            }

            bool need_empty_barrier = false;
            if (do_fsync && flushing.meta.empty() &&
                flushing.obj_metas.empty() && reqs.empty()) {
                ReadGuard lk(mu_);
                need_empty_barrier =
                    !quarantine_.empty() &&
                    quarantine_.front().free_after_lsn > reusable_lsn_;
            }
            if (need_empty_barrier) {
                if (!enqueue_meta_batch(
                        kBatchFlagNormal, nullptr, 0, 0, owned_meta_bufs, reqs,
                        batch_lsn
                    )) {
                    co_return fail_and_retain();
                }
                wrote_meta_batch = true;
            }

            {
                AsyncOpAwaitable op;
                q->submit_batch(reqs, [&op](int err) { op.complete(err); });
                if (co_await op != 0)
                    co_return fail_and_retain();
            }
            if (do_fsync) {
                AsyncOpAwaitable op;
                q->fsync([&op](int err) { op.complete(err); });
                if (co_await op != 0)
                    co_return fail_and_retain();
            }
            {
                WriteGuard lk(mu_);
                flushing.clear();
                retry_flushing_idx_ = -1;
                stats_.meta_batches++;
                if (do_fsync) {
                    stats_.flushes_total++;
                    if (wrote_meta_batch)
                        reusable_lsn_ = std::max(reusable_lsn_, durable_lsn_);
                    durable_lsn_ = batch_lsn;
                    uint64_t prev_flushed =
                        flushed_seq_.load(std::memory_order_relaxed);
                    if (batch_seq > prev_flushed) {
                        flushed_seq_.store(
                            batch_seq, std::memory_order_release
                        );
                    }
                    done_seq = flushed_seq_.load(std::memory_order_relaxed);
                    drain_quarantine();
                }
                if (was_retry && !staging_[active_staging_].is_empty()) {
                    more_staged_after_retry = true;
                }
            }
        } catch (...) {
            co_return fail_and_retain();
        }

        if (more_staged_after_retry)
            continue;

        if (do_fsync && allow_auto_compact && should_auto_compact()) {
            if (!co_await compact_oldest_meta_seg(q))
                co_return false;
        }
        co_return true;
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
    uint64_t want_seq = staged_seq_.load(std::memory_order_acquire);
    if (sub_au_active_.load(std::memory_order_acquire) == 0 && want_seq > 0 &&
        flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
        cb(true);
        return;
    }
    submit_async(
        q, /*do_fsync=*/true, /*drain_sub_au=*/true, want_seq, std::move(cb)
    );
}

void Store::submit_async(
    AsyncIoQueue* q, bool do_fsync, bool drain_sub_au, uint64_t want_seq,
    std::function<void(bool)> cb
) {
    bool already_flushed = false;
    {
        std::lock_guard<std::mutex> lk(flush_lane_mu_);
        if (do_fsync && drain_sub_au &&
            sub_au_active_.load(std::memory_order_acquire) == 0 &&
            want_seq > 0 &&
            flushed_seq_.load(std::memory_order_acquire) >= want_seq) {
            already_flushed = true;
        } else if (flush_in_progress_) {
            async_flush_waiters_.push_back(
                {want_seq, q, do_fsync, drain_sub_au, std::move(cb)}
            );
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
    start_async_flush_wave(q, do_fsync, drain_sub_au, std::move(cb));
}

bool Store::enqueue_meta_batch(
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
        const size_t record_offset = sizeof(lhdr);
        std::memcpy(lbuf.bytes() + record_offset, &lrec, sizeof(lrec));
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

    AlignedBuffer* mbuf = nullptr;
    if (!meta_io_buf_in_reqs_) {
        if (meta_io_buf_.size < batch_bytes)
            meta_io_buf_ = AlignedBuffer(batch_bytes, kBlockAlign);
        std::memset(meta_io_buf_.ptr, 0, batch_bytes);
        mbuf = &meta_io_buf_;
        meta_io_buf_in_reqs_ = true;
    } else {
        owned_bufs.emplace_back(batch_bytes, kBlockAlign);
        mbuf = &owned_bufs.back();
    }
    MetaBatchHeader hdr{};
    hdr.magic = kMetaBatchMagic;
    hdr.lsn = blsn;
    hdr.durable_lsn = cur_durable;
    hdr.record_count = record_count;
    hdr.total_bytes = batch_bytes;
    hdr.flags = flags;
    hdr.header_and_body_hash = compute_batch_hash(hdr, payload, payload_bytes);
    std::memcpy(mbuf->bytes(), &hdr, sizeof(hdr));
    if (payload_bytes > 0 && payload) {
        const size_t payload_offset = sizeof(hdr);
        std::memcpy(mbuf->bytes() + payload_offset, payload, payload_bytes);
    }
    reqs.push_back(
        {IoRequest::Op::WRITE, seg_to_disk_offset(cur_seg) + meta_head_off_,
         batch_bytes, mbuf->ptr}
    );
    meta_head_off_ += batch_bytes;
    out_batch_lsn = blsn;
    return true;
}

rawstd::DetachedTask Store::run_async_flush_wave(
    AsyncIoQueue* q, bool do_fsync, bool drain_sub_au,
    std::function<void(bool)> cb
) {
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    bool ok = false;
    try {
        ok = true;
        if (drain_sub_au) {
            ok = co_await flush_sub_au_cache_async(q);
        }
        if (ok) {
            ok = co_await flush_wave(
                q, do_fsync, done_seq, /*allow_auto_compact=*/true
            );
        }
    } catch (...) {
        ok = false;
    }
    release_flush_lane(ok, done_seq, std::move(cb), do_fsync);
}

void Store::start_async_flush_wave(
    AsyncIoQueue* q, bool do_fsync, bool drain_sub_au,
    std::function<void(bool)> cb
) {
    (void)run_async_flush_wave(q, do_fsync, drain_sub_au, std::move(cb));
    rawstd::DetachedTask::rethrow_if_pending();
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

bool Store::write_superblock() {
    Superblock sb = make_superblock(meta_chain_.front());

    AlignedBuffer blk(kBlockAlign, kBlockAlign);
    std::memcpy(blk.ptr, &sb, sizeof(sb));
    uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;
    return dev_->pwrite_exact(slot_off, blk.ptr, kBlockAlign);
}

bool Store::write_recovery_barrier() {
    const uint64_t recovered_lsn = next_lsn_ - 1;
    if (!dev_->flush())
        return false;
    durable_lsn_ = recovered_lsn;
    std::vector<AlignedBuffer> owned_bufs;
    std::vector<IoRequest> reqs;
    uint64_t barrier_lsn = 0;
    meta_io_buf_in_reqs_ = false;
    if (!enqueue_meta_batch(
            kBatchFlagNormal, nullptr, 0, 0, owned_bufs, reqs, barrier_lsn
        )) {
        return false;
    }
    if (reqs.size() == 2) {
        // Rollover emits [link, barrier]. A lost link can leave a valid
        // batch at the same LSN in the target segment. Persist the new
        // head before making the link reachable.
        const auto& head = reqs.back();
        if (!dev_->pwrite_exact(head.offset, head.buf, head.length) ||
            !dev_->flush())
            return false;
        reqs.pop_back();
    }
    if (!dev_->submit_batch(reqs) || !dev_->flush())
        return false;

    durable_lsn_ = barrier_lsn;
    reusable_lsn_ = recovered_lsn;
    return true;
}

bool Store::compact_meta_log() {
    (void)acquire_sync_flush_lane(/*piggyback=*/false, 0);
    bool ok = false;
    uint64_t done_seq = flushed_seq_.load(std::memory_order_acquire);
    LaneReleaseGuard lane_guard{this, ok, done_seq, true};
    SyncAsyncQueueAdapter q(dev_);

    try {
        auto flush_task = flush_wave(
            &q, /*do_fsync=*/true, done_seq, /*allow_auto_compact=*/false
        );
        if (!flush_task.done())
            std::terminate();
        if (!flush_task.get())
            return false;

        size_t to_compact =
            (meta_chain_.size() > 1) ? (meta_chain_.size() - 1) : 0;
        for (size_t i = 0; i < to_compact; ++i) {
            bool skipped_dirty = false;
            auto compact_task = compact_oldest_meta_seg(
                &q, /*force_quiesce=*/true, &skipped_dirty
            );
            if (!compact_task.done())
                std::terminate();
            if (!compact_task.get())
                return false;
            if (skipped_dirty)
                break;
        }
    } catch (...) {
        return false;
    }
    ok = true;
    return true;
}

Store::FilteredMetaSeg
Store::parse_and_filter_meta_seg(const uint8_t* seg_data, uint64_t start_lsn) {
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
                seg_data, seg_bytes_, pos, expected_lsn, batch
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
    std::vector<MetaRecord> keep_recs;
    std::unordered_set<uint64_t> emitted_dense; // (obj_id << 32) | reg_idx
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
                        tit->second, rec.aux1, {}, &PendingTxExtent::ordinal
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
                    uint16_t birth = live.birth_gen, death;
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

rawstd::Task<bool> Store::compact_oldest_meta_seg(
    AsyncIoQueue* q, bool force_quiesce, bool* out_skipped_dirty
) {
    if (out_skipped_dirty)
        *out_skipped_dirty = false;
    if (meta_chain_.size() < 2)
        co_return true;

    bool dirty_now = false;
    {
        ReadGuard lk(mu_);
        dirty_now = !staging_[active_staging_].is_empty();
    }
    bool need_quiesce = force_quiesce || should_force_compact_quiesce();
    if (dirty_now && !need_quiesce) {
        if (out_skipped_dirty)
            *out_skipped_dirty = true;
        co_return true;
    }

    uint32_t old_seg = meta_chain_[0].seg_id;
    uint64_t start_lsn = meta_chain_[0].first_lsn;
    MetaSegEntry next_entry = meta_chain_[1];
    AlignedBuffer seg_buf(seg_bytes_, kBlockAlign);
    {
        AsyncOpAwaitable op;
        q->pread(
            seg_to_disk_offset(old_seg), seg_buf.ptr, seg_bytes_,
            [&op](int err) { op.complete(err); }
        );
        if (co_await op != 0)
            co_return false;
    }

    FilteredMetaSeg f = parse_and_filter_meta_seg(seg_buf.bytes(), start_lsn);
    if (f.corrupt)
        co_return false;
    std::unique_ptr<AsyncQuiesceGuard> quiesce_guard;
    if (f.skipped_dirty) {
        if (!need_quiesce) {
            if (out_skipped_dirty)
                *out_skipped_dirty = true;
            co_return true;
        }
        compact_quiesce_.store(true, std::memory_order_release);
        quiesce_guard = std::make_unique<AsyncQuiesceGuard>(this);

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
    uint64_t last_lsn = durable_lsn_;
    const uint32_t max_normal_per_batch =
        max_normal_records_per_batch(seg_bytes_);
    const uint32_t max_dense_per_batch =
        (std::min<uint32_t>(256 * 1024, seg_bytes_ - 2 * kBlockAlign) -
         static_cast<uint32_t>(sizeof(MetaBatchHeader))) /
        static_cast<uint32_t>(sizeof(CompactDenseRegion));

    std::vector<IoRequest> reqs;
    std::vector<AlignedBuffer> owned_bufs;
    meta_io_buf_in_reqs_ = false;
    for (size_t off = 0; off < f.coalesced_recs.size();
         off += max_normal_per_batch) {
        uint32_t cnt = static_cast<uint32_t>(std::min<size_t>(
            max_normal_per_batch, f.coalesced_recs.size() - off
        ));
        if (!enqueue_meta_batch(
                kBatchFlagNormal, f.coalesced_recs.data() + off,
                cnt * static_cast<uint32_t>(sizeof(MetaRecord)), cnt,
                owned_bufs, reqs, last_lsn
            )) {
            rollback_meta_log_checkpoint(cp);
            co_return false;
        }
    }
    for (size_t off = 0; off < f.keep_dense.size();
         off += max_dense_per_batch) {
        uint32_t cnt = static_cast<uint32_t>(
            std::min<uint32_t>(max_dense_per_batch, f.keep_dense.size() - off)
        );
        if (!enqueue_meta_batch(
                kBatchFlagDenseRegion, f.keep_dense.data() + off,
                cnt * static_cast<uint32_t>(sizeof(CompactDenseRegion)), cnt,
                owned_bufs, reqs, last_lsn
            )) {
            rollback_meta_log_checkpoint(cp);
            co_return false;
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
        if (!enqueue_meta_batch(
                kBatchFlagObjMeta, payload.data(),
                static_cast<uint32_t>(payload.size()), 1, owned_bufs, reqs,
                last_lsn
            )) {
            rollback_meta_log_checkpoint(cp);
            co_return false;
        }
    }

    if (!reqs.empty()) {
        {
            AsyncOpAwaitable op;
            q->submit_batch(reqs, [&op](int err) { op.complete(err); });
            if (co_await op != 0) {
                rollback_meta_log_checkpoint(cp);
                co_return false;
            }
        }
        AsyncOpAwaitable op;
        q->fsync([&op](int err) { op.complete(err); });
        if (co_await op != 0) {
            rollback_meta_log_checkpoint(cp);
            co_return false;
        }
    }

    AlignedBuffer sb_buf(kBlockAlign, kBlockAlign);
    Superblock sb = make_superblock(next_entry);
    std::memcpy(sb_buf.ptr, &sb, sizeof(sb));
    uint64_t slot_off = (sb.sb_seqno & 1) ? kBlockAlign : 0;
    {
        AsyncOpAwaitable op;
        q->pwrite(slot_off, sb_buf.ptr, kBlockAlign, [&op](int err) {
            op.complete(err);
        });
        if (co_await op != 0)
            co_return false;
    }
    {
        AsyncOpAwaitable op;
        q->fsync([&op](int err) { op.complete(err); });
        if (co_await op != 0)
            co_return false;
    }

    if (!reqs.empty())
        reusable_lsn_ = std::max(reusable_lsn_, last_lsn);

    meta_chain_.pop_front();
    assert(
        !meta_chain_.empty() && meta_chain_.front().seg_id == next_entry.seg_id
    );
    {
        WriteGuard lk(mu_);
        if (last_lsn > durable_lsn_)
            durable_lsn_ = last_lsn;
        free_meta_seg_locked(old_seg);
        stats_.meta_compactions++;
        stats_.dense_compactions += f.keep_dense.size();
    }
    co_return true;
}

Store::AsyncQuiesceGuard::~AsyncQuiesceGuard() {
    {
        std::lock_guard<std::mutex> lk(store->quiesce_mu_);
        store->compact_quiesce_.store(false, std::memory_order_release);
    }
    store->quiesce_cv_.notify_all();
}

static bool needs_data_hash(const MetaRecord& rec) {
    auto op = static_cast<MetaOp>(rec.op);
    return op == MetaOp::PUT || (op == MetaOp::PREPARE && rec.flags == 0);
}

Store::DataVerifyStatus
Store::verify_batch_data_hashes(const std::vector<MetaRecord>& recs) {
    for (const auto& rec : recs) {
        if (needs_data_hash(rec)) {
            size_t nbytes = static_cast<size_t>(rec.len_aus) * cfg_.au_size;
            AlignedBuffer tmp(nbytes, kBlockAlign);
            if (!dev_->pread_exact(
                    pba_to_disk_offset(rec.pba_au), tmp.ptr, nbytes
                ))
                return DataVerifyStatus::IoError;
            uint64_t actual = XXH3_64bits(tmp.ptr, nbytes);
            if (actual != rec.data_hash)
                return DataVerifyStatus::Mismatch;
        }
    }
    return DataVerifyStatus::Ok;
}

struct Store::ReplayState {
    std::unordered_map<uint32_t, std::vector<uint8_t>> deferred_obj_metas;
    std::unordered_set<uint32_t> known_generations;
    std::unordered_map<uint32_t, AdaptiveMap> early_commits;
};

bool Store::apply_replay_record(const MetaRecord& rec, ReplayState& state) {
    auto& deferred_obj_metas = state.deferred_obj_metas;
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

    // Compaction can move OBJ_CREATE and older snapshots behind COMMIT.
    // Until the first generation marker, all commits belong to one generation.
    // Only the last mapping per AU can survive that interval.
    auto resolve_generation = [&](ObjectState& obj, uint16_t gen) {
        if (!state.known_generations.insert(rec.obj_id).second)
            return;
        obj.cur_gen = gen;
        auto it = state.early_commits.find(rec.obj_id);
        if (it == state.early_commits.end())
            return;
        it->second.for_each_live([&](uint32_t lba, uint32_t pba, uint16_t len,
                                     uint16_t) {
            obj.live.set_range(lba, len, pba, gen, nullptr);
        });
        state.early_commits.erase(it);
    };

    auto op = static_cast<MetaOp>(rec.op);
    switch (op) {
    case MetaOp::OBJ_CREATE: {
        if (!rec.flags)
            state.early_commits.erase(rec.obj_id);
        auto& obj = ensure_obj(rec.obj_id, static_cast<uint32_t>(rec.aux1));
        resolve_generation(obj, static_cast<uint16_t>(rec.aux0));
        if (rec.aux0 > obj.cur_gen)
            obj.cur_gen = static_cast<uint16_t>(rec.aux0);
        break;
    }
    case MetaOp::OBJ_DELETE: {
        state.early_commits.erase(rec.obj_id);
        state.known_generations.erase(rec.obj_id);
        objects_.erase(rec.obj_id);
        deferred_obj_metas.erase(rec.obj_id);
        break;
    }
    case MetaOp::PUT: {
        auto& obj = ensure_obj(rec.obj_id, rec.lba_au + rec.len_aus);
        resolve_generation(obj, static_cast<uint16_t>(rec.aux0));
        apply_live_overwrite(
            obj, rec.lba_au, rec.len_aus, rec.pba_au,
            static_cast<uint16_t>(rec.aux0), false, 0
        );
        break;
    }
    case MetaOp::DISCARD: {
        auto early = state.early_commits.find(rec.obj_id);
        if (early != state.early_commits.end())
            early->second.clear_range(rec.lba_au, rec.len_aus, nullptr);
        auto it = objects_.find(rec.obj_id);
        if (it != objects_.end()) {
            apply_live_discard(it->second, rec.lba_au, rec.len_aus, false, 0);
        }
        break;
    }
    case MetaOp::PREPARE: {
        // A crash before superblock publication can expose both copies.
        // A committed extent must never overwrite and quarantine itself.
        auto& extents = pending_txs_[rec.aux0];
        auto pos = std::ranges::lower_bound(
            extents, rec.aux1, {}, &PendingTxExtent::ordinal
        );
        // Unnumbered PREPARE records retain their journal order.
        while (pos != extents.end() && pos->ordinal == rec.aux1) {
            if (pos->pba_au == rec.pba_au)
                return pos->obj_id == rec.obj_id && pos->lba_au == rec.lba_au &&
                       pos->len_aus == rec.len_aus &&
                       pos->data_hash == rec.data_hash;
            if (rec.aux1)
                return false;
            ++pos;
        }
        extents.insert(
            pos, {rec.obj_id, rec.lba_au, rec.pba_au, rec.len_aus,
                  rec.data_hash, rec.aux1}
        );
        break;
    }
    case MetaOp::COMMIT: {
        auto it = pending_txs_.find(rec.aux0);
        if (it != pending_txs_.end()) {
            for (const auto& ext : it->second) {
                if (!state.known_generations.contains(ext.obj_id)) {
                    state.early_commits[ext.obj_id].set_range(
                        ext.lba_au, ext.len_aus, ext.pba_au, 0, nullptr
                    );
                    continue;
                }
                auto oit = objects_.find(ext.obj_id);
                if (oit != objects_.end()) {
                    apply_live_overwrite(
                        oit->second, ext.lba_au, ext.len_aus, ext.pba_au,
                        oit->second.cur_gen, false, 0
                    );
                }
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
        if (!rec.flags)
            resolve_generation(obj, static_cast<uint16_t>(rec.aux0));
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
                    obj.deadlists.erase(sg);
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
    return true;
}

bool Store::replay_meta_log(const Superblock& sb) {
    recovery_barrier_needed_ = true;
    replay_io_error_ = false;
    if (sb.meta_tail_seg >= total_segments_)
        return false;

    struct ParsedBatch {
        uint64_t lsn;
        uint64_t durable_lsn;
        uint32_t seg_id;
        uint32_t next_off;
        uint32_t flags;
        uint32_t linked_next_seg = kInvalidSeg;
        bool needs_verification = false;
        std::vector<MetaRecord> recs;
        std::vector<CompactDenseRegion> dense;
        PendingObjMeta obj_meta;
    };
    std::deque<ParsedBatch> pending;
    uint64_t proven_durable = 0;
    uint64_t last_barrier = 0;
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
        case MetaOp::PREPARE:
        case MetaOp::COMPACT_LIVE:
            return retain_range(rec.pba_au, rec.len_aus);
        case MetaOp::COMPACT_HIST:
            return retain_range(rec.pba_au, 1);
        default:
            return true;
        }
    };

    auto apply_front = [&]() {
        auto& b = pending.front();
        if (b.flags == kBatchFlagNormal) {
            for (const auto& rec : b.recs) {
                if (!retain_record(rec))
                    return false;
                if (!apply_replay_record(rec, state))
                    return false;
            }
        } else if (b.flags == kBatchFlagDenseRegion) {
            for (const auto& dr : b.dense) {
                for (uint32_t pba : dr.pba) {
                    if (pba != kInvalidPba && !retain_range(pba, 1))
                        return false;
                }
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
                it->second.meta_blob = std::move(b.obj_meta.blob);
                deferred_obj_metas.erase(b.obj_meta.obj_id);
            } else {
                deferred_obj_metas[b.obj_meta.obj_id] =
                    std::move(b.obj_meta.blob);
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
        recovery_barrier_needed_ =
            !(b.flags == kBatchFlagNormal && b.recs.empty() &&
              b.durable_lsn + 1 == b.lsn);
        pending.pop_front();
        return true;
    };

    meta_chain_.clear();

    AlignedBuffer seg_buf(seg_bytes_, kBlockAlign);
    uint32_t cur_seg = sb.meta_tail_seg;
    uint64_t expected_lsn = sb.meta_tail_lsn;
    std::unordered_set<uint32_t> visited_segs;

    while (cur_seg < total_segments_ && visited_segs.insert(cur_seg).second) {
        meta_chain_.push_back({cur_seg, expected_lsn});
        if (!dev_->pread_exact(
                seg_to_disk_offset(cur_seg), seg_buf.ptr, seg_bytes_
            ))
            return false;

        uint32_t pos = 0;
        uint32_t next_seg = kInvalidSeg;

        while (pos + kBlockAlign <= seg_bytes_) {
            DecodedMetaBatch batch;
            if (!decode_meta_batch(
                    seg_buf.bytes(), seg_bytes_, pos, expected_lsn, batch
                )) {
                // Replay uses point-in-time WAL semantics: an invalid batch
                // ends the journal, and recovery accepts the valid prefix
                // without applying any later suffix, even if that suffix
                // was acknowledged before durable metadata was corrupted.
                if (cur_seg == sb.meta_tail_seg && pos == 0 &&
                    sb.meta_tail_lsn > 1) {
                    return false; // A compacted tail's first batch had to be
                                  // durable before the superblock selected it.
                }
                break;
            }

            // A zero-record barrier ends its wave with FSYNC. No later
            // submission can precede that proof. A matching LSN alone
            // can belong to a discarded suffix after a torn journal.
            if (batch.hdr.durable_lsn < last_barrier)
                break;
            if (batch.hdr.flags == kBatchFlagNormal && !batch.hdr.record_count)
                last_barrier = batch.hdr.lsn;

            // Earlier proofs may already have released batches without a
            // data read. A contradictory proof cannot safely be replayed.
            if (batch.hdr.durable_lsn < proven_durable ||
                batch.hdr.durable_lsn >= batch.hdr.lsn)
                return false;
            proven_durable = batch.hdr.durable_lsn;
            auto& pb = pending.emplace_back();
            pb.lsn = batch.hdr.lsn;
            pb.durable_lsn = batch.hdr.durable_lsn;
            pb.seg_id = cur_seg;
            pb.next_off = pos + batch.hdr.total_bytes;
            pb.flags = batch.hdr.flags;
            if (batch.hdr.record_count > 0) {
                if (pb.flags == kBatchFlagNormal) {
                    pb.recs.assign(
                        batch.recs, batch.recs + batch.hdr.record_count
                    );
                    pb.needs_verification = std::any_of(
                        pb.recs.begin(), pb.recs.end(), needs_data_hash
                    );
                    if (static_cast<MetaOp>(pb.recs[0].op) ==
                        MetaOp::LINK_NEXT_SEG) {
                        next_seg = static_cast<uint32_t>(pb.recs[0].aux0);
                        pb.linked_next_seg = next_seg;
                    }
                } else if (pb.flags == kBatchFlagDenseRegion) {
                    pb.dense.assign(
                        batch.dense, batch.dense + batch.hdr.record_count
                    );
                }
            }
            if (pb.flags == kBatchFlagObjMeta) {
                pb.obj_meta.obj_id = batch.obj_meta.obj_id;
                pb.obj_meta.blob.assign(
                    batch.obj_meta_blob,
                    batch.obj_meta_blob + batch.obj_meta.blob_len
                );
            }

            // Only a PUT or PREPARE awaiting a durability proof can stop
            // replay. Preserve everything behind it in journal order.
            while (!pending.empty()) {
                const auto& front = pending.front();
                if (front.lsn > proven_durable && front.needs_verification)
                    break;
                if (!apply_front())
                    return false;
            }
            pos += batch.hdr.total_bytes;
            expected_lsn++;
            if (next_seg != kInvalidSeg)
                break;
        }

        if (next_seg == kInvalidSeg)
            break;
        cur_seg = next_seg;
    }

    // No later header can vouch for the remaining suffix.
    while (!pending.empty()) {
        auto status = verify_batch_data_hashes(pending.front().recs);
        if (status == DataVerifyStatus::IoError) {
            replay_io_error_ = true;
            return false;
        }
        if (status == DataVerifyStatus::Mismatch) {
            recovery_barrier_needed_ = true;
            break;
        }
        if (!apply_front())
            return false;
    }

    // A torn wave can start immediately after a complete barrier. If
    // later sectors survived beyond the gap, fence them before reusing
    // the missing LSN. Inspect only headers in the buffer already read;
    // never replay these records or follow their links.
    if (!recovery_barrier_needed_) {
        for (size_t off = final_off + kBlockAlign; off < seg_bytes_;
             off += kBlockAlign) {
            MetaBatchHeader hdr;
            std::memcpy(&hdr, seg_buf.bytes() + off, sizeof(hdr));
            if (hdr.magic == kMetaBatchMagic && hdr.lsn > final_lsn &&
                hdr.durable_lsn >= last_barrier) {
                recovery_barrier_needed_ = true;
                break;
            }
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

    // COMPACT_HIST can precede its SNAP_CREATE, so only the final
    // snapshot set determines whether a version still owns its PBA.
    for (auto& [_, obj] : objects_) {
        obj.deadlists.clear();
        std::vector<DeadlistEntry> obsolete;
        obj.history.for_each([&](uint32_t lba, uint32_t pba, uint16_t bgen,
                                 uint16_t dgen) {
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

    meta_head_off_ = final_off;
    next_lsn_ = final_lsn;
    durable_lsn_ = (final_lsn > 1) ? (final_lsn - 1) : 0;
    return true;
}

void Store::mark_recovered_range(uint32_t pba_au, uint16_t len_aus) {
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

void Store::rebuild_allocator_from_ram() {
    std::fill(used_bitmap_.begin(), used_bitmap_.end(), 0ULL);
    for (auto& s : segments_) {
        s.live_aus = 0;
        s.is_meta = false;
    }
    free_aus_ = total_data_aus_;

    for (const auto& entry : meta_chain_)
        mark_meta_segment(entry.seg_id);

    for (const auto& [obj_id, obj] : objects_) {
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint16_t) {
            mark_recovered_range(pba, len);
        });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint16_t, uint16_t) {
            mark_recovered_range(pba, 1);
        });
    }
    for (const auto& [tx_id, exts] : pending_txs_) {
        for (const auto& e : exts) {
            mark_recovered_range(e.pba_au, e.len_aus);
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

} // namespace rawlog
