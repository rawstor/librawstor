#include <rawlogstore/store.hpp>

#include "store_internal.hpp"

#include "test_hooks.hpp"

#include <stdexcept>

#include <utility>

#ifdef RAWLOG_TESTING

namespace rawlog {
namespace test_hooks {

namespace {
RmwLockHook rmw_lock_contended_hook;
}

void set_rmw_lock_contended_hook(RmwLockHook hook) {
    rmw_lock_contended_hook = std::move(hook);
}

void rmw_lock_contended() {
    if (rmw_lock_contended_hook) {
        rmw_lock_contended_hook();
    }
}

} // namespace test_hooks

// Called by stats() at stable test checkpoints with the store lock held.
// Reconstruct ownership independently of allocation and replay helpers.
void Store::Impl::check_allocator() const {
    std::vector<uint64_t> owned(used_bitmap_.size());
    std::vector<uint32_t> counts(total_segments_);
    std::vector<bool> meta(total_segments_);
    auto claim = [&](uint32_t start, uint32_t len) {
        if (!len || start >= total_data_aus_ || len > total_data_aus_ - start)
            throw std::logic_error("invalid physical extent");
        for (uint32_t p = start; p < start + len; ++p) {
            auto& word = owned[p / 64];
            const auto bit = 1ULL << (p % 64);
            if (word & bit)
                throw std::logic_error("duplicate PBA " + std::to_string(p));
            word |= bit;
            ++counts[p / cfg_.seg_aus];
        }
    };
    for (const auto& entry : meta_chain_) {
        if (entry.seg_id >= total_segments_)
            throw std::logic_error("invalid META segment");
        meta[entry.seg_id] = true;
        claim(entry.seg_id * cfg_.seg_aus, cfg_.seg_aus);
    }
    for (const auto& [id, obj] : objects_) {
        obj.live.for_each_live([&](uint32_t, uint32_t pba, uint16_t len,
                                   uint32_t) { claim(pba, len); });
        obj.history.for_each([&](uint32_t, uint32_t pba, uint32_t, uint32_t) {
            claim(pba, 1);
        });
    }
    for (const auto* runs : pending_direct_runs_)
        for (size_t i = 0; i < runs->size(); ++i)
            claim((*runs)[i].pba, (*runs)[i].len);
    uint64_t quarantined = 0;
    for (const auto& run : quarantine_) {
        claim(run.pba, run.len);
        quarantined += run.len;
    }
    if (owned != used_bitmap_ || quarantined != quarantined_aus_)
        throw std::logic_error("allocator bitmap or quarantine mismatch");

    std::vector<bool> seen(total_segments_);
    uint32_t mask = 0, visited = 0, free_segments = 0, free_aus = 0;
    for (uint32_t b = 0; b < num_buckets; ++b) {
        uint32_t prev = invalid_seg;
        for (auto s = bucket_head_[b]; s != invalid_seg;
             s = segments_[s].next) {
            if (s >= total_segments_ || seen[s])
                throw std::logic_error("invalid or repeated bucket member");
            seen[s] = true;
            const auto& seg = segments_[s];
            if (seg.prev != prev || seg.bucket != b ||
                compute_seg_bucket(s) != b || seg.is_meta() != meta[s] ||
                seg.live_aus != counts[s])
                throw std::logic_error(
                    "inconsistent segment " + std::to_string(s)
                );
            if (!seg.is_meta() && seg.live_aus > 0 && seg.slab_class() >= 1 &&
                seg.slab_class() < num_slab_classes &&
                seg.free_slots != count_free_aligned_slots(s, seg.slab_class()))
                throw std::logic_error(
                    "inconsistent free_slots in segment " + std::to_string(s)
                );
            prev = s;
            ++visited;
            free_aus += cfg_.seg_aus - counts[s];
            free_segments += counts[s] == 0;
            mask |= 1u << b;
        }
    }
    if (visited != total_segments_ || mask != nonempty_bucket_mask_ ||
        free_segments != free_seg_count_ || free_aus != free_aus_)
        throw std::logic_error("allocator totals mismatch");
}
} // namespace rawlog

#endif
