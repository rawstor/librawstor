#pragma once

#include "types.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <unordered_map>
#include <vector>

namespace rawlog {

struct MapLookup {
    uint32_t pba = invalid_pba;
    uint32_t birth_gen = 0;
};

struct AdaptiveMapStats {
    uint64_t extent_regions = 0;
    uint64_t dense_regions = 0;
    uint64_t ram_bytes = 0;
};

// Adaptive per-chunk logical-to-physical map:
// Splits logical space into 256-AU regions (1 MiB at 4 KiB AU). Region
// descriptors are allocated on demand in 64-region pages. Each region starts as
// a sorted extent vector and promotes to a flat uint32_t[256] dense leaf once
// fragmented beyond dense_threshold.
// Dense leaves share a base generation and allocate deltas or full
// generations only when the values differ.
class AdaptiveMap {
public:
    explicit AdaptiveMap(uint32_t size_aus = 0);

    uint32_t size_aus() const { return size_aus_; }
    void resize_aus(uint32_t new_size_aus);

    MapLookup lookup(uint32_t lba_au) const;
    // Resolves [lba_au, lba_au + len_aus) into out_pbas with one region lookup
    // per 256-AU region (fast path for live multi-AU reads).
    void
    lookup_pbas(uint32_t lba_au, uint16_t len_aus, uint32_t* out_pbas) const;

    // Callbacks must not mutate this map. Physical ranges must exclude
    // invalid_pba. Invalid physical ranges throw std::out_of_range.
    // Overwrites [lba_au, lba_au + len_aus) with contiguous physical [pba_au,
    // pba_au + len_aus). For every previously mapped sub-range overwritten,
    // invokes:
    //   on_old(uint32_t old_lba, uint32_t old_pba, uint16_t old_len, uint32_t
    //   old_birth_gen)
    using OldRangeCb =
        std::function<void(uint32_t, uint32_t, uint16_t, uint32_t)>;
    void set_range(
        uint32_t lba_au, uint16_t len_aus, uint32_t pba_au, uint32_t birth_gen,
        const OldRangeCb& on_old
    );

    // Unmaps/discards [lba_au, lba_au + len_aus), reporting all previously
    // mapped sub-ranges to on_old and demoting completely empty dense regions
    // back to extent mode!
    void
    clear_range(uint32_t lba_au, uint16_t len_aus, const OldRangeCb& on_old);

    // Iterates over all mapped extents (coalesced within regions).
    using LiveRangeCb = std::function<void(
        uint32_t lba_au, uint32_t pba_au, uint16_t len_aus, uint32_t birth_gen
    )>;
    void for_each_live(const LiveRangeCb& cb) const;

    // Compact dense-region export/import for incremental meta-log compaction
    bool is_dense_region(uint32_t reg_idx) const;
    bool export_dense_region(
        uint32_t obj_id, uint32_t reg_idx, CompactDenseRegion& out
    ) const;
    bool import_dense_region(const CompactDenseRegion& in);

    // Releases per-AU birth_gen arrays across all dense leaves when no live
    // snapshots remain.
    void collapse_birth_gen(uint32_t uniform_gen);

    uint64_t compact_bytes() const { return compact_bytes_; }
    AdaptiveMapStats stats() const;

private:
    struct Extent {
        uint16_t off; // 0..255 within region
        uint16_t len; // 1..256
        uint32_t pba;
        uint32_t birth_gen;
    };

    struct DenseLeaf {
        uint32_t pba[region_aus];
        uint32_t base_gen = 0;
        std::unique_ptr<uint8_t[]>
            delta_gen; // 256 B when all gens in [base_gen, base_gen + 255]
        std::unique_ptr<uint32_t[]>
            wide_gen; // 1024 B fallback when gen spread > 255

        DenseLeaf();
        uint32_t get_gen(uint16_t idx) const;
        void prepare_gen(uint32_t gen);
        void set_gen(uint16_t idx, uint32_t gen);
        void promote_to_wide();
    };

    struct Region {
        std::vector<Extent> extents;
        std::unique_ptr<DenseLeaf> dense;

        bool is_dense() const { return dense != nullptr; }
        void promote_to_dense();
        uint64_t compact_bytes() const {
            // Keep the existing 256-byte estimate per nonempty extent region.
            return is_dense() ? sizeof(CompactDenseRegion)
                              : (extents.empty() ? 0 : 256);
        }
    };

    static constexpr uint32_t regions_per_page = 64;
    // Direct-indexed page table covers up to 4096 * 64 * 256 AUs (256 GiB at
    // 4 KiB AU) without hashing; sparse offsets above this use overflow_pages_.
    static constexpr uint32_t direct_page_limit = 4096;
    using RegionPage = std::array<Region, regions_per_page>;

    uint32_t size_aus_ = 0;
    uint64_t compact_bytes_ = 0;
    std::vector<std::unique_ptr<RegionPage>> direct_pages_;
    std::unordered_map<uint32_t, RegionPage> overflow_pages_;

    Region* find_region(uint32_t reg_idx);
    const Region* find_region(uint32_t reg_idx) const;
    Region& get_or_create_region(uint32_t reg_idx);
    void erase_region_if_empty(uint32_t reg_idx);
};

} // namespace rawlog
