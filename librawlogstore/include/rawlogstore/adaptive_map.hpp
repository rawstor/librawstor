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
    uint32_t pba = kInvalidPba;
    uint16_t birth_gen = 0;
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
// fragmented beyond kDenseThreshold.
// birth_gen[256] (uint16_t, 512 B) in dense leaves is allocated lazily only
// when birth_gen > 0.
class AdaptiveMap {
public:
    explicit AdaptiveMap(uint32_t size_aus = 0);

    uint32_t size_aus() const { return size_aus_; }
    void resize_aus(uint32_t new_size_aus);

    MapLookup lookup(uint32_t lba_au) const;

    // Overwrites [lba_au, lba_au + len_aus) with contiguous physical [pba_au,
    // pba_au + len_aus). For every previously mapped sub-range overwritten,
    // invokes:
    //   on_old(uint32_t old_lba, uint32_t old_pba, uint16_t old_len, uint16_t
    //   old_birth_gen)
    using OldRangeCb =
        std::function<void(uint32_t, uint32_t, uint16_t, uint16_t)>;
    void set_range(
        uint32_t lba_au, uint16_t len_aus, uint32_t pba_au, uint16_t birth_gen,
        const OldRangeCb& on_old
    );

    // Unmaps/discards [lba_au, lba_au + len_aus), reporting all previously
    // mapped sub-ranges to on_old and demoting completely empty dense regions
    // back to extent mode!
    void
    clear_range(uint32_t lba_au, uint16_t len_aus, const OldRangeCb& on_old);

    // Iterates over all mapped extents (coalesced within regions).
    using LiveRangeCb = std::function<void(
        uint32_t lba_au, uint32_t pba_au, uint16_t len_aus, uint16_t birth_gen
    )>;
    void for_each_live(const LiveRangeCb& cb) const;

    // Compact dense-region export/import for incremental meta-log compaction
    bool is_dense_region(uint32_t reg_idx) const;
    bool export_dense_region(
        uint32_t obj_id, uint32_t reg_idx, CompactDenseRegion& out
    ) const;
    void import_dense_region(const CompactDenseRegion& in);

    // Releases per-AU birth_gen arrays across all dense leaves when no live
    // snapshots remain.
    void collapse_birth_gen(uint16_t uniform_gen);

    uint64_t compact_bytes() const { return compact_bytes_; }
    AdaptiveMapStats stats() const;

private:
    struct Extent {
        uint16_t off; // 0..255 within region
        uint16_t len; // 1..256
        uint32_t pba;
        uint16_t birth_gen;
        uint16_t pad;
    };

    struct DenseLeaf {
        uint32_t pba[kRegionAus];
        uint16_t base_gen = 0;
        std::unique_ptr<uint8_t[]>
            delta_gen; // 256 B when all gens in [base_gen, base_gen + 255]
        std::unique_ptr<uint16_t[]>
            wide_gen; // 512 B fallback when gen spread > 255

        DenseLeaf();
        uint16_t get_gen(uint16_t idx) const;
        void set_gen(uint16_t idx, uint16_t gen);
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

    static constexpr uint32_t kRegionsPerPage = 64;
    using RegionPage = std::array<Region, kRegionsPerPage>;

    uint32_t size_aus_ = 0;
    uint64_t compact_bytes_ = 0;
    std::unordered_map<uint32_t, RegionPage> pages_;

    Region* find_region(uint32_t reg_idx);
    const Region* find_region(uint32_t reg_idx) const;
    Region& get_or_create_region(uint32_t reg_idx);
    void erase_region_if_empty(uint32_t reg_idx);
};

} // namespace rawlog
