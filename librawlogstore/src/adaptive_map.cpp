#include <rawlogstore/adaptive_map.hpp>

#include "test_hooks.hpp"

#include <algorithm>
#include <cstring>

namespace rawlog {

AdaptiveMap::DenseLeaf::DenseLeaf() {
    std::fill_n(pba, kRegionAus, kInvalidPba);
}

uint32_t AdaptiveMap::DenseLeaf::get_gen(uint16_t idx) const {
    if (wide_gen)
        return wide_gen[idx];
    if (delta_gen)
        return static_cast<uint32_t>(base_gen + delta_gen[idx]);
    return base_gen;
}

void AdaptiveMap::DenseLeaf::promote_to_wide() {
    if (wide_gen)
        return;
    wide_gen = std::make_unique<uint32_t[]>(kRegionAus);
    if (delta_gen) {
        for (uint16_t i = 0; i < kRegionAus; ++i) {
            wide_gen[i] = static_cast<uint32_t>(base_gen + delta_gen[i]);
        }
        delta_gen.reset();
    } else {
        std::fill_n(wide_gen.get(), kRegionAus, base_gen);
    }
}

void AdaptiveMap::DenseLeaf::set_gen(uint16_t idx, uint32_t gen) {
    if (wide_gen) {
        wide_gen[idx] = gen;
        return;
    }
    if (!delta_gen && gen == base_gen)
        return;
    if (gen >= base_gen && static_cast<uint32_t>(gen - base_gen) <= 255u) {
        if (!delta_gen) {
            delta_gen = std::make_unique<uint8_t[]>(kRegionAus);
            std::memset(delta_gen.get(), 0, kRegionAus);
        }
        delta_gen[idx] = static_cast<uint8_t>(gen - base_gen);
        return;
    }
    promote_to_wide();
    wide_gen[idx] = gen;
}

void AdaptiveMap::Region::promote_to_dense() {
    if (dense)
        return;
    dense = std::make_unique<DenseLeaf>();
    if (!extents.empty()) {
        uint32_t min_g = extents[0].birth_gen;
        for (const auto& e : extents) {
            if (e.birth_gen < min_g)
                min_g = e.birth_gen;
        }
        dense->base_gen = min_g;
    }
    for (const auto& e : extents) {
        for (uint16_t i = 0; i < e.len; ++i) {
            dense->pba[e.off + i] = e.pba + i;
            dense->set_gen(static_cast<uint16_t>(e.off + i), e.birth_gen);
        }
    }
    extents.clear();
    extents.shrink_to_fit();
}

AdaptiveMap::AdaptiveMap(uint32_t size_aus) {
    resize_aus(size_aus);
}

AdaptiveMap::Region* AdaptiveMap::find_region(uint32_t reg_idx) {
    auto it = pages_.find(reg_idx / kRegionsPerPage);
    if (it == pages_.end())
        return nullptr;
    return &it->second[reg_idx % kRegionsPerPage];
}

const AdaptiveMap::Region* AdaptiveMap::find_region(uint32_t reg_idx) const {
    auto it = pages_.find(reg_idx / kRegionsPerPage);
    if (it == pages_.end())
        return nullptr;
    return &it->second[reg_idx % kRegionsPerPage];
}

AdaptiveMap::Region& AdaptiveMap::get_or_create_region(uint32_t reg_idx) {
    return pages_[reg_idx / kRegionsPerPage][reg_idx % kRegionsPerPage];
}

void AdaptiveMap::erase_region_if_empty(uint32_t reg_idx) {
    auto it = pages_.find(reg_idx / kRegionsPerPage);
    if (it == pages_.end())
        return;
    auto& reg = it->second[reg_idx % kRegionsPerPage];
    if (reg.is_dense() || !reg.extents.empty())
        return;
    reg = Region{};
    bool page_empty = std::all_of(
        it->second.begin(), it->second.end(), [](const Region& page_reg) {
            return !page_reg.is_dense() && page_reg.extents.empty();
        }
    );
    if (page_empty)
        pages_.erase(it);
}

void AdaptiveMap::resize_aus(uint32_t new_size_aus) {
    if (new_size_aus < size_aus_) {
        uint32_t num_regions = static_cast<uint32_t>(
            (static_cast<uint64_t>(new_size_aus) + kRegionAus - 1) / kRegionAus
        );
        uint32_t num_pages =
            (num_regions + kRegionsPerPage - 1) / kRegionsPerPage;
        for (auto it = pages_.begin(); it != pages_.end();) {
            if (it->first >= num_pages) {
                it = pages_.erase(it);
                continue;
            }
            uint32_t used_in_last_page = num_regions % kRegionsPerPage;
            if (it->first + 1 == num_pages && used_in_last_page != 0) {
                for (uint32_t i = used_in_last_page; i < kRegionsPerPage; ++i) {
                    it->second[i] = Region{};
                }
            }
            ++it;
        }
        if (new_size_aus > 0 && new_size_aus % kRegionAus != 0) {
            uint32_t limit = new_size_aus % kRegionAus;
            Region* reg = find_region(num_regions - 1);
            if (reg != nullptr && reg->is_dense()) {
                for (uint32_t i = limit; i < kRegionAus; ++i)
                    reg->dense->pba[i] = kInvalidPba;
                bool any_live = false;
                for (uint32_t i = 0; i < limit; ++i) {
                    if (reg->dense->pba[i] != kInvalidPba) {
                        any_live = true;
                        break;
                    }
                }
                if (!any_live)
                    reg->dense.reset();
            } else if (reg != nullptr) {
                for (auto& extent : reg->extents) {
                    if (extent.off < limit && extent.off + extent.len > limit) {
                        extent.len = limit - extent.off;
                    }
                }
                std::erase_if(reg->extents, [&](const Extent& extent) {
                    return extent.off >= limit;
                });
            }
            if (reg != nullptr)
                erase_region_if_empty(num_regions - 1);
        }
        // Shrinking can discard entire pages and truncate the final region.
        compact_bytes_ = 0;
        for (const auto& [_, page] : pages_)
            for (const auto& region : page)
                compact_bytes_ += region.compact_bytes();
    }
    size_aus_ = new_size_aus;
}

MapLookup AdaptiveMap::lookup(uint32_t lba_au) const {
    if (lba_au >= size_aus_)
        return {};
    uint32_t reg_idx = lba_au / kRegionAus;
    uint16_t in_reg = static_cast<uint16_t>(lba_au % kRegionAus);
    const Region* reg = find_region(reg_idx);
    if (reg == nullptr)
        return {};

    if (reg->is_dense()) {
        uint32_t p = reg->dense->pba[in_reg];
        if (p == kInvalidPba)
            return {};
        return {p, reg->dense->get_gen(in_reg)};
    }

    auto it = std::upper_bound(
        reg->extents.begin(), reg->extents.end(), in_reg,
        [](uint16_t off, const Extent& e) { return off < e.off; }
    );
    if (it == reg->extents.begin())
        return {};
    --it;
    if (in_reg >= it->off && in_reg < it->off + it->len) {
        return {it->pba + (in_reg - it->off), it->birth_gen};
    }
    return {};
}

void AdaptiveMap::set_range(
    uint32_t lba_au, uint16_t len_aus, uint32_t pba_au, uint32_t birth_gen,
    const OldRangeCb& on_old
) {
    uint32_t rem = static_cast<uint32_t>(
        std::min<uint64_t>(len_aus, uint64_t(UINT32_MAX) - lba_au)
    );
    uint64_t cur_lba = lba_au;
    uint32_t cur_pba = pba_au;

    while (rem > 0) {
        uint32_t reg_idx = static_cast<uint32_t>(cur_lba / kRegionAus);
        uint16_t in_reg = static_cast<uint16_t>(cur_lba % kRegionAus);
        uint16_t take =
            static_cast<uint16_t>(std::min<uint32_t>(rem, kRegionAus - in_reg));
        uint16_t end_reg = static_cast<uint16_t>(in_reg + take);

        if (cur_lba + rem > size_aus_) {
            resize_aus(static_cast<uint32_t>(cur_lba + rem));
        }
        auto& reg = get_or_create_region(reg_idx);
        const auto previous = reg.compact_bytes();

        if (reg.is_dense()) {
            uint16_t i = in_reg;
            while (i < end_reg) {
                uint32_t old_p = reg.dense->pba[i];
                if (old_p != kInvalidPba) {
                    uint32_t old_g = reg.dense->get_gen(i);
                    uint16_t run = 1;
                    while (i + run < end_reg) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint32_t ng =
                            reg.dense->get_gen(static_cast<uint16_t>(i + run));
                        if (np != kInvalidPba && np == old_p + run &&
                            ng == old_g) {
                            ++run;
                        } else {
                            break;
                        }
                    }
                    if (on_old) {
                        on_old(reg_idx * kRegionAus + i, old_p, run, old_g);
                    }
                    i = static_cast<uint16_t>(i + run);
                } else {
                    ++i;
                }
            }
            if (in_reg == 0 && take == kRegionAus) {
                // Full-region contiguous overwrite: demote dense leaf back to a
                // single 12 B Extent!
                reg.dense.reset();
                reg.extents.push_back({0, kRegionAus, cur_pba, birth_gen});
            } else {
                for (uint16_t k = 0; k < take; ++k) {
                    reg.dense->pba[in_reg + k] = cur_pba + k;
                    reg.dense->set_gen(
                        static_cast<uint16_t>(in_reg + k), birth_gen
                    );
                }
            }
        } else {
            std::vector<Extent> next;
            next.reserve(reg.extents.size() + 2);
            bool inserted = false;

            auto push_coalesced = [&](const Extent& e) {
                if (!next.empty()) {
                    auto& back = next.back();
                    if (back.off + back.len == e.off &&
                        back.pba + back.len == e.pba &&
                        back.birth_gen == e.birth_gen) {
                        back.len = static_cast<uint16_t>(back.len + e.len);
                        return;
                    }
                }
                next.push_back(e);
            };

            Extent neo{in_reg, take, cur_pba, birth_gen};

            for (const auto& e : reg.extents) {
                uint16_t e_end = static_cast<uint16_t>(e.off + e.len);
                if (e_end <= in_reg) {
                    push_coalesced(e);
                } else if (e.off >= end_reg) {
                    if (!inserted) {
                        push_coalesced(neo);
                        inserted = true;
                    }
                    push_coalesced(e);
                } else {
                    if (e.off < in_reg) {
                        uint16_t left_len =
                            static_cast<uint16_t>(in_reg - e.off);
                        push_coalesced({e.off, left_len, e.pba, e.birth_gen});
                    }
                    uint16_t ov_start = std::max(e.off, in_reg);
                    uint16_t ov_end = std::min(e_end, end_reg);
                    uint16_t ov_len = static_cast<uint16_t>(ov_end - ov_start);
                    if (on_old && ov_len > 0) {
                        on_old(
                            reg_idx * kRegionAus + ov_start,
                            e.pba + (ov_start - e.off), ov_len, e.birth_gen
                        );
                    }
                    if (!inserted) {
                        push_coalesced(neo);
                        inserted = true;
                    }
                    if (e_end > end_reg) {
                        uint16_t right_off = end_reg;
                        uint16_t right_len =
                            static_cast<uint16_t>(e_end - end_reg);
                        push_coalesced(
                            {right_off, right_len, e.pba + (right_off - e.off),
                             e.birth_gen}
                        );
                    }
                }
            }
            if (!inserted) {
                push_coalesced(neo);
            }

            reg.extents = std::move(next);
            if (reg.extents.size() > kDenseThreshold) {
                reg.promote_to_dense();
            }
        }

        compact_bytes_ += reg.compact_bytes() - previous;
        cur_lba += take;
        cur_pba += take;
        rem -= take;
    }
}

void AdaptiveMap::clear_range(
    uint32_t lba_au, uint16_t len_aus, const OldRangeCb& on_old
) {
    uint32_t rem = len_aus;
    uint64_t cur_lba = lba_au;

    while (rem > 0 && cur_lba < size_aus_) {
        uint32_t reg_idx = static_cast<uint32_t>(cur_lba / kRegionAus);
        uint16_t in_reg = static_cast<uint16_t>(cur_lba % kRegionAus);
        uint16_t take =
            static_cast<uint16_t>(std::min<uint32_t>(rem, kRegionAus - in_reg));
        uint16_t end_reg = static_cast<uint16_t>(in_reg + take);

        Region* reg_ptr = find_region(reg_idx);
        if (reg_ptr == nullptr) {
            cur_lba += take;
            rem -= take;
            continue;
        }
        auto& reg = *reg_ptr;
        const auto previous = reg.compact_bytes();

        if (reg.is_dense()) {
            uint16_t i = in_reg;
            while (i < end_reg) {
                uint32_t old_p = reg.dense->pba[i];
                if (old_p != kInvalidPba) {
                    uint32_t old_g = reg.dense->get_gen(i);
                    uint16_t run = 1;
                    while (i + run < end_reg) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint32_t ng =
                            reg.dense->get_gen(static_cast<uint16_t>(i + run));
                        if (np != kInvalidPba && np == old_p + run &&
                            ng == old_g) {
                            ++run;
                        } else {
                            break;
                        }
                    }
                    if (on_old) {
                        on_old(reg_idx * kRegionAus + i, old_p, run, old_g);
                    }
                    i = static_cast<uint16_t>(i + run);
                } else {
                    ++i;
                }
            }
            for (uint16_t k = 0; k < take; ++k) {
                reg.dense->pba[in_reg + k] = kInvalidPba;
                if (reg.dense->wide_gen) {
                    reg.dense->wide_gen[in_reg + k] = 0;
                } else if (reg.dense->delta_gen) {
                    reg.dense->delta_gen[in_reg + k] = 0;
                }
            }
            // If dense region is now completely empty, demote back to extent
            // mode to free RAM!
            bool any_live = false;
            for (uint16_t k = 0; k < kRegionAus; ++k) {
                if (reg.dense->pba[k] != kInvalidPba) {
                    any_live = true;
                    break;
                }
            }
            if (!any_live) {
                reg.dense.reset();
            }
        } else if (!reg.extents.empty()) {
            std::vector<Extent> next;
            next.reserve(reg.extents.size() + 1);
            for (const auto& e : reg.extents) {
                uint16_t e_end = static_cast<uint16_t>(e.off + e.len);
                if (e_end <= in_reg || e.off >= end_reg) {
                    next.push_back(e);
                } else {
                    if (e.off < in_reg) {
                        next.push_back(
                            {e.off, static_cast<uint16_t>(in_reg - e.off),
                             e.pba, e.birth_gen}
                        );
                    }
                    uint16_t ov_start = std::max(e.off, in_reg);
                    uint16_t ov_end = std::min(e_end, end_reg);
                    uint16_t ov_len = static_cast<uint16_t>(ov_end - ov_start);
                    if (on_old && ov_len > 0) {
                        on_old(
                            reg_idx * kRegionAus + ov_start,
                            e.pba + (ov_start - e.off), ov_len, e.birth_gen
                        );
                    }
                    if (e_end > end_reg) {
                        next.push_back(
                            {end_reg, static_cast<uint16_t>(e_end - end_reg),
                             e.pba + (end_reg - e.off), e.birth_gen}
                        );
                    }
                }
            }
            reg.extents = std::move(next);
        }

        compact_bytes_ += reg.compact_bytes() - previous;
        erase_region_if_empty(reg_idx);
        cur_lba += take;
        rem -= take;
    }
}

void AdaptiveMap::for_each_live(const LiveRangeCb& cb) const {
    for (const auto& [page_idx, page] : pages_) {
        for (uint32_t in_page = 0; in_page < kRegionsPerPage; ++in_page) {
            const auto& reg = page[in_page];
            if (!reg.is_dense() && reg.extents.empty())
                continue;
            uint32_t reg_idx = page_idx * kRegionsPerPage + in_page;
            uint32_t base = reg_idx * kRegionAus;
            if (reg.is_dense()) {
                uint16_t i = 0;
                while (i < kRegionAus) {
                    uint32_t p = reg.dense->pba[i];
                    if (p == kInvalidPba) {
                        ++i;
                        continue;
                    }
                    uint32_t g = reg.dense->get_gen(i);
                    uint16_t run = 1;
                    while (i + run < kRegionAus) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint32_t ng =
                            reg.dense->get_gen(static_cast<uint16_t>(i + run));
                        if (np != kInvalidPba && np == p + run && ng == g) {
                            ++run;
                        } else {
                            break;
                        }
                    }
                    cb(base + i, p, run, g);
                    i = static_cast<uint16_t>(i + run);
                }
            } else {
                for (const auto& e : reg.extents) {
                    cb(base + e.off, e.pba, e.len, e.birth_gen);
                }
            }
        }
    }
}

bool AdaptiveMap::is_dense_region(uint32_t reg_idx) const {
    const Region* reg = find_region(reg_idx);
    return reg != nullptr && reg->is_dense();
}

bool AdaptiveMap::export_dense_region(
    uint32_t obj_id, uint32_t reg_idx, CompactDenseRegion& out
) const {
    const Region* reg = find_region(reg_idx);
    if (reg == nullptr || !reg->is_dense())
        return false;
    const auto& d = *reg->dense;
    out.obj_id = obj_id;
    out.reg_idx = reg_idx;
    bool has_nonzero = (d.base_gen != 0) || (d.delta_gen != nullptr) ||
                       (d.wide_gen != nullptr);
    out.has_birth_gen = has_nonzero ? 1u : 0u;
    out.reserved = 0;
    std::memcpy(out.pba, d.pba, sizeof(out.pba));
    if (has_nonzero) {
        for (uint16_t i = 0; i < kRegionAus; ++i) {
            out.birth_gen[i] = d.get_gen(i);
        }
    } else {
        std::memset(out.birth_gen, 0, sizeof(out.birth_gen));
    }
    return true;
}

bool AdaptiveMap::import_dense_region(const CompactDenseRegion& in) {
    // OBJ_CREATE carries the exact size and can follow this region during
    // replay. Trailing holes in a dense leaf do not extend the object.
    const uint64_t base = uint64_t(in.reg_idx) * kRegionAus;
    uint32_t end = kRegionAus;
    while (end && in.pba[end - 1] == kInvalidPba)
        --end;
    if (base >= UINT32_MAX || (end && base + end > UINT32_MAX))
        return false;
    if (end == 0)
        return true;

    auto leaf = std::make_unique<DenseLeaf>();
    std::memcpy(leaf->pba, in.pba, sizeof(leaf->pba));
    if (in.has_birth_gen) {
        uint32_t min_g = UINT32_MAX;
        bool any_live = false;
        for (uint16_t i = 0; i < kRegionAus; ++i) {
            if (in.pba[i] != kInvalidPba) {
                if (in.birth_gen[i] < min_g)
                    min_g = in.birth_gen[i];
                any_live = true;
            }
        }
        leaf->base_gen = any_live ? min_g : 0;
        for (uint16_t i = 0; i < kRegionAus; ++i) {
            if (in.pba[i] != kInvalidPba) {
                leaf->set_gen(i, in.birth_gen[i]);
            }
        }
    } else {
        leaf->base_gen = 0;
    }

    if (end && base + end > size_aus_)
        resize_aus(static_cast<uint32_t>(base + end));
    auto& reg = get_or_create_region(in.reg_idx);
    const auto previous = reg.compact_bytes();
    if (!reg.dense) {
        reg.extents.clear();
        reg.extents.shrink_to_fit();
    }
    reg.dense = std::move(leaf);
    compact_bytes_ += reg.compact_bytes() - previous;
    return true;
}

void AdaptiveMap::collapse_birth_gen(uint32_t uniform_gen) {
    for (auto& [_, page] : pages_) {
        for (auto& reg : page) {
            if (reg.is_dense()) {
                reg.dense->delta_gen.reset();
                reg.dense->wide_gen.reset();
                reg.dense->base_gen = uniform_gen;
            } else {
                for (auto& e : reg.extents) {
                    e.birth_gen = uniform_gen;
                }
            }
        }
    }
}

AdaptiveMapStats AdaptiveMap::stats() const {
#ifdef RAWLOG_TESTING
    ++test_hooks::map_scans;
#endif
    AdaptiveMapStats s;
    s.ram_bytes = sizeof(AdaptiveMap);
    for (const auto& [_, page] : pages_) {
        s.ram_bytes += sizeof(uint32_t) + sizeof(RegionPage);
        for (const auto& reg : page) {
            if (!reg.is_dense() && reg.extents.empty())
                continue;
            if (reg.is_dense()) {
                ++s.dense_regions;
                s.ram_bytes += sizeof(DenseLeaf);
                if (reg.dense->wide_gen) {
                    s.ram_bytes += sizeof(uint32_t) * kRegionAus;
                } else if (reg.dense->delta_gen) {
                    s.ram_bytes += sizeof(uint8_t) * kRegionAus;
                }
            } else {
                ++s.extent_regions;
                s.ram_bytes += reg.extents.capacity() * sizeof(Extent);
            }
        }
    }
    return s;
}

} // namespace rawlog
