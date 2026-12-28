#include <rawlogstore/adaptive_map.hpp>

#include "test_hooks.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace rawlog {

AdaptiveMap::DenseLeaf::DenseLeaf() {
    std::fill_n(pba, region_aus, invalid_pba);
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
    wide_gen = std::make_unique<uint32_t[]>(region_aus);
    if (delta_gen) {
        for (uint16_t i = 0; i < region_aus; ++i) {
            wide_gen[i] = static_cast<uint32_t>(base_gen + delta_gen[i]);
        }
        delta_gen.reset();
    } else {
        std::fill_n(wide_gen.get(), region_aus, base_gen);
    }
}

void AdaptiveMap::DenseLeaf::prepare_gen(uint32_t gen) {
    if (wide_gen || gen == base_gen)
        return;
    if (gen < base_gen || gen - base_gen > 255u)
        promote_to_wide();
    else if (!delta_gen)
        delta_gen = std::make_unique<uint8_t[]>(region_aus);
}

void AdaptiveMap::DenseLeaf::set_gen(uint16_t idx, uint32_t gen) {
    prepare_gen(gen);
    if (wide_gen)
        wide_gen[idx] = gen;
    else if (delta_gen)
        delta_gen[idx] = static_cast<uint8_t>(gen - base_gen);
}

void AdaptiveMap::Region::promote_to_dense() {
    if (dense)
        return;
    auto leaf = std::make_unique<DenseLeaf>();
    if (!extents.empty()) {
        uint32_t min_g = extents[0].birth_gen;
        for (const auto& e : extents) {
            if (e.birth_gen < min_g)
                min_g = e.birth_gen;
        }
        leaf->base_gen = min_g;
    }
    for (const auto& e : extents) {
        for (uint16_t i = 0; i < e.len; ++i) {
            leaf->pba[e.off + i] = e.pba + i;
            leaf->set_gen(static_cast<uint16_t>(e.off + i), e.birth_gen);
        }
    }
    dense = std::move(leaf);
    extents.clear();
    extents.shrink_to_fit();
}

AdaptiveMap::AdaptiveMap(uint32_t size_aus) {
    resize_aus(size_aus);
}

AdaptiveMap::Region* AdaptiveMap::find_region(uint32_t reg_idx) {
    const uint32_t page_idx = reg_idx / regions_per_page;
    if (__builtin_expect(page_idx < direct_pages_.size(), 1)) {
        auto& page = direct_pages_[page_idx];
        return page ? &(*page)[reg_idx % regions_per_page] : nullptr;
    }
    if (overflow_pages_.empty())
        return nullptr;
    auto it = overflow_pages_.find(page_idx);
    if (it == overflow_pages_.end())
        return nullptr;
    return &it->second[reg_idx % regions_per_page];
}

const AdaptiveMap::Region* AdaptiveMap::find_region(uint32_t reg_idx) const {
    const uint32_t page_idx = reg_idx / regions_per_page;
    if (__builtin_expect(page_idx < direct_pages_.size(), 1)) {
        const auto& page = direct_pages_[page_idx];
        return page ? &(*page)[reg_idx % regions_per_page] : nullptr;
    }
    if (overflow_pages_.empty())
        return nullptr;
    auto it = overflow_pages_.find(page_idx);
    if (it == overflow_pages_.end())
        return nullptr;
    return &it->second[reg_idx % regions_per_page];
}

AdaptiveMap::Region& AdaptiveMap::get_or_create_region(uint32_t reg_idx) {
    const uint32_t page_idx = reg_idx / regions_per_page;
    if (page_idx < direct_page_limit) {
        if (page_idx >= direct_pages_.size())
            direct_pages_.resize(page_idx + 1);
        auto& page = direct_pages_[page_idx];
        if (!page)
            page = std::make_unique<RegionPage>();
        return (*page)[reg_idx % regions_per_page];
    }
    return overflow_pages_[page_idx][reg_idx % regions_per_page];
}

void AdaptiveMap::erase_region_if_empty(uint32_t reg_idx) {
    const uint32_t page_idx = reg_idx / regions_per_page;
    const uint32_t in_page = reg_idx % regions_per_page;
    if (page_idx < direct_pages_.size()) {
        auto& page = direct_pages_[page_idx];
        if (!page)
            return;
        auto& reg = (*page)[in_page];
        if (reg.is_dense() || !reg.extents.empty())
            return;
        reg = Region{};
        bool page_empty =
            std::all_of(page->begin(), page->end(), [](const Region& page_reg) {
                return !page_reg.is_dense() && page_reg.extents.empty();
            });
        if (page_empty) {
            page.reset();
            while (!direct_pages_.empty() && !direct_pages_.back())
                direct_pages_.pop_back();
        }
        return;
    }
    if (overflow_pages_.empty())
        return;
    auto it = overflow_pages_.find(page_idx);
    if (it == overflow_pages_.end())
        return;
    auto& reg = it->second[in_page];
    if (reg.is_dense() || !reg.extents.empty())
        return;
    reg = Region{};
    bool page_empty = std::all_of(
        it->second.begin(), it->second.end(), [](const Region& page_reg) {
            return !page_reg.is_dense() && page_reg.extents.empty();
        }
    );
    if (page_empty)
        overflow_pages_.erase(it);
}

void AdaptiveMap::resize_aus(uint32_t new_size_aus) {
    if (new_size_aus < size_aus_) {
        uint32_t num_regions = static_cast<uint32_t>(
            (static_cast<uint64_t>(new_size_aus) + region_aus - 1) / region_aus
        );
        uint32_t num_pages =
            (num_regions + regions_per_page - 1) / regions_per_page;
        uint32_t used_in_last_page = num_regions % regions_per_page;
        if (direct_pages_.size() > num_pages)
            direct_pages_.resize(num_pages);
        if (num_pages > 0 && used_in_last_page != 0 &&
            num_pages - 1 < direct_pages_.size() &&
            direct_pages_[num_pages - 1]) {
            auto& page = *direct_pages_[num_pages - 1];
            for (uint32_t i = used_in_last_page; i < regions_per_page; ++i) {
                page[i] = Region{};
            }
        }
        for (auto it = overflow_pages_.begin(); it != overflow_pages_.end();) {
            if (it->first >= num_pages) {
                it = overflow_pages_.erase(it);
                continue;
            }
            if (it->first + 1 == num_pages && used_in_last_page != 0) {
                for (uint32_t i = used_in_last_page; i < regions_per_page;
                     ++i) {
                    it->second[i] = Region{};
                }
            }
            ++it;
        }
        if (new_size_aus > 0 && new_size_aus % region_aus != 0) {
            uint32_t limit = new_size_aus % region_aus;
            Region* reg = find_region(num_regions - 1);
            if (reg != nullptr && reg->is_dense()) {
                for (uint32_t i = limit; i < region_aus; ++i)
                    reg->dense->pba[i] = invalid_pba;
                bool any_live = false;
                for (uint32_t i = 0; i < limit; ++i) {
                    if (reg->dense->pba[i] != invalid_pba) {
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
        for (const auto& page : direct_pages_) {
            if (!page)
                continue;
            for (const auto& region : *page)
                compact_bytes_ += region.compact_bytes();
        }
        for (const auto& [_, page] : overflow_pages_)
            for (const auto& region : page)
                compact_bytes_ += region.compact_bytes();
    }
    size_aus_ = new_size_aus;
}

MapLookup AdaptiveMap::lookup(uint32_t lba_au) const {
    if (lba_au >= size_aus_)
        return {};
    uint32_t reg_idx = lba_au / region_aus;
    uint16_t in_reg = static_cast<uint16_t>(lba_au % region_aus);
    const Region* reg = find_region(reg_idx);
    if (reg == nullptr)
        return {};

    if (reg->is_dense()) {
        uint32_t p = reg->dense->pba[in_reg];
        if (p == invalid_pba)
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

void AdaptiveMap::lookup_pbas(
    uint32_t lba_au, uint16_t len_aus, uint32_t* out_pbas
) const {
    uint32_t pos = 0;
    while (pos < len_aus) {
        uint64_t cur_lba = static_cast<uint64_t>(lba_au) + pos;
        if (cur_lba >= size_aus_) {
            std::fill_n(out_pbas + pos, len_aus - pos, invalid_pba);
            return;
        }
        uint32_t reg_idx = static_cast<uint32_t>(cur_lba / region_aus);
        uint16_t in_reg = static_cast<uint16_t>(cur_lba % region_aus);
        uint16_t take = static_cast<uint16_t>(std::min<uint64_t>(
            len_aus - pos,
            std::min<uint64_t>(region_aus - in_reg, size_aus_ - cur_lba)
        ));
        const Region* reg = find_region(reg_idx);
        if (reg == nullptr) {
            std::fill_n(out_pbas + pos, take, invalid_pba);
        } else if (reg->is_dense()) {
            std::memcpy(
                out_pbas + pos, reg->dense->pba + in_reg,
                static_cast<size_t>(take) * sizeof(uint32_t)
            );
        } else if (reg->extents.empty()) {
            std::fill_n(out_pbas + pos, take, invalid_pba);
        } else {
            std::fill_n(out_pbas + pos, take, invalid_pba);
            auto it = std::upper_bound(
                reg->extents.begin(), reg->extents.end(), in_reg,
                [](uint16_t off, const Extent& e) { return off < e.off; }
            );
            if (it != reg->extents.begin())
                --it;
            const uint16_t end_reg = static_cast<uint16_t>(in_reg + take);
            for (; it != reg->extents.end() && it->off < end_reg; ++it) {
                uint16_t e_end = static_cast<uint16_t>(it->off + it->len);
                if (e_end <= in_reg)
                    continue;
                uint16_t ov_start = std::max(in_reg, it->off);
                uint16_t ov_end = std::min(end_reg, e_end);
                uint32_t base_pba = it->pba + (ov_start - it->off);
                uint32_t* dst = out_pbas + pos + (ov_start - in_reg);
                for (uint16_t k = 0; k < ov_end - ov_start; ++k)
                    dst[k] = base_pba + k;
            }
        }
        pos += take;
    }
}

void AdaptiveMap::set_range(
    uint32_t lba_au, uint16_t len_aus, uint32_t pba_au, uint32_t birth_gen,
    const OldRangeCb& on_old
) {
    if (len_aus > invalid_pba - pba_au)
        throw std::out_of_range("invalid physical range");
    if (len_aus > UINT32_MAX - lba_au)
        throw std::out_of_range("invalid logical range");
    uint32_t rem = len_aus;
    uint64_t cur_lba = lba_au;
    uint32_t cur_pba = pba_au;

    while (rem > 0) {
        uint32_t reg_idx = static_cast<uint32_t>(cur_lba / region_aus);
        uint16_t in_reg = static_cast<uint16_t>(cur_lba % region_aus);
        uint16_t take =
            static_cast<uint16_t>(std::min<uint32_t>(rem, region_aus - in_reg));
        uint16_t end_reg = static_cast<uint16_t>(in_reg + take);

        if (cur_lba + rem > size_aus_) {
            resize_aus(static_cast<uint32_t>(cur_lba + rem));
        }
        auto& reg = get_or_create_region(reg_idx);
        const auto previous = reg.compact_bytes();

        if (reg.is_dense()) {
            if (take == region_aus)
                reg.extents.reserve(1);
            else
                reg.dense->prepare_gen(birth_gen);
            uint16_t i = in_reg;
            while (i < end_reg) {
                uint32_t old_p = reg.dense->pba[i];
                if (old_p != invalid_pba) {
                    uint32_t old_g = reg.dense->get_gen(i);
                    uint16_t run = 1;
                    while (i + run < end_reg) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint32_t ng =
                            reg.dense->get_gen(static_cast<uint16_t>(i + run));
                        if (np != invalid_pba && np == old_p + run &&
                            ng == old_g) {
                            ++run;
                        } else {
                            break;
                        }
                    }
                    if (on_old) {
                        on_old(reg_idx * region_aus + i, old_p, run, old_g);
                    }
                    i = static_cast<uint16_t>(i + run);
                } else {
                    ++i;
                }
            }
            if (in_reg == 0 && take == region_aus) {
                // Full-region contiguous overwrite: demote dense leaf back to a
                // single 12 B Extent!
                reg.dense.reset();
                reg.extents.push_back({0, region_aus, cur_pba, birth_gen});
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
                            reg_idx * region_aus + ov_start,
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

            if (next.size() > dense_threshold) {
                Region replacement;
                replacement.extents = std::move(next);
                replacement.promote_to_dense();
                reg = std::move(replacement);
            } else {
                reg.extents = std::move(next);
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
        uint32_t reg_idx = static_cast<uint32_t>(cur_lba / region_aus);
        uint16_t in_reg = static_cast<uint16_t>(cur_lba % region_aus);
        uint16_t take =
            static_cast<uint16_t>(std::min<uint32_t>(rem, region_aus - in_reg));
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
                if (old_p != invalid_pba) {
                    uint32_t old_g = reg.dense->get_gen(i);
                    uint16_t run = 1;
                    while (i + run < end_reg) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint32_t ng =
                            reg.dense->get_gen(static_cast<uint16_t>(i + run));
                        if (np != invalid_pba && np == old_p + run &&
                            ng == old_g) {
                            ++run;
                        } else {
                            break;
                        }
                    }
                    if (on_old) {
                        on_old(reg_idx * region_aus + i, old_p, run, old_g);
                    }
                    i = static_cast<uint16_t>(i + run);
                } else {
                    ++i;
                }
            }
            for (uint16_t k = 0; k < take; ++k) {
                reg.dense->pba[in_reg + k] = invalid_pba;
                if (reg.dense->wide_gen) {
                    reg.dense->wide_gen[in_reg + k] = 0;
                } else if (reg.dense->delta_gen) {
                    reg.dense->delta_gen[in_reg + k] = 0;
                }
            }
            // If dense region is now completely empty, demote back to extent
            // mode to free RAM!
            bool any_live = false;
            for (uint16_t k = 0; k < region_aus; ++k) {
                if (reg.dense->pba[k] != invalid_pba) {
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
                            reg_idx * region_aus + ov_start,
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
    auto visit_page = [&](uint32_t page_idx, const RegionPage& page) {
        for (uint32_t in_page = 0; in_page < regions_per_page; ++in_page) {
            const auto& reg = page[in_page];
            if (!reg.is_dense() && reg.extents.empty())
                continue;
            uint32_t reg_idx = page_idx * regions_per_page + in_page;
            uint32_t base = reg_idx * region_aus;
            if (reg.is_dense()) {
                uint16_t i = 0;
                while (i < region_aus) {
                    uint32_t p = reg.dense->pba[i];
                    if (p == invalid_pba) {
                        ++i;
                        continue;
                    }
                    uint32_t g = reg.dense->get_gen(i);
                    uint16_t run = 1;
                    while (i + run < region_aus) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint32_t ng =
                            reg.dense->get_gen(static_cast<uint16_t>(i + run));
                        if (np != invalid_pba && np == p + run && ng == g) {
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
    };
    for (uint32_t page_idx = 0; page_idx < direct_pages_.size(); ++page_idx) {
        if (direct_pages_[page_idx])
            visit_page(page_idx, *direct_pages_[page_idx]);
    }
    for (const auto& [page_idx, page] : overflow_pages_) {
        visit_page(page_idx, page);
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
        for (uint16_t i = 0; i < region_aus; ++i) {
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
    const uint64_t base = uint64_t(in.reg_idx) * region_aus;
    uint32_t end = region_aus;
    while (end && in.pba[end - 1] == invalid_pba)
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
        for (uint16_t i = 0; i < region_aus; ++i) {
            if (in.pba[i] != invalid_pba) {
                if (in.birth_gen[i] < min_g)
                    min_g = in.birth_gen[i];
                any_live = true;
            }
        }
        leaf->base_gen = any_live ? min_g : 0;
        for (uint16_t i = 0; i < region_aus; ++i) {
            if (in.pba[i] != invalid_pba) {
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
    auto visit_page = [&](RegionPage& page) {
        for (auto& reg : page) {
            if (reg.is_dense()) {
                reg.dense->delta_gen.reset();
                reg.dense->wide_gen.reset();
                reg.dense->base_gen = uniform_gen;
            } else {
                size_t used = 0;
                for (auto e : reg.extents) {
                    if (used) {
                        auto& prev = reg.extents[used - 1];
                        if (prev.off + prev.len == e.off &&
                            prev.pba + prev.len == e.pba) {
                            prev.len += e.len;
                            continue;
                        }
                    }
                    e.birth_gen = uniform_gen;
                    reg.extents[used++] = e;
                }
                reg.extents.resize(used);
            }
        }
    };
    for (auto& page : direct_pages_) {
        if (page)
            visit_page(*page);
    }
    for (auto& [_, page] : overflow_pages_) {
        visit_page(page);
    }
}

AdaptiveMapStats AdaptiveMap::stats() const {
#ifdef RAWLOG_TESTING
    ++test_hooks::map_scans;
#endif
    AdaptiveMapStats s;
    s.ram_bytes = sizeof(AdaptiveMap) + direct_pages_.capacity() *
                                            sizeof(std::unique_ptr<RegionPage>);
    auto visit_page = [&](const RegionPage& page, size_t overhead) {
        s.ram_bytes += overhead + sizeof(RegionPage);
        for (const auto& reg : page) {
            if (!reg.is_dense() && reg.extents.empty())
                continue;
            if (reg.is_dense()) {
                ++s.dense_regions;
                s.ram_bytes += sizeof(DenseLeaf);
                if (reg.dense->wide_gen) {
                    s.ram_bytes += sizeof(uint32_t) * region_aus;
                } else if (reg.dense->delta_gen) {
                    s.ram_bytes += sizeof(uint8_t) * region_aus;
                }
            } else {
                ++s.extent_regions;
                s.ram_bytes += reg.extents.capacity() * sizeof(Extent);
            }
        }
    };
    for (const auto& page : direct_pages_) {
        if (page)
            visit_page(*page, 0);
    }
    for (const auto& [_, page] : overflow_pages_) {
        visit_page(page, sizeof(uint32_t));
    }
    return s;
}

} // namespace rawlog
