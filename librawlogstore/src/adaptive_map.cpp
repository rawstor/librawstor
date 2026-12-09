#include <rawlogstore/adaptive_map.hpp>

#include <algorithm>
#include <cstring>

namespace rawlog {

AdaptiveMap::DenseLeaf::DenseLeaf() {
    std::fill_n(pba, kRegionAus, kInvalidPba);
}

void AdaptiveMap::DenseLeaf::ensure_birth_gen() {
    if (!birth_gen) {
        birth_gen = std::make_unique<uint16_t[]>(kRegionAus);
        std::fill_n(birth_gen.get(), kRegionAus, static_cast<uint16_t>(0));
    }
}

void AdaptiveMap::Region::promote_to_dense() {
    if (dense) return;
    dense = std::make_unique<DenseLeaf>();
    for (const auto& e : extents) {
        if (e.birth_gen != 0) {
            dense->ensure_birth_gen();
        }
        for (uint16_t i = 0; i < e.len; ++i) {
            dense->pba[e.off + i] = e.pba + i;
            if (dense->birth_gen) {
                dense->birth_gen[e.off + i] = e.birth_gen;
            }
        }
    }
    extents.clear();
    extents.shrink_to_fit();
}

AdaptiveMap::AdaptiveMap(uint32_t size_aus) {
    resize_aus(size_aus);
}

void AdaptiveMap::resize_aus(uint32_t new_size_aus) {
    size_aus_ = new_size_aus;
    size_t num_regions = (static_cast<size_t>(size_aus_) + kRegionAus - 1) / kRegionAus;
    regions_.resize(num_regions);
}

MapLookup AdaptiveMap::lookup(uint32_t lba_au) const {
    if (lba_au >= size_aus_) return {};
    uint32_t reg_idx = lba_au / kRegionAus;
    uint16_t in_reg  = static_cast<uint16_t>(lba_au % kRegionAus);
    const auto& reg  = regions_[reg_idx];

    if (reg.is_dense()) {
        uint32_t p = reg.dense->pba[in_reg];
        if (p == kInvalidPba) return {};
        uint16_t g = reg.dense->birth_gen ? reg.dense->birth_gen[in_reg] : 0;
        return {p, g};
    }

    auto it = std::upper_bound(reg.extents.begin(), reg.extents.end(), in_reg,
                               [](uint16_t off, const Extent& e) { return off < e.off; });
    if (it == reg.extents.begin()) return {};
    --it;
    if (in_reg >= it->off && in_reg < it->off + it->len) {
        return {it->pba + (in_reg - it->off), it->birth_gen};
    }
    return {};
}

void AdaptiveMap::set_range(uint32_t lba_au, uint16_t len_aus, uint32_t pba_au, uint16_t birth_gen,
                            const OldRangeCb& on_old) {
    uint32_t rem     = len_aus;
    uint32_t cur_lba = lba_au;
    uint32_t cur_pba = pba_au;

    while (rem > 0) {
        uint32_t reg_idx = cur_lba / kRegionAus;
        uint16_t in_reg  = static_cast<uint16_t>(cur_lba % kRegionAus);
        uint16_t take    = static_cast<uint16_t>(std::min<uint32_t>(rem, kRegionAus - in_reg));
        uint16_t end_reg = static_cast<uint16_t>(in_reg + take);

        if (reg_idx >= regions_.size()) {
            resize_aus(cur_lba + rem);
        }
        auto& reg = regions_[reg_idx];

        if (reg.is_dense()) {
            if (birth_gen != 0) {
                reg.dense->ensure_birth_gen();
            }
            uint16_t i = in_reg;
            while (i < end_reg) {
                uint32_t old_p = reg.dense->pba[i];
                if (old_p != kInvalidPba) {
                    uint16_t old_g = reg.dense->birth_gen ? reg.dense->birth_gen[i] : 0;
                    uint16_t run = 1;
                    while (i + run < end_reg) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint16_t ng = reg.dense->birth_gen ? reg.dense->birth_gen[i + run] : 0;
                        if (np == old_p + run && ng == old_g) {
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
                reg.dense->pba[in_reg + k] = cur_pba + k;
                if (reg.dense->birth_gen) {
                    reg.dense->birth_gen[in_reg + k] = birth_gen;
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

            Extent neo{in_reg, take, cur_pba, birth_gen, 0};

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
                        uint16_t left_len = static_cast<uint16_t>(in_reg - e.off);
                        push_coalesced({e.off, left_len, e.pba, e.birth_gen, 0});
                    }
                    uint16_t ov_start = std::max(e.off, in_reg);
                    uint16_t ov_end   = std::min(e_end, end_reg);
                    uint16_t ov_len   = static_cast<uint16_t>(ov_end - ov_start);
                    if (on_old && ov_len > 0) {
                        on_old(reg_idx * kRegionAus + ov_start,
                               e.pba + (ov_start - e.off),
                               ov_len,
                               e.birth_gen);
                    }
                    if (!inserted) {
                        push_coalesced(neo);
                        inserted = true;
                    }
                    if (e_end > end_reg) {
                        uint16_t right_off = end_reg;
                        uint16_t right_len = static_cast<uint16_t>(e_end - end_reg);
                        push_coalesced({right_off, right_len, e.pba + (right_off - e.off), e.birth_gen, 0});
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

        cur_lba += take;
        cur_pba += take;
        rem     -= take;
    }
}

void AdaptiveMap::clear_range(uint32_t lba_au, uint16_t len_aus, const OldRangeCb& on_old) {
    uint32_t rem     = len_aus;
    uint32_t cur_lba = lba_au;

    while (rem > 0 && cur_lba < size_aus_) {
        uint32_t reg_idx = cur_lba / kRegionAus;
        uint16_t in_reg  = static_cast<uint16_t>(cur_lba % kRegionAus);
        uint16_t take    = static_cast<uint16_t>(std::min<uint32_t>(rem, kRegionAus - in_reg));
        uint16_t end_reg = static_cast<uint16_t>(in_reg + take);

        if (reg_idx >= regions_.size()) break;
        auto& reg = regions_[reg_idx];

        if (reg.is_dense()) {
            uint16_t i = in_reg;
            while (i < end_reg) {
                uint32_t old_p = reg.dense->pba[i];
                if (old_p != kInvalidPba) {
                    uint16_t old_g = reg.dense->birth_gen ? reg.dense->birth_gen[i] : 0;
                    uint16_t run = 1;
                    while (i + run < end_reg) {
                        uint32_t np = reg.dense->pba[i + run];
                        uint16_t ng = reg.dense->birth_gen ? reg.dense->birth_gen[i + run] : 0;
                        if (np == old_p + run && ng == old_g) {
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
                if (reg.dense->birth_gen) {
                    reg.dense->birth_gen[in_reg + k] = 0;
                }
            }
            // If dense region is now completely empty, demote back to extent mode to free RAM!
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
                        next.push_back({e.off, static_cast<uint16_t>(in_reg - e.off), e.pba, e.birth_gen, 0});
                    }
                    uint16_t ov_start = std::max(e.off, in_reg);
                    uint16_t ov_end   = std::min(e_end, end_reg);
                    uint16_t ov_len   = static_cast<uint16_t>(ov_end - ov_start);
                    if (on_old && ov_len > 0) {
                        on_old(reg_idx * kRegionAus + ov_start,
                               e.pba + (ov_start - e.off),
                               ov_len,
                               e.birth_gen);
                    }
                    if (e_end > end_reg) {
                        next.push_back({end_reg, static_cast<uint16_t>(e_end - end_reg),
                                        e.pba + (end_reg - e.off), e.birth_gen, 0});
                    }
                }
            }
            reg.extents = std::move(next);
        }

        cur_lba += take;
        rem     -= take;
    }
}

void AdaptiveMap::for_each_live(const LiveRangeCb& cb) const {
    for (uint32_t r = 0; r < regions_.size(); ++r) {
        const auto& reg = regions_[r];
        uint32_t base   = r * kRegionAus;
        if (reg.is_dense()) {
            uint16_t i = 0;
            while (i < kRegionAus) {
                uint32_t p = reg.dense->pba[i];
                if (p == kInvalidPba) {
                    ++i;
                    continue;
                }
                uint16_t g = reg.dense->birth_gen ? reg.dense->birth_gen[i] : 0;
                uint16_t run = 1;
                while (i + run < kRegionAus) {
                    uint32_t np = reg.dense->pba[i + run];
                    uint16_t ng = reg.dense->birth_gen ? reg.dense->birth_gen[i + run] : 0;
                    if (np == p + run && ng == g) {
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

bool AdaptiveMap::is_dense_region(uint32_t reg_idx) const {
    return reg_idx < regions_.size() && regions_[reg_idx].is_dense();
}

bool AdaptiveMap::export_dense_region(uint32_t obj_id, uint32_t reg_idx, CompactDenseRegion& out) const {
    if (reg_idx >= regions_.size() || !regions_[reg_idx].is_dense()) return false;
    const auto& d = *regions_[reg_idx].dense;
    out.obj_id        = obj_id;
    out.reg_idx       = reg_idx;
    out.has_birth_gen = d.birth_gen ? 1u : 0u;
    out.reserved      = 0;
    std::memcpy(out.pba, d.pba, sizeof(out.pba));
    if (d.birth_gen) {
        std::memcpy(out.birth_gen, d.birth_gen.get(), sizeof(out.birth_gen));
    } else {
        std::memset(out.birth_gen, 0, sizeof(out.birth_gen));
    }
    return true;
}

void AdaptiveMap::import_dense_region(const CompactDenseRegion& in) {
    uint32_t need_aus = (in.reg_idx + 1) * kRegionAus;
    if (need_aus > size_aus_) {
        resize_aus(need_aus);
    }
    auto& reg = regions_[in.reg_idx];
    if (!reg.dense) {
        reg.extents.clear();
        reg.extents.shrink_to_fit();
        reg.dense = std::make_unique<DenseLeaf>();
    }
    std::memcpy(reg.dense->pba, in.pba, sizeof(reg.dense->pba));
    if (in.has_birth_gen) {
        reg.dense->ensure_birth_gen();
        std::memcpy(reg.dense->birth_gen.get(), in.birth_gen, sizeof(in.birth_gen));
    } else {
        reg.dense->birth_gen.reset();
    }
}

AdaptiveMapStats AdaptiveMap::stats() const {
    AdaptiveMapStats s;
    s.ram_bytes += sizeof(AdaptiveMap) + regions_.capacity() * sizeof(Region);
    for (const auto& reg : regions_) {
        if (reg.is_dense()) {
            ++s.dense_regions;
            s.ram_bytes += sizeof(DenseLeaf);
            if (reg.dense->birth_gen) {
                s.ram_bytes += sizeof(uint16_t) * kRegionAus;
            }
        } else {
            ++s.extent_regions;
            s.ram_bytes += reg.extents.capacity() * sizeof(Extent);
        }
    }
    return s;
}

} // namespace rawlog
