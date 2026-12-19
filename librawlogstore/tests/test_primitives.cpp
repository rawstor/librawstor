#undef NDEBUG

#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/types.hpp>

#include "test_devices.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

using namespace rawlog;

namespace {

void test_adaptive_map_extents_and_dense() {
    AdaptiveMap map;
    map.resize_aus(1024);
    auto noop = [](uint32_t, uint32_t, uint16_t, uint32_t) {};

    // Sparse extent insert & lookup.
    map.set_range(0, 64, 100, 1, noop);
    auto r = map.lookup(10);
    assert(r.pba == 110 && r.birth_gen == 1);
    assert(!map.is_dense_region(0));

    // Fragment region 0 past kDenseThreshold (64) to trigger dense promotion.
    for (uint32_t i = 0; i < 160; i += 2) {
        map.set_range(i, 1, 1000 + i * 3, 2, noop);
    }
    assert(map.is_dense_region(0));
    auto d = map.lookup(20);
    assert(d.pba == 1060 && d.birth_gen == 2);

    // Export and import dense region into a fresh map.
    CompactDenseRegion exported{};
    assert(map.export_dense_region(1, 0, exported));
    AdaptiveMap restored;
    assert(restored.import_dense_region(exported));
    auto rd = restored.lookup(20);
    assert(rd.pba == 1060 && rd.birth_gen == 2);

    // Reject unrepresentable dense region (base + end > UINT32_MAX).
    CompactDenseRegion overflow{};
    overflow.obj_id = 1;
    overflow.reg_idx = 0x00FFFFFFu;
    std::fill(std::begin(overflow.pba), std::end(overflow.pba), kInvalidPba);
    overflow.pba[kRegionAus - 1] = 42;
    assert(!restored.import_dense_region(overflow));

    // Collapse birth_gen and full-region overwrite demotes back to extent.
    map.collapse_birth_gen(0);
    map.set_range(0, kRegionAus, 5000, 0, noop);
    assert(!map.is_dense_region(0));
    assert(map.lookup(255).pba == 5255);

    std::cout << "[PASS] test_adaptive_map_extents_and_dense\n";
}

void test_fault_inject_device() {
    FaultInjectDevice dev(1ULL << 20);
    AlignedBuffer w(4096, 4096);
    AlignedBuffer r(4096, 4096);
    std::memset(w.ptr, 0xAB, 4096);
    assert(dev.pwrite_exact(4096, w.ptr, 4096));
    assert(dev.flush());
    assert(dev.pread_exact(4096, r.ptr, 4096));
    assert(std::memcmp(w.ptr, r.ptr, 4096) == 0);
    std::cout << "[PASS] test_fault_inject_device\n";
}

} // namespace

int main() {
    test_adaptive_map_extents_and_dense();
    test_fault_inject_device();
    std::cout << "ALL PRIMITIVE TESTS PASSED!\n";
    return 0;
}
