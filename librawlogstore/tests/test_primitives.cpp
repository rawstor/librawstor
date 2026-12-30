#undef NDEBUG

#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/types.hpp>

#include "test_devices.hpp"

#include <cassert>
#include <cstring>
#include <iostream>
#include <unistd.h>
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

    // Batch range lookup across sparse extents and holes.
    std::vector<uint32_t> pbas(80, 0);
    map.lookup_pbas(0, 80, pbas.data());
    for (uint32_t i = 0; i < 64; ++i)
        assert(pbas[i] == 100 + i);
    for (uint32_t i = 64; i < 80; ++i)
        assert(pbas[i] == invalid_pba);

    // Fragment region 0 past dense_threshold (64) to trigger dense promotion.
    for (uint32_t i = 0; i < 160; i += 2) {
        map.set_range(i, 1, 1000 + i * 3, 2, noop);
    }
    assert(map.is_dense_region(0));
    auto d = map.lookup(20);
    assert(d.pba == 1060 && d.birth_gen == 2);

    map.lookup_pbas(18, 5, pbas.data());
    assert(pbas[0] == 1000 + 18 * 3);
    assert(pbas[1] == 100 + 19);
    assert(pbas[2] == 1000 + 20 * 3);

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
    std::fill(std::begin(overflow.pba), std::end(overflow.pba), invalid_pba);
    overflow.pba[region_aus - 1] = 42;
    assert(!restored.import_dense_region(overflow));

    // Collapse birth_gen and full-region overwrite demotes back to extent.
    map.collapse_birth_gen(0);
    map.set_range(0, region_aus, 5000, 0, noop);
    assert(!map.is_dense_region(0));
    assert(map.lookup(255).pba == 5255);

    std::cout << "[PASS] test_adaptive_map_extents_and_dense\n";
}

void test_mock_queue_and_fault_inject_device() {
    FaultInjectDevice dev(1ULL << 20);
    MockQueue q(&dev);
    AlignedBuffer w(4096, 4096);
    AlignedBuffer r(4096, 4096);
    std::memset(w.ptr, 0xAB, 4096);
    assert(sync_run(q, pwrite_exact(q, 0, 4096, w.ptr, 4096)));
    assert(sync_run(q, fsync_device(q, 0)));
    assert(sync_run(q, pread_exact(q, 0, 4096, r.ptr, 4096)));
    assert(std::memcmp(w.ptr, r.ptr, 4096) == 0);
    std::cout << "[PASS] test_mock_queue_and_fault_inject_device\n";
}

void test_raw_device_and_rawio_queue() {
    TestTempDir temp_dir;
    auto path = temp_dir.file("device-XXXXXX");
    int fd = mkstemp(path.data());
    assert(fd >= 0);
    close(fd);
    {
        RawDevice dev(path, 64 * 1024, /*direct_io=*/false);
        auto q = rawio::Queue::create(64);
        AlignedBuffer w1(4096, 4096);
        AlignedBuffer w2(4096, 4096);
        AlignedBuffer r1(4096, 4096);
        AlignedBuffer r2(4096, 4096);
        std::memset(w1.ptr, 0x3C, 4096);
        std::memset(w2.ptr, 0x5A, 4096);

        std::vector<IoRequest> batch = {
            {IoRequest::Op::WRITE, 0, 4096, w1.ptr},
            {IoRequest::Op::WRITE, 8192, 4096, w2.ptr},
        };
        assert(sync_run(*q, submit_batch(*q, dev.fd(), batch)));
        assert(sync_run(*q, fsync_device(*q, dev.fd())));

        std::vector<IoRequest> rbatch = {
            {IoRequest::Op::READ, 0, 4096, r1.ptr},
            {IoRequest::Op::READ, 8192, 4096, r2.ptr},
        };
        assert(sync_run(*q, submit_batch(*q, dev.fd(), rbatch)));
        assert(std::memcmp(w1.ptr, r1.ptr, 4096) == 0);
        assert(std::memcmp(w2.ptr, r2.ptr, 4096) == 0);
    }
    std::cout << "[PASS] test_raw_device_and_rawio_queue\n";
}

} // namespace

int main() {
    test_adaptive_map_extents_and_dense();
    test_mock_queue_and_fault_inject_device();
    test_raw_device_and_rawio_queue();
    std::cout << "ALL PRIMITIVE TESTS PASSED!\n";
    return 0;
}
