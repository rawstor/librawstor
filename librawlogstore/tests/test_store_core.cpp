#undef NDEBUG

#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>
#include <rawlogstore/types.hpp>

#include "test_devices.hpp"

#include <atomic>
#include <cassert>
#include <cstring>
#include <iostream>
#include <memory>
#include <random>
#include <thread>
#include <vector>

using namespace rawlog;

namespace {

StoreFormatConfig make_small_cfg(uint64_t total_bytes) {
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64; // 256 KiB segments
    cfg.total_bytes = total_bytes;
    return cfg;
}

std::vector<uint8_t> make_pattern(size_t bytes, uint8_t seed) {
    std::vector<uint8_t> buf(bytes);
    for (size_t i = 0; i < bytes; ++i) {
        buf[i] = static_cast<uint8_t>((seed * 31u + i * 17u + (i >> 8)) & 0xFF);
    }
    return buf;
}

class FailingDevice final : public BlockDevice {
public:
    explicit FailingDevice(uint64_t size_bytes) : inner_(size_bytes) {}
    uint64_t size() const override { return inner_.size(); }
    bool pread_exact(uint64_t offset, void* buf, size_t len) override {
        return inner_.pread_exact(offset, buf, len);
    }
    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override {
        if (fail_writes)
            return false;
        return inner_.pwrite_exact(offset, buf, len);
    }
    bool submit_batch(const std::vector<IoRequest>& reqs) override {
        if (fail_writes)
            return false;
        return inner_.submit_batch(reqs);
    }
    bool flush() override {
        if (fail_flush)
            return false;
        return inner_.flush();
    }

    bool fail_writes = false;
    bool fail_flush = false;

private:
    MemBlockDevice inner_;
};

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

void test_format_and_open_status() {
    const uint64_t dev_bytes = 4ULL << 20;
    MemBlockDevice dev(dev_bytes);

    OpenStatus st = OpenStatus::Ok;
    assert(Store::open(&dev, &st) == nullptr);
    assert(st == OpenStatus::Unformatted);

    // Non-zero garbage in superblock area => Corrupt.
    AlignedBuffer junk(4096, 4096);
    std::memset(junk.ptr, 0x55, 4096);
    assert(dev.pwrite_exact(0, junk.ptr, 4096));
    assert(Store::open(&dev, &st) == nullptr);
    assert(st == OpenStatus::Corrupt);

    // Format and reopen cleanly.
    auto cfg = make_small_cfg(dev_bytes);
    auto store = Store::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 128));
    auto pat = make_pattern(4096, 7);
    assert(store->write(1, 0, pat.data(), 1));
    assert(store->flush());
    store.reset();

    auto reopened = Store::open(&dev, &st);
    assert(reopened != nullptr && st == OpenStatus::Ok);
    assert(reopened->list_objects() == std::vector<uint32_t>{1});
    std::vector<uint8_t> out(4096, 0);
    assert(reopened->read(1, 0, out.data(), 1));
    assert(out == pat);
    reopened.reset();

    // Reformat with fresh journal_seed ignores stale old journal entries.
    auto reformatted = Store::format(&dev, cfg);
    assert(reformatted != nullptr);
    reformatted.reset();
    auto clean = Store::open(&dev, &st);
    assert(clean != nullptr && st == OpenStatus::Ok);
    assert(clean->list_objects().empty());

    std::cout << "[PASS] test_format_and_open_status\n";
}

void test_basic_rw_and_staging_coalesce() {
    const uint64_t dev_bytes = 8ULL << 20;
    MemBlockDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);

    assert(store->create_object(10, 256));
    assert(store->create_object(20, 128));
    assert(!store->create_object(10, 128)); // duplicate rejected
    assert(store->list_objects() == (std::vector<uint32_t>{10, 20}));

    // Unwritten range reads as zeroes.
    std::vector<uint8_t> zeros(4096 * 2, 0xFF);
    assert(store->read(10, 5, zeros.data(), 2));
    for (uint8_t b : zeros)
        assert(b == 0);

    // Repeated writes to same LBA coalesce in staging without extra allocs.
    auto p1 = make_pattern(4096, 1);
    auto p2 = make_pattern(4096, 2);
    auto p3 = make_pattern(4096, 3);
    assert(store->write(10, 0, p1.data(), 1));
    uint64_t live_after_first = store->stats().live_aus;
    assert(store->write(10, 0, p2.data(), 1));
    assert(store->write(10, 0, p3.data(), 1));
    assert(store->stats().live_aus == live_after_first);

    // Read from staging before flush.
    std::vector<uint8_t> got(4096);
    assert(store->read(10, 0, got.data(), 1));
    assert(got == p3);

    // Multi-AU write + async read via SyncAsyncQueueAdapter.
    auto multi = make_pattern(4096 * 4, 42);
    assert(store->write(10, 10, multi.data(), 4));
    assert(store->flush());

    SyncAsyncQueueAdapter q(&dev);
    std::vector<uint8_t> async_out(4096 * 4, 0);
    bool async_called = false;
    store->read_async(&q, 10, 10, async_out.data(), 4, [&](IoResult r) {
        assert(static_cast<bool>(r));
        async_called = true;
    });
    assert(async_called);
    assert(async_out == multi);

    std::cout << "[PASS] test_basic_rw_and_staging_coalesce\n";
}

void test_discard_and_object_meta() {
    const uint64_t dev_bytes = 8ULL << 20;
    MemBlockDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);

    assert(store->create_object(1, 64));
    auto data = make_pattern(4096 * 4, 9);
    assert(store->write(1, 0, data.data(), 4));

    const std::vector<uint8_t> meta = {1, 2, 3, 4, 5, 6, 7, 8};
    uint64_t meta_seq = 0;
    assert(store->set_object_meta(1, meta.data(), meta.size(), &meta_seq));
    assert(meta_seq > 0);
    assert(!store->is_flushed(meta_seq));
    assert(store->flush());
    assert(store->is_flushed(meta_seq));

    std::vector<uint8_t> got_meta;
    assert(store->get_object_meta(1, got_meta));
    assert(got_meta == meta);

    // Discard middle 2 AUs.
    assert(store->discard(1, 1, 2));
    assert(store->flush());
    store.reset();

    auto reopened = Store::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> out(4096 * 4, 0xCC);
    assert(reopened->read(1, 0, out.data(), 4));
    assert(std::memcmp(out.data(), data.data(), 4096) == 0);
    for (size_t i = 4096; i < 4096 * 3; ++i)
        assert(out[i] == 0);
    assert(
        std::memcmp(out.data() + 4096 * 3, data.data() + 4096 * 3, 4096) == 0
    );

    got_meta.clear();
    assert(reopened->get_object_meta(1, got_meta));
    assert(got_meta == meta);

    // Delete object and verify it is gone after reopen.
    assert(reopened->delete_object(1));
    assert(reopened->flush());
    reopened.reset();

    auto after_del = Store::open(&dev);
    assert(after_del != nullptr);
    assert(after_del->list_objects().empty());

    std::cout << "[PASS] test_discard_and_object_meta\n";
}

void test_flush_and_group_commit_async() {
    // Small device (6 segments = 1.5 MiB) to exercise quarantine reclamation
    // under overwrite pressure.
    const uint64_t dev_bytes = 2 * 4096 + 6 * 64 * 4096;
    MemBlockDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);
    assert(store->create_object(1, 64));

    // Overwrite 64 AUs repeatedly across many rounds to force quarantine flush
    // and threaded reuse.
    std::vector<uint8_t> last_pat;
    for (uint8_t round = 0; round < 12; ++round) {
        last_pat = make_pattern(4096 * 32, round);
        assert(store->write(1, 0, last_pat.data(), 32));
        SyncAsyncQueueAdapter q(&dev);
        bool done = false;
        store->flush_async(&q, [&](bool ok) {
            assert(ok);
            done = true;
        });
        assert(done);
    }

    // Concurrent flush() calls exercise group-commit piggybacking.
    auto p = make_pattern(4096, 77);
    assert(store->write(1, 0, p.data(), 1));
    std::atomic<int> ok_count{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&]() {
            if (store->flush())
                ok_count.fetch_add(1);
        });
    }
    for (auto& th : threads)
        th.join();
    assert(ok_count.load() == 4);

    std::vector<uint8_t> got(4096);
    assert(store->read(1, 0, got.data(), 1));
    assert(got == p);

    std::cout << "[PASS] test_flush_and_group_commit_async\n";
}

void test_faulted_store() {
    const uint64_t dev_bytes = 4ULL << 20;
    FailingDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);
    assert(store->create_object(1, 32));
    auto p1 = make_pattern(4096, 11);
    assert(store->write(1, 0, p1.data(), 1));
    assert(store->flush());
    assert(!store->faulted());

    // Inject flush failure -> store becomes permanently faulted.
    auto p2 = make_pattern(4096, 22);
    assert(store->write(1, 1, p2.data(), 1));
    dev.fail_flush = true;
    assert(!store->flush());
    assert(store->faulted());

    // Subsequent ops on faulted store fail cleanly.
    dev.fail_flush = false;
    assert(!store->write(1, 2, p2.data(), 1));
    assert(!store->flush());
    std::vector<uint8_t> buf(4096);
    assert(!store->read(1, 0, buf.data(), 1));
    store.reset();

    // Reopening recovers the prior durable state (p1 at lba 0).
    auto reopened = Store::open(&dev);
    assert(reopened != nullptr && !reopened->faulted());
    assert(reopened->read(1, 0, buf.data(), 1));
    assert(buf == p1);

    std::cout << "[PASS] test_faulted_store\n";
}

void test_crash_recovery_torn_tail() {
    const uint64_t dev_bytes = 4ULL << 20;
    FaultInjectDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);

    assert(store->create_object(1, 64));
    auto durable_pat = make_pattern(4096 * 2, 10);
    assert(store->write(1, 0, durable_pat.data(), 2));
    assert(store->flush());

    // Stage an unflushed overwrite + new block, then submit without flush by
    // simulating clean and torn power losses.
    auto tail_pat = make_pattern(4096 * 2, 20);
    assert(store->write(1, 0, tail_pat.data(), 2));
    // Trigger background staging submission or flush with intercepted sectors.
    size_t saw_sectors = 0;
    std::unique_ptr<FaultInjectDevice> torn_meta_only;
    dev.before_flush = [&]() {
        saw_sectors = dev.pending_sector_count();
        // Keep only the last sector (metadata batch) while dropping data
        // sectors -> XXH3 data hash mismatch must discard the torn tail!
        if (saw_sectors >= 2 && !torn_meta_only) {
            torn_meta_only = dev.simulate_power_loss([&](size_t idx) {
                return idx + 1 == saw_sectors;
            });
        }
    };
    assert(store->flush());
    assert(torn_meta_only != nullptr);

    // Reopen torn image: durable_pat must survive intact, torn tail discarded.
    OpenStatus st = OpenStatus::Ok;
    auto recovered = Store::open(torn_meta_only.get(), &st);
    assert(recovered != nullptr && st == OpenStatus::Ok);
    std::vector<uint8_t> got(4096 * 2);
    assert(recovered->read(1, 0, got.data(), 2));
    assert(got == durable_pat);

    // Writing again after recovery barrier must work and survive another open.
    auto post_pat = make_pattern(4096 * 2, 30);
    assert(recovered->write(1, 0, post_pat.data(), 2));
    assert(recovered->flush());
    recovered.reset();

    auto reopened2 = Store::open(torn_meta_only.get(), &st);
    assert(reopened2 != nullptr && st == OpenStatus::Ok);
    assert(reopened2->read(1, 0, got.data(), 2));
    assert(got == post_pat);

    std::cout << "[PASS] test_crash_recovery_torn_tail\n";
}

void test_snapshots_and_deadlists() {
    const uint64_t dev_bytes = 8ULL << 20;
    MemBlockDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);
    assert(store->create_object(1, 64));

    auto v0 = make_pattern(4096, 1);
    auto v1 = make_pattern(4096, 2);
    auto v2 = make_pattern(4096, 3);
    auto shared = make_pattern(4096, 99);

    // Write initial blocks, take snap0.
    assert(store->write(1, 0, v0.data(), 1));
    assert(store->write(1, 1, shared.data(), 1));
    uint64_t snap0 = 0;
    assert(store->create_snapshot(1, snap0));
    assert(snap0 == 0);

    // Overwrite lba 0 -> v1, take snap1.
    assert(store->write(1, 0, v1.data(), 1));
    uint64_t snap1 = 0;
    assert(store->create_snapshot(1, snap1));
    assert(snap1 == 1);

    // Overwrite lba 0 -> v2, discard lba 1 in live.
    assert(store->write(1, 0, v2.data(), 1));
    assert(store->discard(1, 1, 1));
    assert(store->flush());
    assert(store->list_snapshots(1) == (std::vector<uint64_t>{0, 1}));

    // Verify reads across snap0, snap1, and live.
    std::vector<uint8_t> got(4096);
    assert(store->read(1, 0, got.data(), 1, snap0) && got == v0);
    assert(store->read(1, 1, got.data(), 1, snap0) && got == shared);
    assert(store->read(1, 0, got.data(), 1, snap1) && got == v1);
    assert(store->read(1, 1, got.data(), 1, snap1) && got == shared);
    assert(store->read(1, 0, got.data(), 1) && got == v2);
    assert(store->read(1, 1, got.data(), 1));
    for (uint8_t b : got)
        assert(b == 0);

    // Delete snap1: v1 is freed, shared moves to snap0's deadlist.
    assert(store->delete_snapshot(1, snap1));
    assert(!store->read(1, 0, got.data(), 1, snap1));
    assert(store->read(1, 0, got.data(), 1, snap0) && got == v0);
    assert(store->read(1, 1, got.data(), 1, snap0) && got == shared);
    assert(store->flush());
    store.reset();

    // Reopen and verify snap0 and live survive.
    auto reopened = Store::open(&dev);
    assert(reopened != nullptr);
    assert(reopened->list_snapshots(1) == std::vector<uint64_t>{0});
    assert(reopened->read(1, 0, got.data(), 1, snap0) && got == v0);
    assert(reopened->read(1, 1, got.data(), 1, snap0) && got == shared);
    assert(reopened->read(1, 0, got.data(), 1) && got == v2);

    // Delete last snapshot -> history becomes empty.
    assert(reopened->delete_snapshot(1, snap0));
    assert(reopened->flush());
    assert(reopened->stats().history_entries == 0);
    assert(reopened->list_snapshots(1).empty());

    std::cout << "[PASS] test_snapshots_and_deadlists\n";
}

void test_compaction_dense_and_pingpong() {
    // Small segments (64 AUs = 256 KiB) so meta_chain_ grows quickly.
    const uint64_t dev_bytes = 16ULL << 20;
    FaultInjectDevice dev(dev_bytes);
    auto store = Store::format(&dev, make_small_cfg(dev_bytes));
    assert(store != nullptr);
    assert(store->create_object(1, 512));

    // Fragment region 0 into dense mode (>64 alternating single-AU writes).
    std::vector<std::vector<uint8_t>> snap_img(256);
    for (uint32_t i = 0; i < 160; i += 2) {
        snap_img[i] = make_pattern(4096, static_cast<uint8_t>(i));
        assert(store->write(1, i, snap_img[i].data(), 1));
    }
    assert(store->flush());
    assert(store->stats().dense_regions >= 1);

    uint64_t snap0 = 0;
    assert(store->create_snapshot(1, snap0));
    assert(store->flush());

    // Emit many small flushes to grow meta_chain_ across multiple META segments
    // and trigger auto-compaction + explicit compaction.
    std::vector<uint8_t> latest_lba0;
    for (uint32_t round = 0; round < 140; ++round) {
        latest_lba0 = make_pattern(4096, static_cast<uint8_t>(round + 50));
        assert(store->write(1, 0, latest_lba0.data(), 1));
        assert(store->flush());
    }

    assert(store->compact_meta_log());
    auto st = store->stats();
    assert(st.meta_compactions > 0);
    assert(st.dense_compactions > 0);

    // Clean power loss after compaction & ping-pong superblock update.
    auto crashed = dev.simulate_clean_power_loss();
    OpenStatus open_st = OpenStatus::Ok;
    auto reopened = Store::open(crashed.get(), &open_st);
    assert(reopened != nullptr && open_st == OpenStatus::Ok);

    std::vector<uint8_t> got(4096);
    // Live lba 0 matches latest write.
    assert(reopened->read(1, 0, got.data(), 1) && got == latest_lba0);
    // Snapshot snap0 still sees original lba 0 and other dense blocks.
    assert(reopened->read(1, 0, got.data(), 1, snap0) && got == snap_img[0]);
    assert(reopened->read(1, 20, got.data(), 1, snap0) && got == snap_img[20]);
    assert(reopened->read(1, 20, got.data(), 1) && got == snap_img[20]);

    std::cout << "[PASS] test_compaction_dense_and_pingpong\n";
}

void test_meta_reserve_after_rollover() {
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = Store::format(&dev, cfg);
    auto data = make_pattern(4096, 21);
    assert(s && s->create_object(1, 1));
    assert(s->write(1, 0, data.data(), 1) && s->flush());
    // Rollover consumes one of the last two FREE segments.
    for (unsigned i = 0; i < 63; ++i)
        assert(s->set_object_meta(1, &i, sizeof(i)) && s->flush());
    assert(s->stats().free_segments == 2);
    s.reset();
    s = Store::open(&dev);
    std::vector<uint8_t> got(4096);
    assert(s && s->read(1, 0, got.data(), 1) && got == data);
    std::cout << "[PASS] test_meta_reserve_after_rollover\n";
}

void test_meta_catch_up() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = Store::format(&dev, cfg);
    std::vector<uint8_t> large(160 * 1024, 42);
    // Each live blob occupies most of a segment. A pass must terminate
    // even when moving all of them cannot shrink the journal.
    for (unsigned id = 1; id <= 6; ++id) {
        assert(s->create_object(id, 1));
        assert(s->set_object_meta(id, large.data(), large.size()));
    }
    assert(s->flush());
    assert(s->stats().meta_segments >= 6);
    for (unsigned id = 1; id <= 6; ++id)
        assert(s->set_object_meta(id, "x", 1));
    assert(s->flush());
    assert(s->stats().meta_segments <= 2);
    s.reset();
    s = Store::open(&dev);
    std::vector<uint8_t> got;
    for (unsigned id = 1; id <= 6; ++id)
        assert(
            s && s->get_object_meta(id, got) && got.size() == 1 && got[0] == 'x'
        );
    std::cout << "[PASS] test_meta_catch_up\n";
}

void test_live_meta_fills_pool() {
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = Store::format(&dev, cfg);
    std::vector<uint8_t> blob(160 * 1024, 17), got;
    for (unsigned id = 1; id <= 4; ++id) {
        assert(s->create_object(id, 1));
        assert(s->set_object_meta(id, blob.data(), blob.size()));
    }
    // The wave fits, but there is no workspace for a compaction copy.
    assert(s->flush() && !s->faulted() && !s->stats().free_segments);
    assert(!s->compact_meta_log());
    s.reset();
    s = Store::open(&dev);
    for (unsigned id = 1; id <= 4; ++id)
        assert(s && s->get_object_meta(id, got) && got == blob);
    std::cout << "[PASS] test_live_meta_fills_pool\n";
}

void test_superseded_large_meta() {
    StoreFormatConfig cfg{4096, 64, 8192 + 8 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = Store::format(&dev, cfg);
    assert(s && s->create_object(1, 1));
    std::vector<uint8_t> blob(160 * 1024, 17), got;
    for (unsigned i = 0; i < 32; ++i) {
        blob[0] = i / 2; // Include byte-identical replacements.
        assert(s->set_object_meta(1, blob.data(), blob.size()) && s->flush());
        if (i % 5 == 1) {
            s.reset();
            s = Store::open(&dev);
            assert(s && s->get_object_meta(1, got) && got == blob);
        }
        assert(s->stats().meta_segments <= 2);
    }
    std::cout << "[PASS] test_superseded_large_meta\n";
}

void test_meta_duplicate_wave() {
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = Store::format(&dev, cfg);
    assert(s && s->create_object(1, 1) && s->create_object(2, 1));
    uint64_t seq = 0;
    for (unsigned i = 0; i < 512; ++i)
        assert(s->set_object_meta(1 + i % 2, &i, sizeof(i), &seq));
    assert(s->flush() && s->is_flushed(seq));
    s.reset();
    s = Store::open(&dev);
    std::vector<uint8_t> got;
    for (unsigned i = 510; i < 512; ++i)
        assert(
            s && s->get_object_meta(1 + i % 2, got) &&
            got.size() == sizeof(i) && !memcmp(got.data(), &i, sizeof(i))
        );
    std::cout << "[PASS] test_meta_duplicate_wave\n";
}

} // namespace

int main() {
    test_adaptive_map_extents_and_dense();
    test_fault_inject_device();
    test_format_and_open_status();
    test_basic_rw_and_staging_coalesce();
    test_discard_and_object_meta();
    test_meta_reserve_after_rollover();
    test_meta_catch_up();
    test_live_meta_fills_pool();
    test_superseded_large_meta();
    test_meta_duplicate_wave();
    test_flush_and_group_commit_async();
    test_faulted_store();
    test_crash_recovery_torn_tail();
    test_snapshots_and_deadlists();
    test_compaction_dense_and_pingpong();
    std::cout << "ALL STORE CORE + SNAPSHOT + COMPACTION TESTS PASSED!\n";
    return 0;
}
