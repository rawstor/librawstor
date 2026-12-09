#include <rawio/queue.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/rawio_adapter.hpp>
#include <rawlogstore/store.hpp>

#include <atomic>
#include <cassert>
#include <cstring>
#include <iostream>
#include <map>
#include <random>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace rawlog;

namespace {

std::vector<uint8_t> make_pattern(uint32_t au_size, uint16_t len_aus, uint64_t seed) {
    std::vector<uint8_t> buf(static_cast<size_t>(len_aus) * au_size);
    uint64_t x = seed ^ 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < buf.size(); i += 8) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        uint64_t v = x * 0x2545F4914F6CDD1DULL;
        std::memcpy(buf.data() + i, &v, std::min<size_t>(8, buf.size() - i));
    }
    return buf;
}

void test_basic_rw_and_adaptive_map() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size        = 4096;
    cfg.seg_aus        = 256; // 1 MiB segments
    cfg.total_bytes    = 32ULL << 20;
    cfg.meta_log_bytes = 2ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 2048)); // 8 MiB object

    // Sequential write -> should stay in extent mode
    auto seq_data = make_pattern(4096, 64, 100);
    assert(store->write(1, 0, seq_data.data(), 64));
    auto st1 = store->stats();
    assert(st1.extent_regions >= 1);
    assert(st1.dense_regions == 0);

    // Verify read before flush (from RAM staging buffer)
    std::vector<uint8_t> rbuf(64 * 4096);
    assert(store->read(1, 0, rbuf.data(), 64));
    assert(rbuf == seq_data);

    // Random 4K overwrites in region 1 (LBAs 256..511) to trigger promotion to dense mode
    std::map<uint32_t, std::vector<uint8_t>> expected;
    for (uint32_t i = 0; i < 80; ++i) {
        uint32_t lba = 256 + i * 2;
        auto blk = make_pattern(4096, 1, 1000 + i);
        assert(store->write(1, lba, blk.data(), 1));
        expected[lba] = blk;
    }
    assert(store->flush());

    auto st2 = store->stats();
    assert(st2.dense_regions >= 1);

    // Verify reads after flush
    for (const auto& [lba, exp] : expected) {
        std::vector<uint8_t> got(4096);
        assert(store->read(1, lba, got.data(), 1));
        assert(got == exp);
    }

    // Reopen from device and verify persistence
    store.reset();
    auto reopened = Store::open(&dev);
    assert(reopened != nullptr);
    assert(reopened->read(1, 0, rbuf.data(), 64));
    assert(rbuf == seq_data);
    for (const auto& [lba, exp] : expected) {
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, lba, got.data(), 1));
        assert(got == exp);
    }
    std::cout << "[PASS] test_basic_rw_and_adaptive_map\n";
}

void test_snapshots_birth_death_and_delete() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size        = 4096;
    cfg.seg_aus        = 256;
    cfg.total_bytes    = 32ULL << 20;
    cfg.meta_log_bytes = 2ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store->create_object(1, 512));

    auto v0_a = make_pattern(4096, 1, 1);
    auto v0_b = make_pattern(4096, 1, 2);
    auto v1_b = make_pattern(4096, 1, 3);
    auto v2_a = make_pattern(4096, 1, 4);
    auto v2_b = make_pattern(4096, 1, 5);

    // gen 0: write A=v0_a, B=v0_b
    assert(store->write(1, 0, v0_a.data(), 1));
    assert(store->write(1, 1, v0_b.data(), 1));
    uint64_t s0 = 0;
    assert(store->create_snapshot(1, s0)); // s0=0, cur_gen=1

    // gen 1: overwrite B=v1_b (A untouched!)
    assert(store->write(1, 1, v1_b.data(), 1));
    uint64_t s1 = 0;
    assert(store->create_snapshot(1, s1)); // s1=1, cur_gen=2

    // gen 2: overwrite A=v2_a, B=v2_b
    assert(store->write(1, 0, v2_a.data(), 1));
    assert(store->write(1, 1, v2_b.data(), 1));
    assert(store->flush());

    auto check = [&](Store* st, uint64_t snap, uint32_t lba, const std::vector<uint8_t>& exp) {
        std::vector<uint8_t> got(4096);
        assert(st->read(1, lba, got.data(), 1, snap));
        assert(got == exp);
    };

    check(store.get(), kGenInfinity, 0, v2_a);
    check(store.get(), kGenInfinity, 1, v2_b);
    check(store.get(), s1, 0, v0_a);
    check(store.get(), s1, 1, v1_b);
    check(store.get(), s0, 0, v0_a);
    check(store.get(), s0, 1, v0_b);

    // Delete middle snapshot s1: v1_b must be freed, v0_a must stay alive for s0!
    auto live_before = store->stats().live_aus;
    assert(store->delete_snapshot(1, s1));
    assert(store->flush());
    auto live_after = store->stats().live_aus;
    assert(live_after == live_before - 1);

    check(store.get(), kGenInfinity, 0, v2_a);
    check(store.get(), kGenInfinity, 1, v2_b);
    check(store.get(), s0, 0, v0_a);
    check(store.get(), s0, 1, v0_b);

    // Compact meta-log, reopen, and verify snapshots survived compaction!
    assert(store->compact_meta_log());
    store.reset();
    auto reopened = Store::open(&dev);
    assert(reopened != nullptr);
    check(reopened.get(), kGenInfinity, 0, v2_a);
    check(reopened.get(), kGenInfinity, 1, v2_b);
    check(reopened.get(), s0, 0, v0_a);
    check(reopened.get(), s0, 1, v0_b);

    // Delete s0: both v0_a and v0_b must be freed!
    auto live_before2 = reopened->stats().live_aus;
    assert(reopened->delete_snapshot(1, s0));
    assert(reopened->flush());
    assert(reopened->stats().live_aus == live_before2 - 2);
    assert(reopened->stats().history_entries == 0);

    std::cout << "[PASS] test_snapshots_birth_death_and_delete\n";
}

void test_prepare_commit_abort_ec_semantics() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size        = 4096;
    cfg.seg_aus        = 256;
    cfg.total_bytes    = 32ULL << 20;
    cfg.meta_log_bytes = 2ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store->create_object(1, 256));

    auto d_old  = make_pattern(4096, 1, 10);
    auto d_new1 = make_pattern(4096, 1, 20);
    auto d_new2 = make_pattern(4096, 1, 30);

    assert(store->write(1, 0, d_old.data(), 1));
    assert(store->flush());

    // Prepare tx 42 -> old data MUST still be visible!
    assert(store->prepare(42, 1, 0, d_new1.data(), 1));
    assert(store->flush());

    std::vector<uint8_t> got(4096);
    assert(store->read(1, 0, got.data(), 1));
    assert(got == d_old);

    // Reopen after crash: tx 42 must be in pending_txs, d_old still intact!
    store.reset();
    auto rec = Store::open(&dev);
    assert(rec != nullptr);
    auto pending = rec->list_pending_txs();
    assert(pending.size() == 1 && pending[0] == 42);
    assert(rec->read(1, 0, got.data(), 1));
    assert(got == d_old);

    // Abort tx 42 -> d_old remains, space reclaimed
    assert(rec->abort(42));
    assert(rec->flush());
    assert(rec->list_pending_txs().empty());
    assert(rec->read(1, 0, got.data(), 1));
    assert(got == d_old);

    // Prepare tx 43 + Commit tx 43 -> d_new2 becomes visible atomically
    assert(rec->prepare(43, 1, 0, d_new2.data(), 1));
    assert(rec->commit(43));
    assert(rec->flush());
    assert(rec->read(1, 0, got.data(), 1));
    assert(got == d_new2);

    std::cout << "[PASS] test_prepare_commit_abort_ec_semantics\n";
}

void test_threaded_logging_no_gc_endurance() {
    // Small 8 MiB device (data area ~6 MiB = 1536 AUs) with 4 MiB object overwritten 10x!
    // Must live cleanly without GC via Append -> Threaded Logging + Quarantine + Meta Compaction!
    MemBlockDevice dev(8ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size        = 4096;
    cfg.seg_aus        = 128; // 512 KiB segments
    cfg.total_bytes    = 8ULL << 20;
    cfg.meta_log_bytes = 1ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store != nullptr);
    const uint32_t obj_aus = 1024; // 4 MiB (~67% of data capacity)
    assert(store->create_object(1, obj_aus));

    std::vector<std::vector<uint8_t>> model(obj_aus, std::vector<uint8_t>(4096, 0));
    std::mt19937_64 rng(12345);

    // Prefill all 1024 AUs
    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
        auto blk = make_pattern(4096, 1, lba + 1);
        assert(store->write(1, lba, blk.data(), 1));
        model[lba] = blk;
    }
    assert(store->flush());

    // 10,000 random 4K overwrites (40 MiB written on 6 MiB data area -> >6x turnover!)
    for (int step = 0; step < 10000; ++step) {
        uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
        auto blk = make_pattern(4096, 1, 100000 + step);
        assert(store->write(1, lba, blk.data(), 1));
        model[lba] = blk;
        if ((step % 64) == 63) {
            assert(store->flush());
        }
    }
    assert(store->flush());

    auto st = store->stats();
    assert(st.threaded_allocs > 0);
    std::cout << "  [info] threaded_allocs=" << st.threaded_allocs
              << " append_allocs=" << st.append_allocs
              << " meta_segs=" << st.meta_segments
              << " meta_compactions=" << st.meta_compactions
              << " dense_compactions=" << st.dense_compactions
              << " live_aus=" << st.live_aus << "\n";

    // Reopen and verify all 1024 AUs bit-for-bit
    store.reset();
    auto reopened = Store::open(&dev);
    assert(reopened != nullptr);
    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, lba, got.data(), 1));
        assert(got == model[lba]);
    }

    std::cout << "[PASS] test_threaded_logging_no_gc_endurance\n";
}

void test_crash_reorder_torn_write_fuzzer() {
    // Simulates sudden power loss with arbitrary write reordering and torn 4 KiB sectors
    // across writes, flushes, snapshots, prepare/commit/abort, threaded logging, and compaction!
    StoreFormatConfig cfg;
    cfg.au_size        = 4096;
    cfg.seg_aus        = 128;
    cfg.total_bytes    = 12ULL << 20;
    cfg.meta_log_bytes = 2ULL << 20;

    auto dev   = std::make_unique<FaultInjectDevice>(cfg.total_bytes);
    auto store = Store::format(dev.get(), cfg);
    assert(store != nullptr);

    const uint32_t obj_aus = 256;
    assert(store->create_object(1, obj_aus));
    assert(store->flush());

    // Reference model of last FLUSHED (durable) state and current (unflushed) state
    struct Model {
        std::vector<std::vector<uint8_t>> live;
        std::map<uint64_t, std::vector<std::vector<uint8_t>>> snaps;
        std::map<uint64_t, std::pair<uint32_t, std::vector<uint8_t>>> pending_tx;
    };

    Model durable_model;
    durable_model.live.assign(obj_aus, std::vector<uint8_t>(4096, 0));
    Model live_model = durable_model;

    std::mt19937_64 rng(0xC0FFEE1234ULL);
    uint64_t next_tx = 1;
    int crash_checks = 0;

    for (int iter = 0; iter < 400; ++iter) {
        int action = static_cast<int>(rng() % 100);
        if (action < 55) {
            // Random 1..4 AU write (unflushed)
            uint16_t len = static_cast<uint16_t>(1 + (rng() % 4));
            uint32_t lba = static_cast<uint32_t>(rng() % (obj_aus - len + 1));
            auto data = make_pattern(4096, len, static_cast<uint64_t>(iter) * 1000 + lba);
            assert(store->write(1, lba, data.data(), len));
            for (uint16_t k = 0; k < len; ++k) {
                live_model.live[lba + k].assign(data.begin() + k * 4096, data.begin() + (k + 1) * 4096);
            }
        } else if (action < 70) {
            // Prepare TX (single AU)
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            auto data = make_pattern(4096, 1, 900000 + next_tx);
            assert(store->prepare(next_tx, 1, lba, data.data(), 1));
            live_model.pending_tx[next_tx] = {lba, data};
            next_tx++;
        } else if (action < 80 && !live_model.pending_tx.empty()) {
            // Commit or Abort oldest pending TX
            auto it = live_model.pending_tx.begin();
            uint64_t tx_id = it->first;
            if (rng() % 2 == 0) {
                assert(store->commit(tx_id));
                live_model.live[it->second.first] = it->second.second;
            } else {
                assert(store->abort(tx_id));
            }
            live_model.pending_tx.erase(it);
        } else if (action < 88 && live_model.snaps.size() < 5) {
            uint64_t sg = 0;
            assert(store->create_snapshot(1, sg));
            live_model.snaps[sg] = live_model.live;
        } else if (action < 90 && !live_model.snaps.empty()) {
            auto it = live_model.snaps.begin();
            std::advance(it, rng() % live_model.snaps.size());
            assert(store->delete_snapshot(1, it->first));
            live_model.snaps.erase(it);
        } else if (action < 95) {
            // Random DISCARD / TRIM (1..4 AUs)
            uint16_t len = static_cast<uint16_t>(1 + (rng() % 4));
            uint32_t lba = static_cast<uint32_t>(rng() % (obj_aus - len + 1));
            assert(store->discard(1, lba, len));
            for (uint16_t k = 0; k < len; ++k) {
                std::fill(live_model.live[lba + k].begin(), live_model.live[lba + k].end(), 0);
            }
        } else {
            // Flush!
            assert(store->flush());
            durable_model = live_model;
        }

        // Every 8 iterations, simulate sudden power loss with arbitrary reorder/torn writes!
        if ((iter % 8) == 7) {
            // Test 1: clean power loss (no unflushed writes survived) -> MUST match durable_model exactly!
            {
                auto crashed_dev = dev->simulate_clean_power_loss();
                auto rec = Store::open(crashed_dev.get());
                assert(rec != nullptr);
                for (uint32_t lba = 0; lba < obj_aus; ++lba) {
                    std::vector<uint8_t> got(4096);
                    assert(rec->read(1, lba, got.data(), 1));
                    assert(got == durable_model.live[lba]);
                }
                for (const auto& [sg, snap_data] : durable_model.snaps) {
                    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
                        std::vector<uint8_t> got(4096);
                        assert(rec->read(1, lba, got.data(), 1, sg));
                        assert(got == snap_data[lba]);
                    }
                }
            }
            // Test 2: dirty power loss (random subset/reorder/torn 4K writes) ->
            // Must recover cleanly, never corrupt durable blocks, and every block must be valid!
            {
                auto crashed_dev = dev->simulate_power_loss(rng);
                auto rec = Store::open(crashed_dev.get());
                assert(rec != nullptr);
                // Any snapshot that existed in BOTH durable and live must match bit-for-bit!
                for (const auto& [sg, snap_data] : durable_model.snaps) {
                    if (live_model.snaps.contains(sg)) {
                        for (uint32_t lba = 0; lba < obj_aus; ++lba) {
                            std::vector<uint8_t> got(4096);
                            assert(rec->read(1, lba, got.data(), 1, sg));
                            assert(got == snap_data[lba]);
                        }
                    }
                }
                // Any LBA not touched since last flush MUST still equal durable_model!
                for (uint32_t lba = 0; lba < obj_aus; ++lba) {
                    if (live_model.live[lba] == durable_model.live[lba]) {
                        std::vector<uint8_t> got(4096);
                        assert(rec->read(1, lba, got.data(), 1));
                        assert(got == durable_model.live[lba]);
                    }
                }
                // Must be able to continue writing & flushing on the recovered store!
                auto extra = make_pattern(4096, 1, 777777 + iter);
                assert(rec->write(1, 0, extra.data(), 1));
                assert(rec->flush());
                std::vector<uint8_t> got(4096);
                assert(rec->read(1, 0, got.data(), 1));
                assert(got == extra);
            }
            crash_checks++;
        }
    }

    std::cout << "[PASS] test_crash_reorder_torn_write_fuzzer (" << crash_checks << " power-loss simulations)\n";
}

void test_concurrent_readers_and_writers_iouring() {
    const std::string path = "/dev/shm/rawlogstore_mt_test.img";
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size        = 4096;
        cfg.seg_aus        = 128;
        cfg.total_bytes    = 16ULL << 20;
        cfg.meta_log_bytes = 2ULL << 20;

        IoUringDevice dev(path, cfg.total_bytes, /*direct_io=*/true, 128);
        auto store = Store::format(&dev, cfg);
        assert(store != nullptr);

        const uint32_t obj_aus = 512;
        assert(store->create_object(1, obj_aus));

        // Fill each AU with self-verifying pattern: [lba, gen_tag, ...repeated]
        for (uint32_t lba = 0; lba < obj_aus; ++lba) {
            AlignedBuffer blk(4096, 4096);
            auto* u = reinterpret_cast<uint32_t*>(blk.ptr);
            for (size_t i = 0; i < 1024; i += 2) {
                u[i]     = lba;
                u[i + 1] = 1;
            }
            assert(store->write(1, lba, blk.ptr, 1));
        }
        assert(store->flush());

        std::atomic<bool> stop{false};
        std::atomic<uint64_t> reads_done{0};

        // 4 concurrent reader threads doing read_batch(16) and checking NO torn/corrupt blocks!
        std::vector<std::thread> readers;
        for (int t = 0; t < 4; ++t) {
            readers.emplace_back([&, t]() {
                std::mt19937_64 rng(9000 + t);
                AlignedBuffer batch_buf(16 * 4096, 4096);
                std::vector<ReadOp> ops(16);
                while (!stop.load(std::memory_order_relaxed)) {
                    for (int k = 0; k < 16; ++k) {
                        uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
                        ops[k] = {1, lba, batch_buf.bytes() + k * 4096, 1, kGenInfinity};
                    }
                    assert(store->read_batch(ops));
                    for (int k = 0; k < 16; ++k) {
                        const auto* u = reinterpret_cast<const uint32_t*>(ops[k].buf);
                        uint32_t expected_lba = ops[k].lba_au;
                        uint32_t tag          = u[1];
                        assert(tag >= 1);
                        for (size_t i = 0; i < 1024; i += 2) {
                            assert(u[i] == expected_lba);
                            assert(u[i + 1] == tag); // No torn block!
                        }
                    }
                    reads_done.fetch_add(16, std::memory_order_relaxed);
                }
            });
        }

        // Writer thread overwriting 4000 random blocks with flushes (triggering Threaded mode + quarantine drain)
        std::mt19937_64 wrng(777);
        AlignedBuffer wblk(4096, 4096);
        for (uint32_t step = 2; step <= 4001; ++step) {
            uint32_t lba = static_cast<uint32_t>(wrng() % obj_aus);
            auto* u = reinterpret_cast<uint32_t*>(wblk.ptr);
            for (size_t i = 0; i < 1024; i += 2) {
                u[i]     = lba;
                u[i + 1] = step;
            }
            assert(store->write(1, lba, wblk.ptr, 1));
            if ((step % 32) == 0) assert(store->flush());
        }
        assert(store->flush());

        stop.store(true, std::memory_order_relaxed);
        for (auto& th : readers) th.join();
        assert(reads_done.load() > 0);
        std::cout << "[PASS] test_concurrent_readers_and_writers_iouring (reads_verified="
                  << reads_done.load() << ")\n";
    }
    ::unlink(path.c_str());
}

void test_dynamic_meta_segments_and_dense_compaction() {
    // Small 256 KiB segments (seg_aus = 64) on a 16 MiB device:
    // Forces dynamic META segment allocation, incremental rolling compaction,
    // CompactDenseRegion emission, and returning freed META segments to FREE pool!
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 4096;
    cfg.seg_aus     = 64; // 256 KiB segments
    cfg.total_bytes = 16ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store != nullptr);

    const uint32_t obj_aus = 512; // 2 MiB (2 regions of 256 AUs)
    assert(store->create_object(1, obj_aus));

    std::vector<std::vector<uint8_t>> model(obj_aus, std::vector<uint8_t>(4096, 0));
    std::mt19937_64 rng(20261209ULL);

    // Promote both regions to dense and generate enough meta batches to span many 256 KiB META segments
    uint64_t snap0 = 0;
    std::vector<std::vector<uint8_t>> snap0_model;

    for (int step = 0; step < 6000; ++step) {
        uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
        auto blk = make_pattern(4096, 1, 500000 + step);
        assert(store->write(1, lba, blk.data(), 1));
        model[lba] = blk;

        if (step == 2000) {
            assert(store->create_snapshot(1, snap0));
            snap0_model = model;
        }
        // Flush frequently (every 16 ops) to create lots of 4 KiB meta batches and span many META segments
        if ((step % 16) == 15) {
            assert(store->flush());
        }
    }
    assert(store->flush());

    auto st = store->stats();
    std::cout << "  [info] meta_segs=" << st.meta_segments
              << " meta_compactions=" << st.meta_compactions
              << " dense_compactions=" << st.dense_compactions
              << " free_segs=" << st.free_segments << "\n";
    assert(st.meta_compactions > 0);
    assert(st.dense_compactions > 0);

    // Reopen via streaming segment-by-segment replay and verify live + snapshot bit-for-bit!
    store.reset();
    auto reopened = Store::open(&dev);
    assert(reopened != nullptr);

    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, lba, got.data(), 1));
        assert(got == model[lba]);
        assert(reopened->read(1, lba, got.data(), 1, snap0));
        assert(got == snap0_model[lba]);
    }

    // Delete snapshot, compact, reopen again
    assert(reopened->delete_snapshot(1, snap0));
    assert(reopened->flush());
    assert(reopened->compact_meta_log());
    reopened.reset();

    auto reopened2 = Store::open(&dev);
    assert(reopened2 != nullptr);
    assert(reopened2->list_snapshots(1).empty());
    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
        std::vector<uint8_t> got(4096);
        assert(reopened2->read(1, lba, got.data(), 1));
        assert(got == model[lba]);
    }

    std::cout << "[PASS] test_dynamic_meta_segments_and_dense_compaction\n";
}

void test_discard_trim_and_snapshot_preservation() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 4096;
    cfg.seg_aus     = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 512)); // 2 regions (0..255, 256..511)

    // Promote region 0 to dense by writing 80 scattered blocks
    std::map<uint32_t, std::vector<uint8_t>> orig;
    for (uint32_t i = 0; i < 80; ++i) {
        uint32_t lba = i * 2;
        auto blk = make_pattern(4096, 1, 7000 + i);
        assert(store->write(1, lba, blk.data(), 1));
        orig[lba] = blk;
    }
    assert(store->flush());
    assert(store->stats().dense_regions == 1);

    // Take snapshot s0, then DISCARD the entire region 0!
    uint64_t s0 = 0;
    assert(store->create_snapshot(1, s0));
    assert(store->discard(1, 0, 256));
    assert(store->flush());

    // Dense region 0 should have demoted back to extent mode (0 dense regions!)
    assert(store->stats().dense_regions == 0);
    assert(store->stats().history_entries == 80);

    // Live must read all zeros, while snapshot s0 must STILL read all original data!
    std::vector<uint8_t> zeros(4096, 0);
    for (const auto& [lba, exp] : orig) {
        std::vector<uint8_t> got_live(4096), got_snap(4096);
        assert(store->read(1, lba, got_live.data(), 1));
        assert(got_live == zeros);
        assert(store->read(1, lba, got_snap.data(), 1, s0));
        assert(got_snap == exp);
    }

    // Reopen and verify persistence
    store.reset();
    auto rec = Store::open(&dev);
    assert(rec != nullptr);
    for (const auto& [lba, exp] : orig) {
        std::vector<uint8_t> got_live(4096), got_snap(4096);
        assert(rec->read(1, lba, got_live.data(), 1));
        assert(got_live == zeros);
        assert(rec->read(1, lba, got_snap.data(), 1, s0));
        assert(got_snap == exp);
    }

    // Delete snapshot s0 -> all 80 discarded blocks must be reclaimed!
    auto live_before = rec->stats().live_aus;
    assert(rec->delete_snapshot(1, s0));
    assert(rec->flush());
    assert(rec->stats().live_aus == live_before - 80);
    assert(rec->stats().history_entries == 0);

    std::cout << "[PASS] test_discard_trim_and_snapshot_preservation\n";
}

void test_obj_meta_and_compaction() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 4096;
    cfg.seg_aus     = 64; // 256 KiB segments
    cfg.total_bytes = 16ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store->create_object(1, 256));

    const std::string meta_v1 = "state=IN_SYNC;ballot=10;ec=5+2;owner=ost-1";
    const std::string meta_v2 = "state=DIRTY;ballot=11;ec=5+2;owner=ost-2";
    assert(store->set_object_meta(1, meta_v1.data(), static_cast<uint32_t>(meta_v1.size())));
    assert(store->flush());

    std::vector<uint8_t> got;
    assert(store->get_object_meta(1, got));
    assert(std::string(got.begin(), got.end()) == meta_v1);

    // Update meta, force compaction across segments, reopen and verify latest blob!
    assert(store->set_object_meta(1, meta_v2.data(), static_cast<uint32_t>(meta_v2.size())));
    for (int i = 0; i < 200; ++i) {
        auto blk = make_pattern(4096, 1, 80000 + i);
        assert(store->write(1, i % 64, blk.data(), 1));
        if ((i % 16) == 15) assert(store->flush());
    }
    assert(store->flush());
    assert(store->compact_meta_log());

    store.reset();
    auto rec = Store::open(&dev);
    assert(rec != nullptr);
    assert(rec->get_object_meta(1, got));
    assert(std::string(got.begin(), got.end()) == meta_v2);
    std::cout << "[PASS] test_obj_meta_and_compaction\n";
}

void test_ec_swap_write_and_xor_apply() {
    // Simulates 2+1 EC stripe (obj 1 = D0, obj 2 = D1, obj 3 = P)
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 4096;
    cfg.seg_aus     = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store->create_object(1, 64));
    assert(store->create_object(2, 64));
    assert(store->create_object(3, 64));

    auto d0_old = make_pattern(4096, 1, 101);
    auto d1_old = make_pattern(4096, 1, 102);
    std::vector<uint8_t> p_old(4096);
    for (size_t i = 0; i < 4096; ++i) p_old[i] = d0_old[i] ^ d1_old[i];

    assert(store->write(1, 0, d0_old.data(), 1));
    assert(store->write(2, 0, d1_old.data(), 1));
    assert(store->write(3, 0, p_old.data(), 1));
    assert(store->flush());

    // Update D0 -> d0_new via swap_write + xor_apply (2-phase, write-hole-free!)
    auto d0_new = make_pattern(4096, 1, 201);
    std::vector<uint8_t> delta(4096, 0);
    assert(store->swap_write(100, 1, 0, d0_new.data(), 1, delta.data()));
    assert(store->xor_apply(101, 3, 0, delta.data(), 1));
    assert(store->flush());

    // BEFORE commit: D0 and P must still read old values (zero write hole!)
    std::vector<uint8_t> r_d0(4096), r_d1(4096), r_p(4096);
    assert(store->read(1, 0, r_d0.data(), 1));
    assert(store->read(3, 0, r_p.data(), 1));
    assert(r_d0 == d0_old);
    assert(r_p == p_old);

    // Commit both -> D0 ^ D1 == P must hold!
    assert(store->commit(100));
    assert(store->commit(101));
    assert(store->flush());

    assert(store->read(1, 0, r_d0.data(), 1));
    assert(store->read(2, 0, r_d1.data(), 1));
    assert(store->read(3, 0, r_p.data(), 1));
    assert(r_d0 == d0_new);
    for (size_t i = 0; i < 4096; ++i) {
        assert((r_d0[i] ^ r_d1[i]) == r_p[i]);
    }
    std::cout << "[PASS] test_ec_swap_write_and_xor_apply\n";
}

void test_async_read_iouring_event_loop() {
    const std::string path = "/dev/shm/rawlogstore_async_test.img";
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size     = 4096;
        cfg.seg_aus     = 128;
        cfg.total_bytes = 16ULL << 20;

        IoUringDevice dev(path, cfg.total_bytes, /*direct_io=*/true, 128);
        auto store = Store::format(&dev, cfg);
        assert(store->create_object(1, 128));

        std::vector<std::vector<uint8_t>> expected(64);
        for (uint32_t i = 0; i < 64; ++i) {
            expected[i] = make_pattern(4096, 1, 9000 + i);
            assert(store->write(1, i, expected[i].data(), 1));
        }
        assert(store->flush());

        // Caller-owned non-blocking io_uring queue (mirrors rawstor-ost rawio::Queue)
        IoUringAsyncQueue q(dev.fd(), 128);
        AlignedBuffer out_buf(64 * 4096, 4096);
        int completed = 0;
        for (uint32_t i = 0; i < 64; ++i) {
            store->read_async(&q, 1, i, out_buf.bytes() + i * 4096, 1, [&](bool ok) {
                assert(ok);
                completed++;
            });
        }
        while (completed < 64) {
            q.submit_and_poll(1);
        }
        for (uint32_t i = 0; i < 64; ++i) {
            assert(std::memcmp(out_buf.bytes() + i * 4096, expected[i].data(), 4096) == 0);
        }
    }
    ::unlink(path.c_str());
    std::cout << "[PASS] test_async_read_iouring_event_loop\n";
}

void test_sub_au_hdd_64k_coalescing() {
    // Cold HDD mode: au_size = 64 KiB, seg_aus = 64 (4 MiB segments)
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 65536; // 64 KiB AU!
    cfg.seg_aus     = 64;    // 4 MiB segments
    cfg.total_bytes = 32ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 32)); // 2 MiB object (32 x 64 KiB AUs)

    // 1. Write 16 sequential 4 KiB blocks into AU 0 -> coalesces to full 64 KiB with ZERO RMW!
    std::vector<uint8_t> au0_exp(65536);
    for (uint32_t s = 0; s < 16; ++s) {
        auto blk = make_pattern(4096, 1, 3000 + s);
        std::memcpy(au0_exp.data() + s * 4096, blk.data(), 4096);
        assert(store->write_bytes(1, s * 4096ULL, blk.data(), 4096));
    }

    // 2. Write only two 4 KiB slices (slices 2 and 7) into AU 1 -> partial AU (deferred RMW on flush)
    auto s2 = make_pattern(4096, 1, 4002);
    auto s7 = make_pattern(4096, 1, 4007);
    assert(store->write_bytes(1, 65536ULL + 2 * 4096ULL, s2.data(), 4096));
    assert(store->write_bytes(1, 65536ULL + 7 * 4096ULL, s7.data(), 4096));

    // Verify reads BEFORE flush (served from sub-AU overlay)
    std::vector<uint8_t> got_au0(65536), got_s2(4096), got_s7(4096), got_s0(4096), zeros(4096, 0);
    assert(store->read_bytes(1, 0, got_au0.data(), 65536));
    assert(got_au0 == au0_exp);
    assert(store->read_bytes(1, 65536ULL + 2 * 4096ULL, got_s2.data(), 4096));
    assert(got_s2 == s2);
    assert(store->read_bytes(1, 65536ULL + 7 * 4096ULL, got_s7.data(), 4096));
    assert(got_s7 == s7);
    assert(store->read_bytes(1, 65536ULL, got_s0.data(), 4096));
    assert(got_s0 == zeros);

    // Flush + reopen -> verify persistence of both coalesced AU 0 and partial-RMW AU 1!
    assert(store->flush());
    store.reset();
    auto rec = Store::open(&dev);
    assert(rec != nullptr);

    assert(rec->read_bytes(1, 0, got_au0.data(), 65536));
    assert(got_au0 == au0_exp);
    assert(rec->read_bytes(1, 65536ULL + 2 * 4096ULL, got_s2.data(), 4096));
    assert(got_s2 == s2);
    assert(rec->read_bytes(1, 65536ULL + 7 * 4096ULL, got_s7.data(), 4096));
    assert(got_s7 == s7);

    // Overwrite slice 2 again (RMW against existing on-disk AU 1, preserving slice 7!)
    auto s2_v2 = make_pattern(4096, 1, 4999);
    assert(rec->write_bytes(1, 65536ULL + 2 * 4096ULL, s2_v2.data(), 4096));
    assert(rec->flush());
    assert(rec->read_bytes(1, 65536ULL + 2 * 4096ULL, got_s2.data(), 4096));
    assert(got_s2 == s2_v2);
    assert(rec->read_bytes(1, 65536ULL + 7 * 4096ULL, got_s7.data(), 4096));
    assert(got_s7 == s7);

    std::cout << "[PASS] test_sub_au_hdd_64k_coalescing\n";
}

void test_hot_block_lockfree_coalescing() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 4096;
    cfg.seg_aus     = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store->create_object(1, 64));

    std::vector<uint8_t> last_blk;
    for (int i = 0; i < 50; ++i) {
        last_blk = make_pattern(4096, 1, 55000 + i);
        assert(store->write(1, 0, last_blk.data(), 1));
    }
    auto st = store->stats();
    // All 50 overwrites must coalesce onto 1 single PBA allocation!
    assert(st.append_allocs == 1);
    assert(st.quarantined_aus == 0);

    std::vector<uint8_t> got(4096);
    assert(store->read(1, 0, got.data(), 1));
    assert(got == last_blk);

    assert(store->flush());
    store.reset();
    auto rec = Store::open(&dev);
    assert(rec != nullptr);
    assert(rec->read(1, 0, got.data(), 1));
    assert(got == last_blk);
    std::cout << "[PASS] test_hot_block_lockfree_coalescing\n";
}

void test_mid_log_corruption_detection() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size     = 4096;
    cfg.seg_aus     = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = Store::format(&dev, cfg);
    assert(store->create_object(1, 64));
    assert(store->flush()); // batch LSN 1 at meta_seg 0, offset 0

    auto b1 = make_pattern(4096, 1, 111);
    auto b2 = make_pattern(4096, 1, 222);
    assert(store->write(1, 0, b1.data(), 1));
    assert(store->flush()); // batch LSN 2 at meta_seg 0, offset 4096
    assert(store->write(1, 1, b2.data(), 1));
    assert(store->flush()); // batch LSN 3 at meta_seg 0, offset 8192
    store.reset();

    // Corrupt 1 byte inside batch LSN 2 payload (offset = data_offset(8192) + 4096 + 60)
    uint64_t lsn2_byte_off = 8192 + 4096 + 60;
    uint8_t orig_byte = 0;
    assert(dev.pread_exact(lsn2_byte_off, &orig_byte, 1));
    uint8_t bad_byte = orig_byte ^ 0xFF;
    assert(dev.pwrite_exact(lsn2_byte_off, &bad_byte, 1));

    // Mid-log corruption MUST fail Store::open() instead of silently truncating!
    auto failed_open = Store::open(&dev);
    assert(failed_open == nullptr);

    // Restore LSN 2 -> Store::open() succeeds and sees both b1 and b2!
    assert(dev.pwrite_exact(lsn2_byte_off, &orig_byte, 1));
    auto ok_open = Store::open(&dev);
    assert(ok_open != nullptr);
    std::vector<uint8_t> got(4096);
    assert(ok_open->read(1, 0, got.data(), 1) && got == b1);
    assert(ok_open->read(1, 1, got.data(), 1) && got == b2);

    std::cout << "[PASS] test_mid_log_corruption_detection\n";
}

void test_rawio_queue_adapter_integration() {
    const std::string path = "/dev/shm/rawlogstore_rawio_adapter_test.img";
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size     = 4096;
        cfg.seg_aus     = 128;
        cfg.total_bytes = 16ULL << 20;

        IoUringDevice dev(path, cfg.total_bytes, /*direct_io=*/true, 128);
        auto store = Store::format(&dev, cfg);
        assert(store->create_object(1, 64));

        std::vector<std::vector<uint8_t>> expected(32);
        for (uint32_t i = 0; i < 32; ++i) {
            expected[i] = make_pattern(4096, 1, 77000 + i);
            assert(store->write(1, i, expected[i].data(), 1));
        }
        assert(store->flush());

        // Real librawio rawio::Queue event loop bridged via RawioQueueAdapter!
        auto rq = rawio::Queue::create(128);
        RawioQueueAdapter adapter(rq.get(), dev.fd());
        AlignedBuffer out_buf(32 * 4096, 4096);
        int completed = 0;
        for (uint32_t i = 0; i < 32; ++i) {
            store->read_async(&adapter, 1, i, out_buf.bytes() + i * 4096, 1, [&](bool ok) {
                assert(ok);
                completed++;
            });
        }
        while (completed < 32) {
            rq->wait();
        }
        for (uint32_t i = 0; i < 32; ++i) {
            assert(std::memcmp(out_buf.bytes() + i * 4096, expected[i].data(), 4096) == 0);
        }

        // Also verify non-blocking flush_async() with group-commit piggybacking on rawio::Queue!
        auto b_new = make_pattern(4096, 1, 99999);
        assert(store->write(1, 0, b_new.data(), 1));
        int flushes_done = 0;
        store->flush_async(&adapter, [&](bool ok) { assert(ok); flushes_done++; });
        store->flush_async(&adapter, [&](bool ok) { assert(ok); flushes_done++; });
        while (flushes_done < 2) {
            rq->wait();
        }
        store.reset();
        auto reopened = Store::open(&dev);
        assert(reopened != nullptr);
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, 0, got.data(), 1) && got == b_new);
    }
    ::unlink(path.c_str());
    std::cout << "[PASS] test_rawio_queue_adapter_integration\n";
}

void test_async_flush_compaction_and_mixed_sync() {
    const std::string path = "/dev/shm/rawlogstore_async_compact_test.img";
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size     = 4096;
        cfg.seg_aus     = 64; // 256 KiB segments -> triggers async rolling compaction
        cfg.total_bytes = 8ULL << 20;

        IoUringDevice dev(path, cfg.total_bytes, /*direct_io=*/true, 128);
        auto store = Store::format(&dev, cfg);
        assert(store != nullptr);
        assert(store->create_object(1, 16));

        auto rq = rawio::Queue::create(128);
        RawioQueueAdapter adapter(rq.get(), dev.fd());

        // Spawn a thread that periodically calls sync flush() concurrently with flush_async()
        std::atomic<bool> stop_sync{false};
        std::thread sync_th([&] {
            while (!stop_sync.load(std::memory_order_relaxed)) {
                assert(store->flush());
                std::this_thread::yield();
            }
        });

        std::vector<uint8_t> last_blk;
        // Each flush writes at least 1 4 KiB meta batch; 256 KiB seg holds ~63 batches ->
        // 220 async flushes cross > 3 META segments and trigger compact_oldest_meta_seg_async!
        for (int iter = 0; iter < 220; ++iter) {
            last_blk = make_pattern(4096, 1, 88000 + iter);
            assert(store->write(1, iter % 16, last_blk.data(), 1));
            bool done = false;
            store->flush_async(&adapter, [&](bool ok) {
                assert(ok);
                done = true;
            });
            while (!done) {
                rq->wait();
            }
        }

        stop_sync.store(true, std::memory_order_relaxed);
        sync_th.join();

        auto st = store->stats();
        assert(st.meta_compactions > 0);

        store.reset();
        auto reopened = Store::open(&dev);
        assert(reopened != nullptr);
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, 219 % 16, got.data(), 1) && got == last_blk);
    }
    ::unlink(path.c_str());
    std::cout << "[PASS] test_async_flush_compaction_and_mixed_sync\n";
}

} // namespace

int main() {
    test_basic_rw_and_adaptive_map();
    test_snapshots_birth_death_and_delete();
    test_prepare_commit_abort_ec_semantics();
    test_threaded_logging_no_gc_endurance();
    test_crash_reorder_torn_write_fuzzer();
    test_concurrent_readers_and_writers_iouring();
    test_dynamic_meta_segments_and_dense_compaction();
    test_discard_trim_and_snapshot_preservation();
    test_obj_meta_and_compaction();
    test_ec_swap_write_and_xor_apply();
    test_async_read_iouring_event_loop();
    test_sub_au_hdd_64k_coalescing();
    test_hot_block_lockfree_coalescing();
    test_mid_log_corruption_detection();
    test_rawio_queue_adapter_integration();
    test_async_flush_compaction_and_mixed_sync();
    std::cout << "ALL TESTS PASSED!\n";
    return 0;
}
