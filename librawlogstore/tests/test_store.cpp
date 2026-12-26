#include "test_devices.hpp"
#include <rawio/queue.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include "test_hooks.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <iostream>
#include <map>
#include <mutex>
#include <poll.h>
#include <random>
#include <stdexcept>
#include <string_view>
#include <sys/resource.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <vector>
#include <xxhash.h>

using namespace rawlog;

namespace {

unsigned history_seed = 0, history_step = 0;

[[noreturn]] void
test_assertion_failed(const char* expression, const char* file, int line) {
    if (history_seed)
        std::cerr << "history seed " << history_seed << " step " << history_step
                  << '\n';
    std::cerr << file << ':' << line << ": check failed: " << expression
              << '\n';
    std::abort();
}

} // namespace

#undef assert
#define assert(expression)                                                     \
    ((expression) ? static_cast<void>(0)                                       \
                  : test_assertion_failed(#expression, __FILE__, __LINE__))

namespace {

class TestTempDir {
public:
    TestTempDir() {
        const char* tmpdir = std::getenv("TMPDIR");
        std::string pattern = std::string(tmpdir != nullptr ? tmpdir : "/tmp") +
                              "/rawlogstore-test-XXXXXX";
        std::vector<char> path(pattern.begin(), pattern.end());
        path.push_back('\0');
        char* dir = ::mkdtemp(path.data());
        if (dir == nullptr) {
            throw std::system_error(
                errno, std::generic_category(), "mkdtemp failed"
            );
        }
        dir_ = dir;
    }

    ~TestTempDir() { ::rmdir(dir_.c_str()); }

    const std::string& path() const { return dir_; }

    std::string file(const char* name) const { return dir_ + '/' + name; }

private:
    std::string dir_;
};

// Keep AU-based test scenarios readable while exercising the public byte API.
static bool write_aus(
    TestStore& store, uint32_t id, uint32_t lba, const void* data,
    uint16_t count
) {
    const uint64_t au = store.config().au_size;
    return store.write_bytes(id, lba * au, data, count * au);
}

std::vector<uint8_t>
make_pattern(uint32_t au_size, uint16_t len_aus, uint64_t seed) {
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

template <typename T, typename Fn>
rawstd::Task<void> spawn_then(rawstd::Task<T> task, Fn cb) {
    cb(co_await std::move(task));
}

template <typename Done, typename Step>
void wait_for_async(Done done, Step step) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!done()) {
        if (std::chrono::steady_clock::now() >= deadline)
            throw std::runtime_error("async test completion deadline exceeded");
        try {
            step();
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME)
                throw;
        }
    }
}

bool wait_for_first_read_checkpoint(
    const std::atomic<bool>& in_pread, const std::atomic<bool>& done
) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!in_pread.load(std::memory_order_acquire) &&
           !done.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::yield();
    }
    return in_pread.load(std::memory_order_acquire);
}

void test_basic_rw_and_adaptive_map() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 256; // 1 MiB segments
    cfg.total_bytes = 32ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 2048)); // 8 MiB object

    // Sequential write -> should stay in extent mode
    auto seq_data = make_pattern(4096, 64, 100);
    assert(write_aus(*store, 1, 0, seq_data.data(), 64));
    auto st1 = store->stats();
    assert(st1.extent_regions >= 1);
    assert(st1.dense_regions == 0);

    // Verify read before flush (from RAM staging buffer)
    std::vector<uint8_t> rbuf(64 * 4096);
    assert(store->read(1, 0, rbuf.data(), 64));
    assert(rbuf == seq_data);

    // Random 4K overwrites in region 1 (LBAs 256..511) to trigger promotion to
    // dense mode
    std::map<uint32_t, std::vector<uint8_t>> expected;
    for (uint32_t i = 0; i < 80; ++i) {
        uint32_t lba = 256 + i * 2;
        auto blk = make_pattern(4096, 1, 1000 + i);
        assert(write_aus(*store, 1, lba, blk.data(), 1));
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
    auto reopened = TestStore::open(&dev);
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
    cfg.au_size = 4096;
    cfg.seg_aus = 256;
    cfg.total_bytes = 32ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store->create_object(1, 512));

    auto v0_a = make_pattern(4096, 1, 1);
    auto v0_b = make_pattern(4096, 1, 2);
    auto v1_b = make_pattern(4096, 1, 3);
    auto v2_a = make_pattern(4096, 1, 4);
    auto v2_b = make_pattern(4096, 1, 5);

    // gen 0: write A=v0_a, B=v0_b
    assert(write_aus(*store, 1, 0, v0_a.data(), 1));
    assert(write_aus(*store, 1, 1, v0_b.data(), 1));
    uint64_t s0 = 0;
    assert(store->create_snapshot(1, s0)); // s0=0, cur_gen=1

    // gen 1: overwrite B=v1_b (A untouched!)
    assert(write_aus(*store, 1, 1, v1_b.data(), 1));
    uint64_t s1 = 0;
    assert(store->create_snapshot(1, s1)); // s1=1, cur_gen=2

    // gen 2: overwrite A=v2_a, B=v2_b
    assert(write_aus(*store, 1, 0, v2_a.data(), 1));
    assert(write_aus(*store, 1, 1, v2_b.data(), 1));
    assert(store->flush());

    auto check = [&](TestStore* st, uint64_t snap, uint32_t lba,
                     const std::vector<uint8_t>& exp) {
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

    // Delete middle snapshot s1: v1_b must be freed, v0_a must stay alive for
    // s0!
    auto live_before = store->stats().live_aus;
    assert(store->delete_snapshot(1, s1));
    assert(store->flush());
    assert(store->stats().quarantined_aus != 0);
    uint64_t flushes_before = store->stats().flushes_total;
    assert(store->flush());
    assert(store->stats().flushes_total == flushes_before);
    store = TestStore::open(&dev);
    assert(store != nullptr);
    auto live_after = store->stats().live_aus;
    assert(live_after == live_before - 1);

    check(store.get(), kGenInfinity, 0, v2_a);
    check(store.get(), kGenInfinity, 1, v2_b);
    check(store.get(), s0, 0, v0_a);
    check(store.get(), s0, 1, v0_b);

    // Compact meta-log, reopen, and verify snapshots survived compaction!
    assert(store->compact_meta_log());
    store.reset();
    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    check(reopened.get(), kGenInfinity, 0, v2_a);
    check(reopened.get(), kGenInfinity, 1, v2_b);
    check(reopened.get(), s0, 0, v0_a);
    check(reopened.get(), s0, 1, v0_b);

    // Delete s0: both v0_a and v0_b must be freed!
    auto live_before2 = reopened->stats().live_aus;
    assert(reopened->delete_snapshot(1, s0));
    assert(reopened->flush());
    reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    assert(reopened->stats().live_aus == live_before2 - 2);
    assert(reopened->stats().history_entries == 0);

    std::cout << "[PASS] test_snapshots_birth_death_and_delete\n";
}

void test_rejected_write_does_not_exhaust_staging() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 1));
    assert(store->flush());
    std::vector<uint8_t> data(1024 * 4096, 0x6A);
    assert(!write_aus(*store, 99, 0, data.data(), 1024));
    alarm(10);
    assert(write_aus(*store, 1, 0, data.data(), 1));
    alarm(0);

    std::cout << "[PASS] test_rejected_write_does_not_exhaust_staging\n";
}

void test_repeated_open_does_not_grow_journal() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 8));
    assert(store->flush());
    store.reset();
    store = TestStore::open(&dev);
    assert(store != nullptr);
    store.reset();

    std::vector<uint8_t> before(static_cast<size_t>(cfg.seg_aus) * cfg.au_size);
    std::vector<uint8_t> after(before.size());
    assert(dev.pread_exact(8192, before.data(), before.size()));
    for (int i = 0; i < 10; ++i) {
        auto reopened = TestStore::open(&dev);
        assert(reopened != nullptr);
    }
    assert(dev.pread_exact(8192, after.data(), after.size()));
    assert(after == before);

    std::cout << "[PASS] test_repeated_open_does_not_grow_journal\n";
}

void test_prepare_commit_abort_ec_semantics() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 256;
    cfg.total_bytes = 32ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store->create_object(1, 256));

    auto d_old = make_pattern(4096, 1, 10);
    auto d_new1 = make_pattern(4096, 1, 20);
    auto d_new2 = make_pattern(4096, 1, 30);

    assert(write_aus(*store, 1, 0, d_old.data(), 1));
    assert(store->flush());

    // Prepare tx 42 -> old data MUST still be visible!
    assert(store->prepare(42, 1, 0, d_new1.data(), 1));
    assert(store->flush());

    std::vector<uint8_t> got(4096);
    assert(store->read(1, 0, got.data(), 1));
    assert(got == d_old);

    // Reopen after crash: tx 42 must be in pending_txs, d_old still intact!
    store.reset();
    auto rec = TestStore::open(&dev);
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
    // Small 8 MiB device (data area ~6 MiB = 1536 AUs) with 4 MiB object
    // overwritten 10x! Must live cleanly without GC via Append -> Threaded
    // Logging + Quarantine + Meta Compaction!
    MemBlockDevice dev(8ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128; // 512 KiB segments
    cfg.total_bytes = 8ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    const uint32_t obj_aus = 1024; // 4 MiB (~67% of data capacity)
    assert(store->create_object(1, obj_aus));

    std::vector<std::vector<uint8_t>> model(
        obj_aus, std::vector<uint8_t>(4096, 0)
    );
    std::mt19937_64 rng(12345);

    // Prefill all 1024 AUs
    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
        auto blk = make_pattern(4096, 1, lba + 1);
        assert(write_aus(*store, 1, lba, blk.data(), 1));
        model[lba] = blk;
    }
    assert(store->flush());

    // 10,000 random 4K overwrites (40 MiB written on 6 MiB data area -> >6x
    // turnover!)
    for (int step = 0; step < 10000; ++step) {
        uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
        auto blk = make_pattern(4096, 1, 100000 + step);
        assert(write_aus(*store, 1, lba, blk.data(), 1));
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
    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    for (uint32_t lba = 0; lba < obj_aus; ++lba) {
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, lba, got.data(), 1));
        assert(got == model[lba]);
    }

    std::cout << "[PASS] test_threaded_logging_no_gc_endurance\n";
}

// Logical images only. Each bounded wave fits in one staging buffer and
// one metadata batch, so replay can publish all of it or none of it.
struct CrashModel {
    using Block = std::vector<uint8_t>;
    using Image = std::vector<Block>;
    Image live;
    std::map<uint64_t, Image> snaps;
    // Only the last prepared value for each LBA matters at commit.
    std::map<uint64_t, std::map<uint32_t, Block>> pending_tx;

    void commit(uint64_t tx) {
        for (const auto& [lba, data] : pending_tx.at(tx))
            live[lba] = data;
        pending_tx.erase(tx);
    }
    Image second;

    bool matches(TestStore& store) const {
        (void)store.stats(); // Also check physical ownership in test builds.
        auto ids = store.list_objects();
        std::sort(ids.begin(), ids.end());
        const auto expected = second.empty() ? std::vector<uint32_t>{1}
                                             : std::vector<uint32_t>{1, 2};
        if (ids != expected ||
            (!second.empty() && !store.list_snapshots(2).empty()))
            return false;
        auto snapshots = store.list_snapshots(1);
        auto txs = store.list_pending_txs();
        std::sort(snapshots.begin(), snapshots.end());
        std::sort(txs.begin(), txs.end());
        auto same_keys = [](const auto& keys, const auto& map) {
            return std::equal(
                keys.begin(), keys.end(), map.begin(), map.end(),
                [](auto key, const auto& entry) { return key == entry.first; }
            );
        };
        if (!same_keys(snapshots, snaps) || !same_keys(txs, pending_tx))
            return false;
        Block got(4096);
        auto check = [&](uint32_t id, const Image& image, uint64_t gen) {
            for (uint32_t i = 0; i < image.size(); ++i)
                if (!store.read(id, i, got.data(), 1, gen) || got != image[i])
                    return false;
            return true;
        };
        for (const auto& [gen, image] : snaps)
            if (!check(1, image, gen))
                return false;
        return check(1, live, kGenInfinity) && check(2, second, kGenInfinity);
    }

    // Consume a disposable recovery to verify hidden prepared data too.
    void check_pending(TestStore& store) const {
        auto expected = *this;
        while (!expected.pending_tx.empty()) {
            auto tx = expected.pending_tx.begin()->first;
            assert(store.commit(tx));
            expected.commit(tx);
            assert(expected.matches(store));
        }
    }
};

// All subsets at the barrier include every earlier cut (drop the suffix).
// Overlapping writes that survive are applied in submission order.
template <typename Check>
void each_crash(const FaultInjectDevice& dev, Check check) {
    const auto n = dev.pending_sector_count();
    assert(n <= 8);
    for (unsigned mask = 0; mask < (1u << n); ++mask) {
        auto disk = dev.simulate_power_loss([mask](size_t i) {
            return mask & (1u << i);
        });
        check(*disk, mask, (1u << n) - 1);
    }
}

void test_crash_recovery_matrix() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 2) && store->create_object(2, 1));
    assert(store->flush());
    CrashModel live;
    live.live.assign(2, CrashModel::Block(4096));
    live.second.assign(1, CrashModel::Block(4096));
    CrashModel durable = live;
    unsigned crashes = 0, repeated = 0, proofs = 0, waves = 0;
    dev.before_flush = [&] {
        ++waves;
        if (waves == 1)
            assert(dev.pending_sector_count() == 3); // Two DATA and one META.
        each_crash(
            dev, [&](FaultInjectDevice& disk, unsigned mask, unsigned all) {
                ++crashes;
                // Lose power again while open() publishes its recovery proof.
                const CrashModel* interrupted = nullptr;
                disk.before_flush = [&] {
                    if (disk.pending_write_count())
                        ++proofs;
                    each_crash(
                        disk,
                        [&](FaultInjectDevice& again, unsigned, unsigned) {
                            ++repeated;
                            auto rec = TestStore::open(&again);
                            assert(rec);
                            if (!interrupted)
                                interrupted =
                                    durable.matches(*rec) ? &durable : &live;
                            if (!interrupted->matches(*rec)) {
                                std::cerr << "wave " << waves << " sector mask "
                                          << mask << "/" << all
                                          << " recovery crash " << repeated
                                          << "\n";
                                assert(false);
                            }
                            interrupted->check_pending(*rec);
                        }
                    );
                };
                auto rec = TestStore::open(&disk);
                assert(rec);
                const auto& accepted = durable.matches(*rec) ? durable : live;
                if (!accepted.matches(*rec)) {
                    std::cerr << "wave " << waves << " sector mask " << mask
                              << "/" << all << "\n";
                    assert(false);
                }
                assert(!interrupted || interrupted == &accepted);
                if (!mask)
                    assert(durable.matches(*rec));
                if (mask == all)
                    assert(live.matches(*rec));
                disk.before_flush = {};
                accepted.check_pending(*rec);
                auto extra = make_pattern(4096, 1, 999);
                assert(write_aus(*rec, 2, 0, extra.data(), 1) && rec->flush());
                rec.reset();
                auto clean = disk.simulate_clean_power_loss();
                rec = TestStore::open(clean.get());
                CrashModel next = accepted;
                while (!next.pending_tx.empty())
                    next.commit(next.pending_tx.begin()->first);
                next.second[0] = extra;
                assert(rec && next.matches(*rec));
            }
        );
        durable = live;
    };
    auto flush = [&] {
        assert(live.matches(*store));
        const auto before = waves;
        assert(store->flush());
        assert(waves > before);
        auto disk = dev.simulate_clean_power_loss();
        auto rec = TestStore::open(disk.get());
        assert(rec && live.matches(*rec));
    };
    auto write = [&](unsigned lba, unsigned seed) {
        live.live[lba] = make_pattern(4096, 1, seed);
        assert(write_aus(*store, 1, lba, live.live[lba].data(), 1));
    };
    write(0, 1);
    write(1, 2);
    flush();
    uint64_t first, second;
    assert(store->create_snapshot(1, first));
    live.snaps[first] = live.live;
    write(0, 3);
    write(0, 4);
    auto prepared = make_pattern(4096, 1, 5);
    assert(store->prepare(7, 1, 1, prepared.data(), 1));
    live.pending_tx[7][1] = prepared;
    flush();
    assert(store->create_snapshot(1, second));
    live.snaps[second] = live.live;
    assert(store->commit(7));
    live.live[1] = prepared;
    live.pending_tx.clear();
    assert(store->discard(1, 0, 1));
    live.live[0].assign(4096, 0);
    live.second[0] = make_pattern(4096, 1, 6);
    assert(write_aus(*store, 2, 0, live.second[0].data(), 1));
    flush();

    // Keep an unresolved transaction across the first rotation.
    assert(store->prepare(8, 1, 0, prepared.data(), 1));
    live.pending_tx[8][0] = prepared;
    flush();
    for (unsigned round = 0; round < 2; ++round) {
        for (unsigned i = 0; i < 65; ++i) {
            write(0, 10 + round * 65 + i);
            flush();
        }
        const auto before = store->stats().meta_compactions;
        assert(store->compact_meta_log());
        assert(store->stats().meta_compactions > before);
        assert(live.matches(*store));
        if (!round) {
            assert(store->abort(8));
            live.pending_tx.clear();
        }
        assert(store->delete_snapshot(1, round ? second : first));
        live.snaps.erase(round ? second : first);
        write(1, 200 + round);
        flush();
    }
    // Every ordered pair of write/discard on two LBAs, including overlaps.
    unsigned seed = 300;
    for (unsigned pair = 0; pair < 16; ++pair) {
        for (unsigned op : {pair / 4, pair % 4}) {
            if (op < 2) {
                write(op, seed++);
            } else {
                assert(store->discard(1, op - 2, 1));
                live.live[op - 2].assign(4096, 0);
            }
            assert(live.matches(*store));
        }
        flush();
    }
    assert(crashes && repeated && proofs);
    std::cout << "[PASS] test_crash_recovery_matrix (" << crashes
              << " crashes, " << repeated << " recovery crashes)\n";
}

void test_delete_compacted_snapshot() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 1));
    auto data = make_pattern(4096, 1, 91);
    assert(write_aus(*store, 1, 0, data.data(), 1));
    uint64_t snap;
    assert(store->create_snapshot(1, snap));
    assert(store->discard(1, 0, 1) && store->flush());
    while (store->stats().meta_segments == 1)
        assert(store->set_object_meta(1, "x", 1) && store->flush());
    assert(store->compact_meta_log());
    assert(store->delete_snapshot(1, snap) && store->flush());
    store.reset();
    store = TestStore::open(&dev);
    assert(store && store->stats().history_entries == 0);
    std::cout << "[PASS] test_delete_compacted_snapshot\n";
}

void test_commit_after_compacted_snapshot() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 2) && store->create_object(2, 1));
    assert(store->create_object(3, 2));
    auto old = make_pattern(4096, 1, 92);
    auto data = make_pattern(4096, 1, 93);
    assert(write_aus(*store, 1, 0, old.data(), 1));
    uint64_t snap;
    assert(store->create_snapshot(1, snap) && store->flush());
    while (store->stats().meta_segments == 1)
        assert(store->set_object_meta(1, "x", 1) && store->flush());
    // Replay sees a partial object 1 and no object 2 before COMMIT.
    assert(write_aus(*store, 1, 1, data.data(), 1));
    assert(store->prepare(7, 1, 0, data.data(), 1));
    assert(store->prepare(7, 2, 0, data.data(), 1));
    auto pair = make_pattern(4096, 2, 94);
    assert(store->prepare(7, 3, 0, pair.data(), 2));
    assert(store->commit(7));
    // A discard can split an early commit before the first generation
    // marker. The following snapshot must still see its surviving half.
    assert(store->discard(3, 0, 1));
    uint64_t later;
    assert(store->create_snapshot(3, later));
    assert(write_aus(*store, 3, 1, data.data(), 1) && store->flush());
    assert(store->compact_meta_log());
    store.reset();
    store = TestStore::open(&dev);
    std::vector<uint8_t> got(4096);
    assert(store && store->read(1, 0, got.data(), 1, snap) && got == old);
    assert(store->read(1, 0, got.data(), 1) && got == data);
    assert(store->read(2, 0, got.data(), 1) && got == data);
    std::fill_n(pair.begin(), 4096, 0);
    got.resize(pair.size());
    assert(store->read(3, 0, got.data(), 2, later) && got == pair);
    std::copy(data.begin(), data.end(), pair.begin() + 4096);
    assert(store->read(3, 0, got.data(), 2) && got == pair);
    std::cout << "[PASS] test_commit_after_compacted_snapshot\n";
}

void test_compacted_prepare_supersedes_put() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 1));
    auto prepared = make_pattern(4096, 1, 95);
    auto displaced = make_pattern(4096, 1, 96);
    auto live = make_pattern(4096, 1, 97);
    assert(store->prepare(7, 1, 0, prepared.data(), 1) && store->flush());
    while (store->stats().meta_segments == 1)
        assert(store->set_object_meta(1, "x", 1) && store->flush());
    // After rotation COMMIT alone cannot displace this PUT during replay.
    assert(write_aus(*store, 1, 0, displaced.data(), 1));
    assert(store->commit(7));
    uint64_t snap;
    assert(store->create_snapshot(1, snap));
    assert(write_aus(*store, 1, 0, live.data(), 1) && store->flush());
    assert(store->compact_meta_log());
    store.reset();
    store = TestStore::open(&dev);
    std::vector<uint8_t> got(4096);
    assert(store && store->read(1, 0, got.data(), 1, snap) && got == prepared);
    assert(store->read(1, 0, got.data(), 1) && got == live);
    assert(store->stats().history_entries == 1);
    std::cout << "[PASS] test_compacted_prepare_supersedes_put\n";
}

void test_mixed_recovery_histories(std::initializer_list<unsigned> seeds) {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    unsigned cuts = 0, repeated = 0, rotations = 0;
    for (unsigned seed : seeds) {
        std::mt19937_64 ops(seed), faults(seed + 1000);
        auto dev = std::make_unique<FaultInjectDevice>(cfg.total_bytes);
        auto store = TestStore::format(dev.get(), cfg);
        assert(
            store && store->create_object(1, 4) && store->create_object(2, 1)
        );
        assert(store->flush());
        CrashModel model;
        model.live.assign(4, CrashModel::Block(4096));
        model.second.assign(1, CrashModel::Block(4096));
        for (unsigned step = 1; step <= 160; ++step) {
            history_seed = seed;
            history_step = step;
            const auto prior = model;
            const auto count = 1 + ops() % 4;
            for (unsigned i = 0; i < count; ++i) {
                const auto action = ops() % 10;
                const auto tx = 1 + ops() % 3;
                const auto lba = static_cast<uint32_t>(ops() % 4);
                auto data = make_pattern(4096, 1, step * 10 + i);
                if (action < 3) {
                    assert(store->prepare(tx, 1, lba, data.data(), 1));
                    model.pending_tx[tx][lba] = data;
                } else if (action < 5 && model.pending_tx.contains(tx)) {
                    if (action == 3) {
                        assert(store->commit(tx));
                        model.commit(tx);
                    } else {
                        assert(store->abort(tx));
                        model.pending_tx.erase(tx);
                    }
                } else if (action == 5 && model.snaps.size() < 4) {
                    uint64_t gen;
                    assert(store->create_snapshot(1, gen));
                    assert(model.snaps.emplace(gen, model.live).second);
                } else if (action == 6 && !model.snaps.empty()) {
                    auto it = model.snaps.begin();
                    std::advance(it, ops() % model.snaps.size());
                    assert(store->delete_snapshot(1, it->first));
                    model.snaps.erase(it);
                } else if (action == 7) {
                    assert(store->discard(1, lba, 1));
                    model.live[lba].assign(4096, 0);
                } else {
                    assert(write_aus(*store, 1, lba, data.data(), 1));
                    model.live[lba] = data;
                }
                assert(model.matches(*store));
            }

            // A marker in the same batch distinguishes a PREPARE-only
            // update from its predecessor even when the tx ID is unchanged.
            const bool sample = step % 8 == 0;
            if (sample) {
                model.second[0] = make_pattern(4096, 1, step);
                assert(write_aus(*store, 2, 0, model.second[0].data(), 1));
            }
            bool compacting = false;
            auto cut = [&] {
                ++cuts;
                auto disk = dev->simulate_power_loss(faults);
                std::unique_ptr<FaultInjectDevice> again;
                disk->before_flush = [&] {
                    again = disk->simulate_power_loss(faults);
                };
                auto rec = TestStore::open(disk.get());
                assert(rec);
                disk->before_flush = {};
                const auto& expected =
                    !compacting && prior.matches(*rec) ? prior : model;
                assert(expected.matches(*rec));
                expected.check_pending(*rec);
                if (again) {
                    ++repeated;
                    auto recovered = TestStore::open(again.get());
                    assert(recovered && expected.matches(*recovered));
                    expected.check_pending(*recovered);
                }
            };
            if (sample)
                dev->before_flush = cut;
            assert(store->flush());
            if (store->stats().meta_segments > 1 && ops() % 5 == 0) {
                compacting = true;
                dev->before_flush = cut;
                assert(store->compact_meta_log());
                ++rotations;
            }
            dev->before_flush = {};
            if (sample || compacting) {
                store.reset();
                dev = dev->simulate_clean_power_loss();
                store = TestStore::open(dev.get());
                assert(store && model.matches(*store));
            }
        }
        model.check_pending(*store);
    }
    history_seed = 0;
    assert(cuts && repeated && rotations);
    std::cout << "[PASS] test_mixed_recovery_histories (" << cuts
              << " crashes, " << repeated << " recovery crashes, " << rotations
              << " compactions)\n";
}

void test_crash_reorder_torn_write_fuzzer() {
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 12ULL << 20;

    auto dev = std::make_unique<FaultInjectDevice>(cfg.total_bytes);
    auto store = TestStore::format(dev.get(), cfg);
    assert(store != nullptr);

    const uint32_t obj_aus = 256;
    assert(store->create_object(1, obj_aus));
    assert(store->flush());

    // Reference model of last FLUSHED (durable) state and current (unflushed)
    // state
    CrashModel durable_model;
    durable_model.live.assign(obj_aus, std::vector<uint8_t>(4096, 0));
    CrashModel live_model = durable_model;
    std::mt19937_64 failures(12345);
    unsigned dirty_checks = 0;
    dev->before_flush = [&] {
        if (!dev->pending_write_count())
            return;
        for (unsigned sample = 0; sample < 4; ++sample) {
            ++dirty_checks;
            auto disk = dev->simulate_power_loss(failures);
            auto rec = TestStore::open(disk.get());
            assert(rec);
            const auto& accepted =
                durable_model.matches(*rec) ? durable_model : live_model;
            assert(accepted.matches(*rec));
            accepted.check_pending(*rec);
        }
    };

    std::mt19937_64 rng(0xC0FFEE1234ULL);
    uint64_t next_tx = 1;
    int crash_checks = 0;

    for (int iter = 0; iter < 400; ++iter) {
        int action = static_cast<int>(rng() % 100);
        if (action < 55) {
            // Random 1..4 AU write (unflushed)
            uint16_t len = static_cast<uint16_t>(1 + (rng() % 4));
            uint32_t lba = static_cast<uint32_t>(rng() % (obj_aus - len + 1));
            auto data = make_pattern(
                4096, len, static_cast<uint64_t>(iter) * 1000 + lba
            );
            assert(write_aus(*store, 1, lba, data.data(), len));
            for (uint16_t k = 0; k < len; ++k) {
                live_model.live[lba + k].assign(
                    data.begin() + k * 4096, data.begin() + (k + 1) * 4096
                );
            }
        } else if (action < 70) {
            // Prepare TX (single AU)
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            auto data = make_pattern(4096, 1, 900000 + next_tx);
            assert(store->prepare(next_tx, 1, lba, data.data(), 1));
            live_model.pending_tx[next_tx][lba] = data;
            next_tx++;
        } else if (action < 80 && !live_model.pending_tx.empty()) {
            // Commit or Abort oldest pending TX
            auto it = live_model.pending_tx.begin();
            uint64_t tx_id = it->first;
            if (rng() % 2 == 0) {
                assert(store->commit(tx_id));
                live_model.commit(tx_id);
            } else {
                assert(store->abort(tx_id));
                live_model.pending_tx.erase(it);
            }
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
                std::fill(
                    live_model.live[lba + k].begin(),
                    live_model.live[lba + k].end(), 0
                );
            }
        } else {
            // Flush!
            assert(store->flush());
            durable_model = live_model;
        }

        if ((iter % 8) == 7) {
            auto disk = dev->simulate_clean_power_loss();
            auto rec = TestStore::open(disk.get());
            assert(rec && durable_model.matches(*rec));
            durable_model.check_pending(*rec);
            crash_checks++;
        }
    }

    assert(dirty_checks > 0);
    std::cout << "[PASS] test_crash_reorder_torn_write_fuzzer (" << dirty_checks
              << " dirty, " << crash_checks << " clean"
              << " power-loss simulations)\n";
}

void test_group_commit_reused_pba_crash_recovery() {
    constexpr uint32_t segments = 23;
    constexpr uint32_t seg_aus = 64;
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = seg_aus;
    cfg.total_bytes = 8192 + segments * seg_aus * 4096;

    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, segments * seg_aus));

    std::vector<uint8_t> block(4096);
    auto write_byte = [&](uint32_t lba, uint8_t value) {
        std::fill(block.begin(), block.end(), value);
        return write_aus(*store, 1, lba, block.data(), 1);
    };

    for (uint32_t lba = 0; lba < 1024; ++lba)
        assert(write_byte(lba, 1));
    for (uint32_t lba = 0; lba < 256; ++lba)
        assert(write_byte(lba, 2));
    assert(store->flush());

    assert(write_byte(256, 3));
    for (uint32_t i = 0; i < 1023; ++i)
        assert(write_byte(256, 4));
    assert(write_byte(257, 6));
    assert(dev.pending_write_count() > 0);
    const std::vector<uint8_t> expected(4096, 2);
    for (uint64_t seed = 0; seed < 100; ++seed) {
        std::mt19937_64 rng(seed);
        auto crashed_dev = dev.simulate_power_loss(rng);
        auto recovered = TestStore::open(crashed_dev.get());
        assert(recovered != nullptr);
        for (uint32_t lba = 0; lba < 256; ++lba) {
            std::vector<uint8_t> got(4096);
            assert(recovered->read(1, lba, got.data(), 1));
            assert(got == expected);
        }
        std::vector<uint8_t> got(4096);
        assert(recovered->read(1, 300, got.data(), 1));
        assert(got == std::vector<uint8_t>(4096, 1));
    }

    std::cout << "[PASS] test_group_commit_reused_pba_crash_recovery\n";
}

void test_empty_flush_reuses_only_encoded_proof() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 2048));
    auto data = make_pattern(4096, 1, 500);
    for (uint32_t i = 0; i < 1025; ++i)
        assert(write_aus(*store, 1, i, data.data(), 1));
    assert(store->flush());
    for (uint32_t i = 0; i < 1024; ++i)
        assert(write_aus(*store, 1, i, data.data(), 1));
    assert(store->flush());
    assert(store->stats().quarantined_aus != 0);
    assert(store->compact_meta_log());
    assert(store->stats().quarantined_aus == 0);

    std::cout << "[PASS] test_empty_flush_reuses_only_encoded_proof\n";
}

void test_segment_crossing_extent_accounting() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 256));
    auto data = make_pattern(4096, 80, 510);
    assert(write_aus(*store, 1, 0, data.data(), 80));
    assert(store->flush());
    const auto free_before = store->stats().free_segments;
    store.reset();
    store = TestStore::open(&dev);
    assert(store != nullptr);
    // Replay can coalesce adjacent PUTs into one extent across two
    // segments. Neither segment may return to the free list on reopen.
    assert(store->stats().free_segments == free_before);
    assert(write_aus(*store, 1, 80, data.data(), 1));
    assert(store->flush());
    assert(store->compact_meta_log());
    std::vector<uint8_t> got(data.size());
    assert(store->read(1, 0, got.data(), 80));
    assert(got == data);
    assert(store->discard(1, 0, 80));
    assert(store->flush());
    std::fill(got.begin(), got.end(), 0xFF);
    assert(store->read(1, 0, got.data(), 80));
    assert(got == std::vector<uint8_t>(data.size(), 0));

    std::cout << "[PASS] test_segment_crossing_extent_accounting\n";
}

void test_concurrent_readers_and_writers_iouring() {
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("store.img");
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size = 4096;
        cfg.seg_aus = 128;
        cfg.total_bytes = 16ULL << 20;

        RawDevice dev(path, cfg.total_bytes, /*direct_io=*/true);
        auto store = TestStore::format(&dev, cfg);
        assert(store != nullptr);

        const uint32_t obj_aus = 512;
        assert(store->create_object(1, obj_aus));

        // Fill each AU with self-verifying pattern: [lba, gen_tag, ...repeated]
        for (uint32_t lba = 0; lba < obj_aus; ++lba) {
            AlignedBuffer blk(4096, 4096);
            auto* u = reinterpret_cast<uint32_t*>(blk.ptr);
            for (size_t i = 0; i < 1024; i += 2) {
                u[i] = lba;
                u[i + 1] = 1;
            }
            assert(write_aus(*store, 1, lba, blk.ptr, 1));
        }
        assert(store->flush());

        std::atomic<bool> stop{false};
        std::atomic<bool> writing{true};
        std::atomic<bool> reader_verified_while_writing{false};
        std::atomic<uint64_t> reads_done{0};

        // 4 concurrent reader threads doing random reads and checking NO
        // torn/corrupt blocks!
        std::vector<std::thread> readers;
        for (int t = 0; t < 4; ++t) {
            readers.emplace_back([&, t]() {
                std::mt19937_64 rng(9000 + t);
                AlignedBuffer block_buf(4096, 4096);
                while (!stop.load(std::memory_order_relaxed)) {
                    for (int k = 0; k < 16; ++k) {
                        uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
                        assert(store->read(1, lba, block_buf.ptr, 1));
                        const auto* u =
                            reinterpret_cast<const uint32_t*>(block_buf.ptr);
                        uint32_t tag = u[1];
                        assert(tag >= 1);
                        for (size_t i = 0; i < 1024; i += 2) {
                            assert(u[i] == lba);
                            assert(u[i + 1] == tag); // No torn block!
                        }
                    }
                    reads_done.fetch_add(16, std::memory_order_relaxed);
                    if (writing.load(std::memory_order_acquire)) {
                        reader_verified_while_writing.store(
                            true, std::memory_order_release
                        );
                    }
                }
            });
        }

        // Writer thread overwriting 4000 random blocks with flushes (triggering
        // Threaded mode + quarantine drain)
        std::mt19937_64 wrng(777);
        AlignedBuffer wblk(4096, 4096);
        auto write_deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(10);
        for (uint32_t step = 2;
             (step <= 4001 ||
              !reader_verified_while_writing.load(std::memory_order_acquire)) &&
             std::chrono::steady_clock::now() < write_deadline;
             ++step) {
            uint32_t lba = static_cast<uint32_t>(wrng() % obj_aus);
            auto* u = reinterpret_cast<uint32_t*>(wblk.ptr);
            for (size_t i = 0; i < 1024; i += 2) {
                u[i] = lba;
                u[i + 1] = step;
            }
            assert(write_aus(*store, 1, lba, wblk.ptr, 1));
            if ((step % 32) == 0)
                assert(store->flush());
        }
        assert(store->flush());
        bool verified_while_writing =
            reader_verified_while_writing.load(std::memory_order_acquire);
        writing.store(false, std::memory_order_release);
        stop.store(true, std::memory_order_relaxed);
        for (auto& th : readers)
            th.join();
        assert(reads_done.load() > 0);
        assert(verified_while_writing);
        std::cout << "[PASS] test_concurrent_readers_and_writers_iouring "
                     "(reads_verified="
                  << reads_done.load() << ")\n";
    }
    ::unlink(path.c_str());
}

void test_dense_replay_preserves_object_size() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    constexpr uint32_t size = 193;
    assert(store && store->create_object(1, size));
    auto data = make_pattern(4096, 1, 123);
    // Fragment the last partial region and force a META segment rollover.
    for (uint32_t i = 0; i <= kDenseThreshold; ++i) {
        assert(write_aus(*store, 1, i * 2, data.data(), 1));
        assert(store->flush());
    }
    assert(store->compact_meta_log());
    assert(store->stats().dense_compactions > 0);
    std::vector<uint8_t> got(4096);
    assert(!store->read(1, size, got.data(), 1));
    store.reset();
    store = TestStore::open(&dev);
    assert(store && store->read(1, 0, got.data(), 1) && got == data);
    assert(store->read(1, size - 1, got.data(), 1));
    assert(got == std::vector<uint8_t>(4096, 0));
    assert(!store->read(1, size, got.data(), 1));
    assert(!store->write_bytes(1, size * 4096, data.data(), data.size()));
    std::cout << "[PASS] test_dense_replay_preserves_object_size\n";
}

void test_dynamic_meta_segments_and_dense_compaction() {
    // Small 256 KiB segments (seg_aus = 64) on a 16 MiB device:
    // Forces dynamic META segment allocation, incremental rolling compaction,
    // CompactDenseRegion emission, and returning freed META segments to FREE
    // pool!
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64; // 256 KiB segments
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);

    const uint32_t obj_aus = 512; // 2 MiB (2 regions of 256 AUs)
    assert(store->create_object(1, obj_aus));

    std::vector<std::vector<uint8_t>> model(
        obj_aus, std::vector<uint8_t>(4096, 0)
    );
    std::mt19937_64 rng(20261209ULL);

    // Promote both regions to dense and generate enough meta batches to span
    // many 256 KiB META segments
    uint64_t snap0 = 0;
    std::vector<std::vector<uint8_t>> snap0_model;

    for (int step = 0; step < 6000; ++step) {
        uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
        auto blk = make_pattern(4096, 1, 500000 + step);
        assert(write_aus(*store, 1, lba, blk.data(), 1));
        model[lba] = blk;

        if (step == 2000) {
            assert(store->create_snapshot(1, snap0));
            snap0_model = model;
        }
        // Flush frequently (every 16 ops) to create lots of 4 KiB meta batches
        // and span many META segments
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

    // Reopen via streaming segment-by-segment replay and verify live + snapshot
    // bit-for-bit!
    store.reset();
    auto reopened = TestStore::open(&dev);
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

    auto reopened2 = TestStore::open(&dev);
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
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 512)); // 2 regions (0..255, 256..511)

    // Promote region 0 to dense by writing 80 scattered blocks
    std::map<uint32_t, std::vector<uint8_t>> orig;
    for (uint32_t i = 0; i < 80; ++i) {
        uint32_t lba = i * 2;
        auto blk = make_pattern(4096, 1, 7000 + i);
        assert(write_aus(*store, 1, lba, blk.data(), 1));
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

    // Live must read all zeros, while snapshot s0 must STILL read all original
    // data!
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
    auto rec = TestStore::open(&dev);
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
    rec = TestStore::open(&dev);
    assert(rec != nullptr);
    assert(rec->stats().live_aus == live_before - 80);
    assert(rec->stats().history_entries == 0);

    std::cout << "[PASS] test_discard_trim_and_snapshot_preservation\n";
}

void test_meta_reserve_after_rollover() {
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    auto data = make_pattern(4096, 1, 21);
    assert(s && s->create_object(1, 1));
    assert(write_aus(*s, 1, 0, data.data(), 1) && s->flush());
    // Rollover consumes one of the last two FREE segments.
    for (unsigned i = 0; i < 63; ++i)
        assert(s->set_object_meta(1, &i, sizeof(i)) && s->flush());
    assert(s->stats().free_segments == 2);
    s.reset();
    s = TestStore::open(&dev);
    std::vector<uint8_t> got(4096);
    assert(s && s->read(1, 0, got.data(), 1) && got == data);
    std::cout << "[PASS] test_meta_reserve_after_rollover\n";
}

void test_meta_catch_up() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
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
    s = TestStore::open(&dev);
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
    auto s = TestStore::format(&dev, cfg);
    std::vector<uint8_t> blob(160 * 1024, 17), got;
    for (unsigned id = 1; id <= 4; ++id) {
        assert(s->create_object(id, 1));
        assert(s->set_object_meta(id, blob.data(), blob.size()));
    }
    // The wave fits, but there is no workspace for a compaction copy.
    assert(s->flush() && !s->faulted() && !s->stats().free_segments);
    assert(!s->compact_meta_log());
    s.reset();
    s = TestStore::open(&dev);
    for (unsigned id = 1; id <= 4; ++id)
        assert(s && s->get_object_meta(id, got) && got == blob);
    std::cout << "[PASS] test_live_meta_fills_pool\n";
}

void test_superseded_large_meta() {
    StoreFormatConfig cfg{4096, 64, 8192 + 8 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 1));
    std::vector<uint8_t> blob(160 * 1024, 17), got;
    for (unsigned i = 0; i < 32; ++i) {
        blob[0] = i / 2; // Include byte-identical replacements.
        assert(s->set_object_meta(1, blob.data(), blob.size()) && s->flush());
        if (i % 5 == 1) {
            s.reset();
            s = TestStore::open(&dev);
            assert(s && s->get_object_meta(1, got) && got == blob);
        }
        assert(s->stats().meta_segments <= 2);
    }
    std::cout << "[PASS] test_superseded_large_meta\n";
}

void test_meta_duplicate_wave() {
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 1) && s->create_object(2, 1));
    uint64_t seq = 0;
    for (unsigned i = 0; i < 512; ++i)
        assert(s->set_object_meta(1 + i % 2, &i, sizeof(i), &seq));
    assert(s->flush() && s->is_flushed(seq));
    s.reset();
    s = TestStore::open(&dev);
    std::vector<uint8_t> got;
    for (unsigned i = 510; i < 512; ++i)
        assert(
            s && s->get_object_meta(1 + i % 2, got) &&
            got.size() == sizeof(i) && !memcmp(got.data(), &i, sizeof(i))
        );
    std::cout << "[PASS] test_meta_duplicate_wave\n";
}

void test_obj_meta_and_compaction() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64; // 256 KiB segments
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store->create_object(1, 256));

    const std::string meta_v1 = "state=IN_SYNC;ballot=10;ec=5+2;owner=ost-1";
    const std::string meta_v2 = "state=DIRTY;ballot=11;ec=5+2;owner=ost-2";
    assert(store->set_object_meta(
        1, meta_v1.data(), static_cast<uint32_t>(meta_v1.size())
    ));
    assert(store->flush());

    std::vector<uint8_t> got;
    assert(store->get_object_meta(1, got));
    assert(std::string(got.begin(), got.end()) == meta_v1);

    // Update meta, force compaction across segments, reopen and verify latest
    // blob!
    assert(store->set_object_meta(
        1, meta_v2.data(), static_cast<uint32_t>(meta_v2.size())
    ));
    for (int i = 0; i < 200; ++i) {
        auto blk = make_pattern(4096, 1, 80000 + i);
        assert(write_aus(*store, 1, i % 64, blk.data(), 1));
        if ((i % 16) == 15)
            assert(store->flush());
    }
    assert(store->flush());
    assert(store->compact_meta_log());

    store.reset();
    auto rec = TestStore::open(&dev);
    assert(rec != nullptr);
    assert(rec->get_object_meta(1, got));
    assert(std::string(got.begin(), got.end()) == meta_v2);
    std::cout << "[PASS] test_obj_meta_and_compaction\n";
}

void test_ec_swap_write_and_xor_apply() {
    // Simulates 2+1 EC stripe (obj 1 = D0, obj 2 = D1, obj 3 = P)
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store->create_object(1, 64));
    assert(store->create_object(2, 64));
    assert(store->create_object(3, 64));

    auto d0_old = make_pattern(4096, 1, 101);
    auto d1_old = make_pattern(4096, 1, 102);
    std::vector<uint8_t> p_old(4096);
    for (size_t i = 0; i < 4096; ++i)
        p_old[i] = d0_old[i] ^ d1_old[i];

    assert(write_aus(*store, 1, 0, d0_old.data(), 1));
    assert(write_aus(*store, 2, 0, d1_old.data(), 1));
    assert(write_aus(*store, 3, 0, p_old.data(), 1));
    assert(store->flush());

    // Update D0 -> d0_new via swap_write + xor_apply (2-phase,
    // write-hole-free!)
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
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("store.img");
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size = 4096;
        cfg.seg_aus = 128;
        cfg.total_bytes = 16ULL << 20;

        RawDevice dev(path, cfg.total_bytes, /*direct_io=*/true);
        auto store = TestStore::format(&dev, cfg);
        assert(store->create_object(1, 128));

        std::vector<std::vector<uint8_t>> expected(64);
        for (uint32_t i = 0; i < 64; ++i) {
            expected[i] = make_pattern(4096, 1, 9000 + i);
            assert(write_aus(*store, 1, i, expected[i].data(), 1));
        }
        assert(store->flush());

        auto queue = rawio::Queue::create(128);
        AlignedBuffer out_buf(64 * 4096, 4096);
        std::vector<rawstd::Task<IoResult>> tasks;
        tasks.reserve(64);
        for (uint32_t i = 0; i < 64; ++i) {
            tasks.push_back(
                store->raw().read(*queue, 1, i, out_buf.bytes() + i * 4096, 1)
            );
        }
        wait_for_async(
            [&] {
                return std::all_of(
                    tasks.begin(), tasks.end(),
                    [](const auto& t) { return t.done(); }
                );
            },
            [&] { queue->wait(); }
        );
        for (uint32_t i = 0; i < 64; ++i) {
            assert(tasks[i].get());
            assert(
                std::memcmp(
                    out_buf.bytes() + i * 4096, expected[i].data(), 4096
                ) == 0
            );
        }
    }
    ::unlink(path.c_str());
    std::cout << "[PASS] test_async_read_iouring_event_loop\n";
}

void test_sub_au_hdd_64k_coalescing() {
    // Cold HDD mode: au_size = 64 KiB, seg_aus = 64 (4 MiB segments)
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 65536; // 64 KiB AU!
    cfg.seg_aus = 64;    // 4 MiB segments
    cfg.total_bytes = 32ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 32)); // 2 MiB object (32 x 64 KiB AUs)

    // 1. Write 16 sequential 4 KiB blocks into AU 0 -> coalesces to full 64 KiB
    // with ZERO RMW!
    std::vector<uint8_t> au0_exp(65536);
    for (uint32_t s = 0; s < 16; ++s) {
        auto blk = make_pattern(4096, 1, 3000 + s);
        std::memcpy(au0_exp.data() + s * 4096, blk.data(), 4096);
        assert(store->write_bytes(1, s * 4096ULL, blk.data(), 4096));
    }

    // 2. Write only two 4 KiB slices (slices 2 and 7) into AU 1 -> partial AU
    // (deferred RMW on flush)
    auto s2 = make_pattern(4096, 1, 4002);
    auto s7 = make_pattern(4096, 1, 4007);
    assert(store->write_bytes(1, 65536ULL + 2 * 4096ULL, s2.data(), 4096));
    assert(store->write_bytes(1, 65536ULL + 7 * 4096ULL, s7.data(), 4096));

    // Verify reads BEFORE flush (served from sub-AU overlay)
    std::vector<uint8_t> got_au0(65536), got_s2(4096), got_s7(4096),
        got_s0(4096), zeros(4096, 0);
    assert(store->read_bytes(1, 0, got_au0.data(), 65536));
    assert(got_au0 == au0_exp);
    assert(store->read_bytes(1, 65536ULL + 2 * 4096ULL, got_s2.data(), 4096));
    assert(got_s2 == s2);
    assert(store->read_bytes(1, 65536ULL + 7 * 4096ULL, got_s7.data(), 4096));
    assert(got_s7 == s7);
    assert(store->read_bytes(1, 65536ULL, got_s0.data(), 4096));
    assert(got_s0 == zeros);

    // Flush + reopen -> verify persistence of both coalesced AU 0 and
    // partial-RMW AU 1!
    assert(store->flush());
    store.reset();
    auto rec = TestStore::open(&dev);
    assert(rec != nullptr);

    assert(rec->read_bytes(1, 0, got_au0.data(), 65536));
    assert(got_au0 == au0_exp);
    assert(rec->read_bytes(1, 65536ULL + 2 * 4096ULL, got_s2.data(), 4096));
    assert(got_s2 == s2);
    assert(rec->read_bytes(1, 65536ULL + 7 * 4096ULL, got_s7.data(), 4096));
    assert(got_s7 == s7);

    // Overwrite slice 2 again (RMW against existing on-disk AU 1, preserving
    // slice 7!)
    auto s2_v2 = make_pattern(4096, 1, 4999);
    assert(rec->write_bytes(1, 65536ULL + 2 * 4096ULL, s2_v2.data(), 4096));
    assert(rec->flush());
    assert(rec->read_bytes(1, 65536ULL + 2 * 4096ULL, got_s2.data(), 4096));
    assert(got_s2 == s2_v2);
    assert(rec->read_bytes(1, 65536ULL + 7 * 4096ULL, got_s7.data(), 4096));
    assert(got_s7 == s7);

    std::cout << "[PASS] test_sub_au_hdd_64k_coalescing\n";
}

void test_staged_range_overwrite() {
    StoreFormatConfig cfg{4096, 256, 32ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 64));
    auto first = make_pattern(4096, 32, 13);
    auto second = make_pattern(4096, 32, 14);
    auto third = make_pattern(4096, 32, 15);
    assert(store->write_bytes(1, 0, first.data(), first.size()));
    assert(store->write_bytes(1, 0, second.data(), second.size()));
    assert(store->stats().append_allocs == 1);
    assert(store->stats().quarantined_aus == 0);
    uint64_t snap;
    assert(store->create_snapshot(1, snap));
    assert(store->write_bytes(1, 0, first.data(), first.size()));
    // A single replacement inside a staged run invalidates the match.
    assert(write_aus(*store, 1, 17, second.data(), 1));
    assert(store->write_bytes(1, 0, third.data(), third.size()));
    std::vector<uint8_t> got(third.size());
    assert(store->read(1, 0, got.data(), 32) && got == third);
    assert(store->read(1, 0, got.data(), 32, snap) && got == second);
    assert(store->flush());
    store.reset();
    auto recovered = TestStore::open(&dev);
    assert(recovered && recovered->read(1, 0, got.data(), 32) && got == third);
    assert(recovered->read(1, 0, got.data(), 32, snap) && got == second);
    std::cout << "[PASS] test_staged_range_overwrite\n";
}

void test_hot_block_lockfree_coalescing() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store->create_object(1, 64));

    std::vector<uint8_t> last_blk;
    for (int i = 0; i < 50; ++i) {
        last_blk = make_pattern(4096, 1, 55000 + i);
        assert(write_aus(*store, 1, 0, last_blk.data(), 1));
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
    auto rec = TestStore::open(&dev);
    assert(rec != nullptr);
    assert(rec->read(1, 0, got.data(), 1));
    assert(got == last_blk);
    std::cout << "[PASS] test_hot_block_lockfree_coalescing\n";
}

void test_sparse_object_map_allocates_only_written_regions() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = dev.size();

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, UINT32_MAX));
    assert(store->stats().map_ram_bytes < 4096);
    assert(store->flush());
    store.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    assert(reopened->stats().map_ram_bytes < 4096);
    std::vector<uint8_t> got(4096, 0xFF);
    std::vector<uint8_t> zero(4096, 0);
    assert(reopened->read(1, UINT32_MAX - 1, got.data(), 1));
    assert(got == zero);

    auto written = make_pattern(4096, 1, 1500);
    assert(write_aus(*reopened, 1, UINT32_MAX - 1, written.data(), 1));
    assert(reopened->stats().extent_regions == 1);
    assert(reopened->discard(1, UINT32_MAX - 1, 1));
    assert(reopened->stats().extent_regions == 0);
    assert(reopened->stats().map_ram_bytes < 4096);

    std::cout
        << "[PASS] test_sparse_object_map_allocates_only_written_regions\n";
}

void test_mid_log_corruption_truncates_suffix() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store->create_object(1, 64));
    assert(store->flush()); // OBJ_CREATE at LSN 1

    auto b1 = make_pattern(4096, 1, 111);
    auto b2 = make_pattern(4096, 1, 222);
    const std::string meta = "catalog metadata in the same flush wave";
    assert(write_aus(*store, 1, 0, b1.data(), 1));
    assert(store->set_object_meta(1, meta.data(), meta.size()));
    assert(store->flush()); // PUT at LSN 2 and OBJ_META at LSN 3
    assert(write_aus(*store, 1, 1, b2.data(), 1));
    assert(store->flush()); // PUT at LSN 4
    store.reset();
    MemBlockDevice pristine = dev;

    auto expect_truncated = [&]() {
        OpenStatus st = OpenStatus::Ok;
        auto truncated = TestStore::open(&dev, &st);
        assert(truncated != nullptr && st == OpenStatus::Ok);
        std::vector<uint8_t> got(4096, 0xFF);
        std::vector<uint8_t> zero(4096, 0);
        assert(truncated->read(1, 0, got.data(), 1) && got == zero);
        assert(truncated->read(1, 1, got.data(), 1) && got == zero);
        std::vector<uint8_t> got_meta;
        assert(truncated->get_object_meta(1, got_meta));
        assert(got_meta.empty());
    };

    // Corrupt 1 byte inside the first PUT payload at LSN 2.
    uint64_t b1_byte_off = 8192 + 4096 + 60;
    uint8_t orig_byte = 0;
    assert(dev.pread_exact(b1_byte_off, &orig_byte, 1));
    uint8_t bad_byte = orig_byte ^ 0xFF;
    assert(dev.pwrite_exact(b1_byte_off, &bad_byte, 1));
    expect_truncated();

    // Start the next independent corruption case from the same durable image.
    dev = pristine;
    uint64_t b1_hdr_off = 8192 + 4096;
    uint8_t orig_magic_byte = 0;
    assert(dev.pread_exact(b1_hdr_off, &orig_magic_byte, 1));
    uint8_t bad_magic_byte = orig_magic_byte ^ 0xFF;
    assert(dev.pwrite_exact(b1_hdr_off, &bad_magic_byte, 1));
    expect_truncated();

    // The pristine image recovers both writes and the object metadata.
    dev = pristine;
    OpenStatus st = OpenStatus::Ok;
    auto ok_open = TestStore::open(&dev, &st);
    assert(ok_open != nullptr && st == OpenStatus::Ok);
    std::vector<uint8_t> got(4096);
    assert(ok_open->read(1, 0, got.data(), 1) && got == b1);
    assert(ok_open->read(1, 1, got.data(), 1) && got == b2);
    std::vector<uint8_t> got_meta;
    assert(ok_open->get_object_meta(1, got_meta));
    assert(std::string(got_meta.begin(), got_meta.end()) == meta);

    std::cout << "[PASS] test_mid_log_corruption_truncates_suffix\n";
}

void test_rawio_queue_adapter_integration() {
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("store.img");
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size = 4096;
        cfg.seg_aus = 128;
        cfg.total_bytes = 16ULL << 20;

        RawDevice dev(path, cfg.total_bytes, /*direct_io=*/true);
        auto store = TestStore::format(&dev, cfg);
        assert(store->create_object(1, 64));

        std::vector<std::vector<uint8_t>> expected(32);
        for (uint32_t i = 0; i < 32; ++i) {
            expected[i] = make_pattern(4096, 1, 77000 + i);
            assert(write_aus(*store, 1, i, expected[i].data(), 1));
        }
        assert(store->flush());

        // Real librawio rawio::Queue event loop driving coroutine Store I/O.
        auto rq = rawio::Queue::create(128);
        AlignedBuffer out_buf(32 * 4096, 4096);
        std::vector<rawstd::Task<IoResult>> reads;
        reads.reserve(32);
        for (uint32_t i = 0; i < 32; ++i) {
            reads.push_back(
                store->raw().read(*rq, 1, i, out_buf.bytes() + i * 4096, 1)
            );
        }
        wait_for_async(
            [&] {
                return std::all_of(
                    reads.begin(), reads.end(),
                    [](const auto& t) { return t.done(); }
                );
            },
            [&] { rq->wait_timeout(1); }
        );
        for (uint32_t i = 0; i < 32; ++i) {
            assert(reads[i].get());
            assert(
                std::memcmp(
                    out_buf.bytes() + i * 4096, expected[i].data(), 4096
                ) == 0
            );
        }

        // Also verify non-blocking flush() with group-commit piggybacking on
        // rawio::Queue.
        auto b_new = make_pattern(4096, 1, 99999);
        assert(write_aus(*store, 1, 0, b_new.data(), 1));
        auto f1 = store->raw().flush(*rq);
        auto f2 = store->raw().flush(*rq);
        wait_for_async(
            [&] { return f1.done() && f2.done(); }, [&] { rq->wait_timeout(1); }
        );
        assert(f1.get() && f2.get());

        store.reset();
        auto reopened = TestStore::open(&dev);
        assert(reopened != nullptr);
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, 0, got.data(), 1) && got == b_new);
    }
    ::unlink(path.c_str());
    std::cout << "[PASS] test_rawio_queue_adapter_integration\n";
}

void test_async_flush_compaction_and_mixed_sync() {
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("store.img");
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size = 4096;
        cfg.seg_aus =
            64; // 256 KiB segments -> triggers async rolling compaction
        cfg.total_bytes = 8ULL << 20;

        RawDevice dev(path, cfg.total_bytes, /*direct_io=*/true);
        auto store = TestStore::format(&dev, cfg);
        assert(store != nullptr);
        assert(store->create_object(1, 16));

        auto rq = rawio::Queue::create(128);

        // Spawn a thread that periodically calls sync flush() concurrently with
        // coroutine flush() on rq.
        std::atomic<bool> stop_sync{false};
        std::atomic<bool> sync_done{false};
        std::thread sync_th([&] {
            while (!stop_sync.load(std::memory_order_relaxed)) {
                assert(store->flush());
                std::this_thread::yield();
            }
            sync_done.store(true, std::memory_order_release);
        });
        struct SyncCleanup {
            rawio::Queue* queue;
            std::atomic<bool>& stop;
            std::atomic<bool>& done;
            std::thread& thread;
            bool active = true;

            ~SyncCleanup() {
                if (!active)
                    return;
                stop.store(true, std::memory_order_relaxed);
                auto deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(10);
                while (!done.load(std::memory_order_acquire) &&
                       std::chrono::steady_clock::now() < deadline) {
                    try {
                        queue->wait_timeout(1);
                    } catch (...) {
                    }
                }
                if (!done.load(std::memory_order_acquire)) {
                    std::cerr
                        << "sync flush worker cleanup deadline exceeded\n";
                    std::abort();
                }
                if (thread.joinable())
                    thread.join();
            }
        } sync_cleanup{rq.get(), stop_sync, sync_done, sync_th};

        std::vector<uint8_t> last_blk;
        // Each flush writes at least 1 4 KiB meta batch; 256 KiB seg holds ~63
        // batches -> 220 async flushes cross > 3 META segments and trigger
        // incremental compaction.
        for (int iter = 0; iter < 220; ++iter) {
            last_blk = make_pattern(4096, 1, 88000 + iter);
            assert(write_aus(*store, 1, iter % 16, last_blk.data(), 1));
            auto f = store->raw().flush(*rq);
            wait_for_async(
                [&] { return f.done(); }, [&] { rq->wait_timeout(1); }
            );
            assert(f.get());
        }

        stop_sync.store(true, std::memory_order_relaxed);
        sync_th.join();
        sync_cleanup.active = false;

        auto st = store->stats();
        assert(st.meta_compactions > 0);

        store.reset();
        auto reopened = TestStore::open(&dev);
        assert(reopened != nullptr);
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, 219 % 16, got.data(), 1) && got == last_blk);
    }
    ::unlink(path.c_str());
    std::cout << "[PASS] test_async_flush_compaction_and_mixed_sync\n";
}

// Helper: synchronous MemBlockDevice wrapper with injectable I/O failures
class FailInjectMemDevice final : public MockBlockDevice {
public:
    explicit FailInjectMemDevice(uint64_t size_bytes) : inner_(size_bytes) {}
    uint64_t size() const override { return inner_.size(); }
    bool pread_exact(uint64_t offset, void* buf, size_t len) override {
        if (std::exchange(throw_pread, false))
            throw std::runtime_error("pread");
        if (fail_reads)
            return false;
        if (fail_data_reads && len == kBlockAlign)
            return false;
        maybe_pause();
        return inner_.pread_exact(offset, buf, len);
    }
    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override {
        if (std::exchange(throw_submit, false))
            throw std::runtime_error("submit");
        if (fail_next_submit) {
            fail_next_submit = false;
            return false;
        }
        if (fail_next_pwrite) {
            fail_next_pwrite = false;
            return false;
        }
        return inner_.pwrite_exact(offset, buf, len);
    }
    bool submit_batch(const std::vector<IoRequest>& reqs) override {
        if (std::exchange(throw_submit, false))
            throw std::runtime_error("submit");
        if (fail_next_submit) {
            fail_next_submit = false;
            return false;
        }
        maybe_pause();
        return inner_.submit_batch(reqs);
    }
    bool flush() override {
        if (fail_flush_number && --fail_flush_number == 0) {
            return false;
        }
        return inner_.flush();
    }

    bool fail_reads = false;
    bool fail_data_reads = false;
    bool fail_next_pwrite = false;
    bool throw_pread = false;
    bool throw_submit = false;
    bool fail_next_submit = false;
    unsigned fail_flush_number = 0;
    std::atomic<bool> pause_next_pread{false};
    std::atomic<bool> in_pread{false};
    std::atomic<bool> release_pread{false};

    MemBlockDevice snapshot() const { return inner_; }

private:
    void maybe_pause() {
        if (!pause_next_pread.exchange(false, std::memory_order_acq_rel)) {
            return;
        }
        in_pread.store(true, std::memory_order_release);
        while (!release_pread.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        in_pread.store(false, std::memory_order_release);
    }

    MemBlockDevice inner_;
};

void test_metadata_durability_before_compaction() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 1));
    uint64_t seq = 0;
    assert(s->set_object_meta(1, "x", 1, &seq));
    dev.fail_next_submit = true;
    assert(!s->flush() && !s->is_flushed(seq));
    assert(s->faulted() && !s->flush());
    s.reset();
    s = TestStore::open(&dev);
    assert(s && s->create_object(1, 1));
    assert(s->set_object_meta(1, "x", 1, &seq));
    assert(s->flush() && s->is_flushed(seq));

    // The first automatic compaction read fails after a successful fsync.
    dev.fail_reads = true;
    unsigned i = 0;
    for (; i < 128; ++i) {
        assert(s->set_object_meta(1, &i, sizeof(i), &seq));
        assert(!s->is_flushed(seq));
        if (!s->flush())
            break;
    }
    assert(i < 128 && s->is_flushed(seq));
    dev.fail_reads = false;
    s.reset();
    s = TestStore::open(&dev);
    std::vector<uint8_t> blob;
    assert(s && s->get_object_meta(1, blob) && blob.size() == sizeof(i));
    assert(std::memcmp(blob.data(), &i, sizeof(i)) == 0);
    std::cout << "[PASS] test_metadata_durability_before_compaction\n";
}

void test_deadlist_transfer_and_replay() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 13));
    auto data = make_pattern(4096, 13, 42);
    assert(write_aus(*s, 1, 0, data.data(), 13));
    uint64_t gen = 0;
    assert(s->create_snapshot(1, gen) && gen == 0);
    // Fill distinct deadlists, leaving the oldest destination absent.
    for (unsigned i = 0; i < 13; ++i) {
        assert(s->create_snapshot(1, gen) && gen == i + 1);
        assert(s->discard(1, i, 1));
    }
    assert(s->delete_snapshot(1, 1) && s->flush());
    std::vector<uint8_t> got(data.size());
    assert(s->read(1, 0, got.data(), 13, 0) && got == data);
    s.reset();
    s = TestStore::open(&dev);
    assert(s && s->read(1, 0, got.data(), 13, 0) && got == data);
    assert(s->delete_snapshot(1, 0) && s->flush());
    std::cout << "[PASS] test_deadlist_transfer_and_replay\n";
}

void test_empty_wave_exception() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 1));
    for (int i = 0; i < 2; ++i) {
        auto data = make_pattern(4096, 1, i);
        assert(write_aus(*s, 1, 0, data.data(), 1) && s->flush());
    }
    dev.throw_submit = true;
    assert(!s->compact_meta_log() && !dev.throw_submit);
    assert(s->faulted() && !s->create_object(2, 1));
    s.reset();
    s = TestStore::open(&dev);
    assert(s && !s->faulted());
    assert(s->create_object(2, 1) && s->flush());
    s.reset();
    s = TestStore::open(&dev);
    std::vector<uint8_t> blob;
    assert(s && s->get_object_meta(2, blob));
    std::cout << "[PASS] test_empty_wave_exception\n";
}

void test_compaction_copy_exception_stops_writes() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 1));
    while (s->stats().meta_segments == 1)
        assert(s->set_object_meta(1, "x", 1) && s->flush());

    // No dirty data or quarantine. The first submit copies live records.
    dev.throw_submit = true;
    assert(!s->compact_meta_log() && !dev.throw_submit);
    auto data = make_pattern(4096, 1, 42);
    assert(!write_aus(*s, 1, 0, data.data(), 1) && !s->flush());
    s.reset();
    s = TestStore::open(&dev);
    assert(s && write_aus(*s, 1, 0, data.data(), 1) && s->flush());
    s.reset();
    s = TestStore::open(&dev);
    std::vector<uint8_t> got(4096);
    assert(s && s->read(1, 0, got.data(), 1) && got == data);
    std::cout << "[PASS] test_compaction_copy_exception_stops_writes\n";
}

void test_large_write_failure_stops_mutations() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    auto data = make_pattern(4096, 1025, 23);
    for (bool prepare : {false, true}) {
        FailInjectMemDevice dev(cfg.total_bytes);
        auto s = TestStore::format(&dev, cfg);
        assert(s && s->create_object(1, 1025) && s->flush());
        dev.fail_next_pwrite = prepare;
        dev.fail_next_submit = !prepare;
        bool ok = prepare ? s->prepare(1, 1, 0, data.data(), 1025)
                          : write_aus(*s, 1, 0, data.data(), 1025);
        assert(
            !ok && !dev.fail_next_pwrite && !dev.fail_next_submit &&
            s->faulted()
        );
        // Even a flush covered by the previous durable sequence must fail.
        assert(!s->flush() && !s->compact_meta_log());
        assert(!s->prepare(2, 1, 0, data.data(), 1));
        assert(!s->commit(1) && !s->abort(1));
        assert(!s->discard(1, 0, 1));
        assert(s->write_bytes(1, 0, data.data(), 4096).error == EIO);
        s.reset();
        s = TestStore::open(&dev);
        assert(s && s->list_pending_txs().empty());
        assert(write_aus(*s, 1, 0, data.data(), 1025) && s->flush());
    }
    std::cout << "[PASS] test_large_write_failure_stops_mutations\n";
}

void test_ec_dirty_slices() {
    StoreFormatConfig cfg{65536, 64, 64ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 2));
    std::vector<uint8_t> old(cfg.au_size), next(cfg.au_size, 0x55),
        delta(cfg.au_size), got(cfg.au_size);
    std::fill_n(old.begin() + 4096, 4096, 0xab);
    for (unsigned i = 0; i < 2; ++i)
        assert(
            s->write_bytes(1, i * cfg.au_size + 4096, old.data() + 4096, 4096)
        );
    assert(s->swap_write(1, 1, 0, next.data(), 1, delta.data()));
    for (size_t i = 0; i < delta.size(); ++i)
        assert(delta[i] == (old[i] ^ next[i]));
    assert(s->xor_apply(1, 1, 1, delta.data(), 1));
    assert(s->commit(1));
    for (unsigned i = 0; i < 2; ++i)
        assert(
            s->read_bytes(1, i * cfg.au_size, got.data(), got.size()) &&
            got == next
        );
    assert(s->flush());
    s.reset();
    s = TestStore::open(&dev);
    for (unsigned i = 0; i < 2; ++i)
        assert(s && s->read(1, i, got.data(), 1) && got == next);
    std::cout << "[PASS] test_ec_dirty_slices\n";
}

// Helper: deferred in-memory rawio::Queue that allows injecting concurrent
// writes between pwrite submission and fsync completion, step-by-step
// scheduling, and submission-time fault injection.
class DeferredMockQueue final : public rawio::Queue {
public:
    explicit DeferredMockQueue(MockBlockDevice* dev, unsigned int depth = 256) :
        rawio::Queue(depth),
        dev_(dev) {}

    ~DeferredMockQueue() override = default;

    rawio::Awaitable<int> open(const char*, int, mode_t) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> close(int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> shutdown(int, int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> poll(int fd, unsigned int mask) override {
        auto op = std::make_unique<PendingOp>();
        op->is_poll = true;
        op->poll_fd = fd;
        op->poll_mask = mask;
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<int>(this, raw);
    }
    rawio::PollStream poll_multishot(int, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> accept(int, sockaddr*, socklen_t*) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::AcceptStream accept_multishot(int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> connect(int, const sockaddr*, socklen_t) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t> read(int, void*, size_t) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t> readv(int, iovec*, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t>
    pread(int, void* buf, size_t size, off_t offset) override {
        if (++reads_submitted == throw_on_read)
            throw std::runtime_error("pread");
        auto op = std::make_unique<PendingOp>();
        op->action = [this, buf, size, offset](PendingOp& self) {
            bool ok =
                dev_ && offset >= 0 &&
                dev_->pread_exact(static_cast<uint64_t>(offset), buf, size);
            self.value = ok ? size : 0;
            self.error = ok ? 0 : EIO;
        };
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<size_t>(this, raw);
    }
    rawio::Awaitable<size_t>
    preadv(int, iovec* iov, unsigned int niov, off_t offset) override {
        ++preadv_submitted;
        if (++reads_submitted == throw_on_read)
            throw std::runtime_error("pread");
        std::vector<iovec> copy(iov, iov + niov);
        auto op = std::make_unique<PendingOp>();
        op->action = [this, iovs = std::move(copy), offset](PendingOp& self) {
            bool ok = dev_ && offset >= 0;
            size_t total = 0;
            uint64_t off = static_cast<uint64_t>(offset);
            for (const auto& iv : iovs) {
                if (!ok)
                    break;
                ok = dev_->pread_exact(off, iv.iov_base, iv.iov_len);
                off += iv.iov_len;
                total += iv.iov_len;
            }
            self.value = ok ? total : 0;
            self.error = ok ? 0 : EIO;
        };
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<size_t>(this, raw);
    }
    rawio::Awaitable<size_t> recv(int, void*, size_t, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::RecvStream
    recv_multishot(int, size_t, unsigned int, size_t, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t> recvmsg(int, msghdr*, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t> write(int, const void*, size_t) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t> writev(int, const iovec*, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t> pwrite(
        int, const void* buf, size_t size, off_t offset, bool sync
    ) override {
        if (++writes_submitted == throw_on_write)
            throw std::runtime_error("pwrite");
        if (on_first_pwrite) {
            auto hook = std::move(on_first_pwrite);
            on_first_pwrite = nullptr;
            hook();
        }
        auto op = std::make_unique<PendingOp>();
        op->action = [this, buf, size, offset, sync](PendingOp& self) {
            bool ok =
                dev_ && offset >= 0 &&
                dev_->pwrite_exact(static_cast<uint64_t>(offset), buf, size);
            if (ok && sync)
                ok = dev_->flush();
            self.value = ok ? size : 0;
            self.error = ok ? 0 : EIO;
        };
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<size_t>(this, raw);
    }
    rawio::Awaitable<size_t> pwritev(
        int, const iovec* iov, unsigned int niov, off_t offset, bool sync
    ) override {
        if (++writes_submitted == throw_on_write)
            throw std::runtime_error("pwrite");
        if (on_first_pwrite) {
            auto hook = std::move(on_first_pwrite);
            on_first_pwrite = nullptr;
            hook();
        }
        std::vector<iovec> copy(iov, iov + niov);
        auto op = std::make_unique<PendingOp>();
        op->action = [this, iovs = std::move(copy), offset,
                      sync](PendingOp& self) {
            bool ok = dev_ && offset >= 0;
            size_t total = 0;
            uint64_t off = static_cast<uint64_t>(offset);
            for (const auto& iv : iovs) {
                if (!ok)
                    break;
                ok = dev_->pwrite_exact(off, iv.iov_base, iv.iov_len);
                off += iv.iov_len;
                total += iv.iov_len;
            }
            if (ok && sync)
                ok = dev_->flush();
            self.value = ok ? total : 0;
            self.error = ok ? 0 : EIO;
        };
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<size_t>(this, raw);
    }
    rawio::Awaitable<int> fsync(int, bool) override {
        ++fsyncs_submitted;
        auto op = std::make_unique<PendingOp>();
        op->action = [this](PendingOp& self) {
            if (on_next_fsync) {
                auto hook = std::move(on_next_fsync);
                on_next_fsync = nullptr;
                hook();
            }
            bool ok = dev_ && dev_->flush();
            self.value = 0;
            self.error = ok ? 0 : EIO;
        };
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<int>(this, raw);
    }
    rawio::Awaitable<int> stat(const char*, struct stat*) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> unlink(const char*) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<int> fallocate(int, int, off_t, off_t) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t>
    send(int, const void*, size_t, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<size_t>
    sendmsg(int, const msghdr*, unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<void> timeout(unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::TimeoutStream timeout_multishot(unsigned int) override {
        RAWSTD_THROW_SYSTEM_ERROR(ENOTSUP);
    }
    rawio::Awaitable<void> cancel(rawio::Event* event) override {
        for (auto& op : ops_) {
            if (op.get() == event && !op->ready) {
                op->ready = true;
                op->error = ECANCELED;
                op->action = nullptr;
                break;
            }
        }
        auto op = std::make_unique<PendingOp>();
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<void>(this, raw);
    }
    rawio::Awaitable<void> cancel(int fd) override {
        for (auto& op : ops_) {
            if (op->is_poll && op->poll_fd == fd && !op->ready) {
                op->ready = true;
                op->error = ECANCELED;
            }
        }
        auto op = std::make_unique<PendingOp>();
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<void>(this, raw);
    }
    rawio::Awaitable<void> cancel_all() override {
        for (auto& op : ops_) {
            if (!op->ready) {
                op->ready = true;
                op->error = ECANCELED;
                op->action = nullptr;
            }
        }
        auto op = std::make_unique<PendingOp>();
        PendingOp* raw = op.get();
        ops_.push_back(std::move(op));
        return rawio::Awaitable<void>(this, raw);
    }

    void submit() override {}

    void wait() override { dispatch_wait(-1); }

    void wait_timeout(unsigned int msec) override {
        dispatch_wait(static_cast<int>(msec));
    }

    void enqueue_callback(std::function<void()> fn) {
        auto op = std::make_unique<PendingOp>();
        op->is_callback = true;
        op->cb = std::move(fn);
        ops_.push_back(std::move(op));
    }

    size_t ready() {
        poll_ready_fds(0);
        size_t count = 0;
        for (const auto& op : ops_) {
            if (is_runnable(*op))
                ++count;
        }
        return count;
    }

    bool step_one() {
        poll_ready_fds(0);
        for (auto it = ops_.begin(); it != ops_.end(); ++it) {
            if (is_runnable(**it)) {
                auto op = std::move(*it);
                ops_.erase(it);
                dispatch_op(*op);
                return true;
            }
        }
        return false;
    }

    void run_one(size_t index) {
        poll_ready_fds(0);
        size_t cur = 0;
        for (auto it = ops_.begin(); it != ops_.end(); ++it) {
            if (!is_runnable(**it))
                continue;
            if (cur++ == index) {
                auto op = std::move(*it);
                ops_.erase(it);
                dispatch_op(*op);
                return;
            }
        }
        assert(false && "run_one index out of range");
    }

    size_t drain() {
        size_t ran = 0;
        for (;;) {
            poll_ready_fds(0);
            std::vector<std::unique_ptr<PendingOp>> batch;
            std::vector<std::unique_ptr<PendingOp>> rest;
            for (auto& op : ops_) {
                if (is_runnable(*op)) {
                    batch.push_back(std::move(op));
                } else {
                    rest.push_back(std::move(op));
                }
            }
            ops_ = std::move(rest);
            if (batch.empty())
                break;
            for (auto& op : batch) {
                dispatch_op(*op);
                ++ran;
            }
            if (!drain_all)
                break;
        }
        return ran;
    }

    std::function<void()> on_first_pwrite;
    std::function<void()> on_next_fsync;
    size_t throw_on_read = 0, throw_on_write = 0;
    size_t writes_submitted = 0;
    size_t reads_submitted = 0;
    size_t preadv_submitted = 0;
    size_t fsyncs_submitted = 0;
    bool drain_all = true;

protected:
    void _attach(
        rawio::Event* event, std::coroutine_handle<> h, size_t* value,
        int* error
    ) noexcept override {
        auto* op = static_cast<PendingOp*>(event);
        op->handle = h;
        op->out_value = value;
        op->out_error = error;
    }

private:
    struct PendingOp {
        bool is_poll = false;
        bool is_callback = false;
        int poll_fd = -1;
        unsigned int poll_mask = 0;
        bool ready = false;
        size_t value = 0;
        int error = 0;
        std::function<void(PendingOp&)> action;
        std::function<void()> cb;
        std::coroutine_handle<> handle;
        size_t* out_value = nullptr;
        int* out_error = nullptr;
    };

    static bool is_runnable(const PendingOp& op) noexcept {
        if (op.is_callback)
            return true;
        if (!op.handle)
            return false;
        if (op.is_poll)
            return op.ready;
        return true;
    }

    void poll_ready_fds(int timeout_ms) {
        std::vector<struct pollfd> pfds;
        std::vector<PendingOp*> pmap;
        for (auto& op : ops_) {
            if (op->is_poll && !op->ready) {
                struct pollfd pfd{};
                pfd.fd = op->poll_fd;
                pfd.events = static_cast<short>(op->poll_mask);
                pfds.push_back(pfd);
                pmap.push_back(op.get());
            }
        }
        if (pfds.empty())
            return;
        int rc = ::poll(pfds.data(), pfds.size(), timeout_ms);
        if (rc > 0) {
            for (size_t i = 0; i < pfds.size(); ++i) {
                if (pfds[i].revents != 0) {
                    pmap[i]->ready = true;
                    pmap[i]->value = static_cast<size_t>(pfds[i].revents);
                    pmap[i]->error = 0;
                }
            }
        }
    }

    void dispatch_op(PendingOp& op) {
        if (op.is_callback) {
            op.cb();
            return;
        }
        if (op.action)
            op.action(op);
        if (op.out_value)
            *op.out_value = op.value;
        if (op.out_error)
            *op.out_error = op.error;
        auto h = op.handle;
        op.handle = nullptr;
        h.resume();
    }

    void dispatch_wait(int timeout_ms) {
        poll_ready_fds(0);
        bool any = false;
        for (const auto& op : ops_) {
            if (is_runnable(*op)) {
                any = true;
                break;
            }
        }
        if (!any)
            poll_ready_fds(timeout_ms);
        std::vector<std::unique_ptr<PendingOp>> batch;
        std::vector<std::unique_ptr<PendingOp>> rest;
        for (auto& op : ops_) {
            if (is_runnable(*op)) {
                batch.push_back(std::move(op));
            } else {
                rest.push_back(std::move(op));
            }
        }
        ops_ = std::move(rest);
        for (auto& op : batch)
            dispatch_op(*op);
    }

    MockBlockDevice* dev_;
    std::vector<std::unique_ptr<PendingOp>> ops_;
};

void test_partial_batch_submission() {
    MemBlockDevice dev(2ULL << 20);
    auto s = TestStore::format(&dev, {4096, 64, dev.size()});
    auto data = make_pattern(4096, 1, 21);
    assert(s && s->create_object(1, 2) && s->flush());
    assert(write_aus(*s, 1, 0, data.data(), 1));
    DeferredMockQueue q(&dev);
    q.throw_on_write = 2;
    auto t = s->raw().flush(q);
    // The first request still owns a buffer in the flush coroutine.
    assert(q.writes_submitted == 2 && !t.done() && q.ready() == 1);
    q.drain();
    assert(
        t.done() && !t.get() && s->faulted() && !q.ready() &&
        !q.fsyncs_submitted && !s->flush()
    );
    std::cout << "[PASS] test_partial_batch_submission\n";
}

void test_partial_read_submission() {
    MemBlockDevice dev(2ULL << 20);
    auto s = TestStore::format(&dev, {4096, 64, dev.size()});
    auto data = make_pattern(4096, 1, 22);
    assert(s && s->create_object(1, 24));
    assert(write_aus(*s, 1, 0, data.data(), 1));
    // Place >64 KiB of 1-AU blocks in the same object/slab between lba 0 and
    // lba 2 so read coalescing does not bridge them into one physical read.
    for (unsigned i = 3; i < 23; ++i)
        assert(write_aus(*s, 1, i, data.data(), 1));
    assert(write_aus(*s, 1, 2, data.data(), 1));
    assert(s->flush());
    AlignedBuffer buf(4 * 4096, 4096);
    for (unsigned offset : {0u, 1u}) {
        for (unsigned fail : {1u, 2u}) {
            DeferredMockQueue q(&dev);
            q.throw_on_read = fail;
            auto t = s->raw().read(q, 1, 0, buf.bytes() + offset, 3);
            assert(q.ready() == fail - 1 && t.done() == (fail == 1));
            q.drain();
            assert(t.done() && t.get().error == EIO && !s->faulted());
        }
    }
    assert(s->discard(1, 0, 24) && s->flush());
    assert(s->set_object_meta(1, "x", 1) && s->flush());
    assert(!s->stats().quarantined_aus);
    std::cout << "[PASS] test_partial_read_submission\n";
}

void test_sync_read_exception() {
    FailInjectMemDevice dev(2ULL << 20);
    auto s = TestStore::format(&dev, {4096, 64, dev.size()});
    auto data = make_pattern(4096, 1, 23);
    assert(s && s->create_object(1, 1));
    assert(write_aus(*s, 1, 0, data.data(), 1) && s->flush());
    dev.throw_pread = true;
    assert(!s->read(1, 0, data.data(), 1));
    assert(!dev.throw_pread && !s->faulted());
    assert(s->discard(1, 0, 1) && s->flush());
    assert(s->set_object_meta(1, "x", 1) && s->flush());
    assert(!s->stats().quarantined_aus);
    std::cout << "[PASS] test_sync_read_exception\n";
}

void test_snapshot_generation_width() {
    MemBlockDevice disk(16ULL << 20);
    const StoreFormatConfig cfg{4096, 64, disk.size()};
    auto s = TestStore::format(&disk, cfg);
    assert(s && s->create_object(1, 256) && s->flush());
    // Start near a boundary without generating billions of snapshot records.
    s.reset();
    Superblock sb{};
    assert(disk.pread_exact(0, &sb, sizeof(sb)));
    assert(sb.version == 1);
    for (uint32_t version : {1u, 2u}) {
        auto old = disk;
        auto stale = sb;
        stale.magic = 0x5241574C4F475330ULL;
        stale.version = version;
        stale.checksum = 0;
        stale.checksum = XXH3_64bits(&stale, sizeof(stale));
        for (auto offset : {0, 4096})
            assert(old.pwrite_exact(offset, &stale, sizeof(stale)));
        OpenStatus status{};
        assert(
            !TestStore::open(&old, &status) &&
            status == OpenStatus::UnsupportedVersion
        );
    }
    std::array<uint8_t, 4096> block;
    assert(disk.pread_exact(sb.data_offset, block.data(), block.size()));
    MetaBatchHeader hdr{};
    MetaRecord rec{};
    std::memcpy(&hdr, block.data(), sizeof(hdr));
    std::memcpy(&rec, &block[sizeof(hdr)], sizeof(rec));
    assert(
        hdr.record_count == 1 &&
        rec.op == static_cast<uint8_t>(MetaOp::OBJ_CREATE)
    );
    for (uint32_t start : {65534u, 0x7fffffffu, UINT32_MAX - 2}) {
        auto dev = disk;
        rec.aux0 = start;
        hdr.header_and_body_hash = 0;
        std::memcpy(block.data(), &hdr, sizeof(hdr));
        std::memcpy(&block[sizeof(hdr)], &rec, sizeof(rec));
        hdr.header_and_body_hash = XXH3_64bits_withSeed(
            block.data(), sizeof(hdr) + sizeof(rec), sb.journal_seed
        );
        std::memcpy(block.data(), &hdr, sizeof(hdr));
        assert(dev.pwrite_exact(sb.data_offset, block.data(), block.size()));
        s = TestStore::open(&dev);
        assert(s);
        auto data = make_pattern(4096, 1, 19);
        for (unsigned i = 0; i < 256; i += 2)
            assert(write_aus(*s, 1, i, data.data(), 1));
        uint64_t first, second;
        assert(s->create_snapshot(1, first) && first == start);
        assert(s->create_snapshot(1, second) && second == first + 1);
        auto next = make_pattern(4096, 1, 20);
        assert(write_aus(*s, 1, 0, next.data(), 1));
        assert(s->delete_snapshot(1, second) && s->flush());
        while (s->stats().meta_segments == 1)
            assert(s->set_object_meta(1, "x", 1) && s->flush());
        assert(s->compact_meta_log());
        for (int pass = 0; pass < 2; ++pass) {
            s.reset();
            s = TestStore::open(&dev);
            std::vector<uint8_t> got(4096);
            assert(s && s->read(1, 0, got.data(), 1, first) && got == data);
            assert(s->read(1, 0, got.data(), 1) && got == next);
            assert(s->read(1, 2, got.data(), 1, first) && got == data);
        }
        assert(s->delete_snapshot(1, first));
        uint64_t third;
        if (start == UINT32_MAX - 2)
            assert(!s->create_snapshot(1, third));
        else
            assert(s->create_snapshot(1, third) && third == first + 2);
        s.reset();
    }
    std::cout << "[PASS] test_snapshot_generation_width\n";
}

void test_full_au_replaces_cached_slice() {
    constexpr uint32_t au = 65536;
    MemBlockDevice dev(32ULL << 20);
    auto s = TestStore::format(&dev, {au, 64, dev.size()});
    assert(s && s->create_object(1, 1));
    std::vector<uint8_t> slice(4096, 11), block(au, 22), got(au);
    assert(s->write_bytes(1, 4096, slice.data(), slice.size()));
    assert(write_aus(*s, 1, 0, block.data(), 1));
    assert(s->read_bytes(1, 0, got.data(), au) && got == block);
    assert(s->flush());
    s.reset();
    s = TestStore::open(&dev);
    assert(s && s->read_bytes(1, 0, got.data(), au) && got == block);
    std::cout << "[PASS] test_full_au_replaces_cached_slice\n";
}

void test_staging_budget() {
    constexpr uint32_t au = 65536;
    MemBlockDevice dev(32ULL << 20);
    auto s = TestStore::format(&dev, {au, 64, dev.size()});
    assert(s && s->create_object(1, 129) && s->flush());
    auto data = make_pattern(au, 129, 42);
    auto batches = s->stats().meta_batches;
    assert(s->write_bytes(1, 0, data.data(), 128 * au));
    assert(s->stats().meta_batches == batches);
    assert(s->write_bytes(1, 128 * au, data.data() + 128 * au, au));
    assert(s->stats().meta_batches > batches);
    assert(s->flush());
    s.reset();
    s = TestStore::open(&dev);
    std::vector<uint8_t> got(data.size());
    assert(s && s->read_bytes(1, 0, got.data(), got.size()) && got == data);
    std::cout << "[PASS] test_staging_budget\n";
}

void test_faulted_reads() {
    StoreFormatConfig cfg{65536, 64, 32ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 2));
    auto data = make_pattern(cfg.au_size, 1, 77);
    assert(s->write_bytes(1, 0, data.data(), data.size()));
    assert(s->set_object_meta(1, "x", 1) && s->flush());
    DeferredMockQueue q(&dev);
    std::vector<uint8_t> got(cfg.au_size);
    auto r1 = s->raw().read(q, 1, 0, got.data(), 1);
    assert(q.reads_submitted == 1 && !r1.done());
    assert(s->write_bytes(1, cfg.au_size, data.data(), 4096));
    dev.fail_flush_number = 1;
    assert(!s->flush() && s->faulted());
    q.drain();
    assert(r1.done() && !r1.get());
    assert(!s->read(1, 0, got.data(), 1));
    assert(!s->read_bytes(1, cfg.au_size, got.data(), 4096));
    assert(!s->get_object_meta(1, got));
    auto r2 = s->raw().read_bytes(q, 1, cfg.au_size, got.data(), 4096);
    assert(r2.done() && !r2.get() && q.reads_submitted == 1);
    std::cout << "[PASS] test_faulted_reads\n";
}

void test_deleted_snapshot_read() {
    MemBlockDevice dev(16ULL << 20);
    auto s = TestStore::format(&dev, {4096, 64, dev.size()});
    assert(s && s->create_object(1, 1));
    uint64_t gen;
    assert(s->create_snapshot(1, gen) && s->flush());
    std::vector<uint8_t> got(4096);
    assert(s->read(1, 0, got.data(), 1, gen));
    assert(s->delete_snapshot(1, gen));
    assert(!s->read(1, 0, got.data(), 1, gen));
    assert(s->flush());
    s.reset();
    s = TestStore::open(&dev);
    assert(s && !s->read_bytes(1, 0, got.data(), got.size(), gen));
    std::cout << "[PASS] test_deleted_snapshot_read\n";
}

void test_au_range_overflow() {
    MemBlockDevice dev(16ULL << 20);
    auto s = TestStore::format(&dev, {4096, 64, dev.size()});
    assert(s && s->create_object(1, 2));
    auto original = make_pattern(4096, 2, 1);
    auto data = make_pattern(4096, 2, 2);
    assert(write_aus(*s, 1, 0, original.data(), 2) && s->flush());
    MockQueue q(&dev);
    std::vector<uint8_t> got(data.size());
    assert(s->read(1, 1, got.data(), 1));
    assert(
        std::equal(got.begin(), got.begin() + 4096, original.begin() + 4096)
    );
    for (uint32_t start : {1u, UINT32_MAX}) {
        assert(!write_aus(*s, 1, start, data.data(), 2));
        assert(!s->read(1, start, got.data(), 2));
        assert(!s->discard(1, start, 2));
        assert(!s->prepare(123, 1, start, data.data(), 2));
        assert(!s->swap_write(123, 1, start, data.data(), 2, got.data()));
        assert(!s->xor_apply(123, 1, start, data.data(), 2));
        auto r = s->raw().read(q, 1, start, got.data(), 2);
        assert(r.done() && !r.get());
    }
    assert(s->list_pending_txs().empty() && s->flush());
    s.reset();
    s = TestStore::open(&dev);
    assert(s && s->read(1, 0, got.data(), 2) && got == original);
    std::cout << "[PASS] test_au_range_overflow\n";
}

void test_failed_delete_requires_reopen() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    auto data = make_pattern(4096, 1, 11);
    for (bool snapshot : {false, true}) {
        for (bool fail_write : {false, true}) {
            FailInjectMemDevice dev(cfg.total_bytes);
            DeferredMockQueue queue(&dev);
            auto store = TestStore::format(&dev, cfg);
            assert(store && store->create_object(1, 8));
            assert(store->create_object(2, 8));
            assert(write_aus(*store, 1, 0, data.data(), 1));
            uint64_t gen = 0;
            if (snapshot)
                assert(store->create_snapshot(1, gen));
            assert(store->flush());
            auto durable = dev.snapshot();

            auto remove = [&] {
                return snapshot ? store->delete_snapshot(1, gen)
                                : store->delete_object(1);
            };
            assert(remove());
            dev.fail_next_pwrite = fail_write;
            dev.fail_flush_number = fail_write ? 0 : 1;
            auto failed_flush = [&] {
                auto f1 = store->raw().flush(queue);
                auto f2 = store->raw().flush(queue);
                queue.drain();
                assert(
                    f1.done() && !f1.get() && f2.done() && !f2.get() &&
                    store->faulted()
                );
            };
            failed_flush();
            assert(!dev.fail_next_pwrite && !dev.fail_flush_number);

            // Even unrelated mutations must stop on this store.
            assert(!store->create_object(3, 8));
            assert(!write_aus(*store, 2, 0, data.data(), 1));
            assert(!store->delete_object(2));
            uint64_t other_gen = 0;
            assert(!store->create_snapshot(2, other_gen));
            assert(!store->flush());
            failed_flush();
            store.reset();

            // Simulate losing all writes since the last successful barrier.
            store = TestStore::open(&durable);
            std::vector<uint8_t> got(4096);
            assert(store && store->read(1, 0, got.data(), 1) && got == data);
            assert(remove());
            assert(write_aus(*store, 2, 0, data.data(), 1) && store->flush());
            store.reset();
            store = TestStore::open(&durable);
            std::fill(got.begin(), got.end(), 0);
            assert(store && store->read(2, 0, got.data(), 1) && got == data);
            assert(store->list_objects().size() == (snapshot ? 2u : 1u));
            if (snapshot)
                assert(store->list_snapshots(1).empty());
            store.reset();
        }
    }
    std::cout << "[PASS] test_failed_delete_requires_reopen\n";
}

// Replay the same history from scratch, advancing the last choice with an
// unexplored alternative. Each choice runs exactly one queued event.
void test_async_flush_schedules() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    const auto old = make_pattern(4096, 1, 41);
    const auto first = make_pattern(4096, 1, 42);
    const auto second = make_pattern(4096, 1, 43);
    std::vector<size_t> path;
    unsigned schedules = 0, delayed_reads = 0, overlapping_flushes = 0;
    do {
        FaultInjectDevice dev(cfg.total_bytes);
        auto store = TestStore::format(&dev, cfg);
        assert(store && store->create_object(1, 1));
        assert(write_aus(*store, 1, 0, old.data(), 1) && store->flush());
        DeferredMockQueue q(&dev);
        bool read_done = false, first_done = false, second_done = false;
        std::vector<uint8_t> got(4096);
        auto r_task = spawn_then(
            store->raw().read(q, 1, 0, got.data(), 1), [&](IoResult ok) {
                assert(ok && !read_done && got == old);
                read_done = true;
            }
        );
        assert(q.reads_submitted == 1);

        CrashModel model;
        model.live = {first};
        auto durable = [&](const CrashModel& expected) {
            auto disk = dev.simulate_clean_power_loss();
            auto rec = TestStore::open(disk.get());
            assert(rec && expected.matches(*rec));
        };
        assert(write_aus(*store, 1, 0, first.data(), 1));
        auto f1_task =
            spawn_then(store->raw().flush(q), [&, expected = model](bool ok) {
                assert(ok && !first_done);
                durable(expected);
                first_done = true;
            });
        // The second submission competes with DATA, META and FSYNC from
        // the first wave. Its snapshot must always preserve the first PUT.
        rawstd::Task<void> f2_task;
        q.enqueue_callback([&]() {
            if (!first_done)
                ++overlapping_flushes;
            uint64_t snap;
            assert(store->create_snapshot(1, snap));
            model.snaps[snap] = model.live;
            assert(write_aus(*store, 1, 0, second.data(), 1));
            model.live[0] = second;
            f2_task = spawn_then(store->raw().flush(q), [&](bool ok) {
                assert(ok && first_done && !second_done);
                durable(model);
                second_done = true;
                if (!read_done)
                    ++delayed_reads;
            });
        });

        std::vector<size_t> widths;
        while (const size_t n = q.ready()) {
            const size_t step = widths.size();
            assert(step < 32);
            if (path.size() == step)
                path.push_back(0);
            widths.push_back(n);
            q.run_one(path[step]);
            assert(model.matches(*store));
            if (!read_done)
                assert(store->stats().quarantined_aus == 1);
        }
        assert(read_done && first_done && second_done);
        assert(r_task.done() && f1_task.done() && f2_task.done());
        assert(widths.size() == path.size());
        ++schedules;
        while (!path.empty() && ++path.back() == widths[path.size() - 1])
            path.pop_back();
    } while (!path.empty());
    assert(
        delayed_reads && overlapping_flushes && overlapping_flushes < schedules
    );
    std::cout << "[PASS] test_async_flush_schedules (" << schedules
              << " schedules, " << delayed_reads << " delayed reads)\n";
}

void test_staged_seq_not_stolen_across_buffers() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));
    assert(store->flush());

    auto b1 = make_pattern(4096, 1, 101);
    auto b2 = make_pattern(4096, 1, 202);
    assert(write_aus(*store, 1, 0, b1.data(), 1));

    DeferredMockQueue aq(&dev);
    // While flush wave 1 is submitting pwrite for the OLD staging buffer,
    // write b2 into the NEW staging buffer!
    aq.on_first_pwrite = [&]() {
        assert(write_aus(*store, 1, 1, b2.data(), 1));
    };

    auto wave1 = store->raw().flush(aq);
    aq.drain();
    assert(wave1.done() && wave1.get());

    // Wave 2 MUST flush b2 (must NOT think flushed_seq_ already covers b2)!
    assert(store->flush());
    store.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == b1);
    assert(reopened->read(1, 1, got.data(), 1) && got == b2);

    std::cout << "[PASS] test_staged_seq_not_stolen_across_buffers\n";
}

void test_async_compaction_drains_dirty_staging() {
    MemBlockDevice dev(8ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64; // 256 KiB segments -> ~63 meta batches per segment
    cfg.total_bytes = 8ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 32));

    auto v1 = make_pattern(4096, 1, 303);
    auto v2 = make_pattern(4096, 1, 404);
    auto v3 = make_pattern(4096, 1, 505);
    assert(write_aus(*store, 1, 0, v1.data(), 1));
    uint64_t snap;
    assert(store->create_snapshot(1, snap));
    assert(store->flush());

    // Fill meta batches on other LBAs until we have 2 meta segments and the 2nd
    // is nearly full, so the next async flush rolls onto a 3rd meta segment and
    // triggers should_auto_compact() == true right after fsync!
    uint64_t compactions_before = store->stats().meta_compactions;
    bool injected_any = false;
    for (int i = 0; i < 140; ++i) {
        auto blk = make_pattern(4096, 1, 500 + i);
        assert(write_aus(*store, 1, 1 + (i % 15), blk.data(), 1));
        DeferredMockQueue aq(&dev);
        // On every flush once we have >=2 meta segments, inject an UNFLUSHED
        // overwrite LBA 0 -> v2 right before fsync completes if this flush
        // rolled to 3 segs.
        bool injected = false;
        rawstd::Task<bool> followup;
        if (store->stats().meta_segments == 2) {
            aq.on_next_fsync = [&]() {
                if (store->stats().meta_segments >= 3) {
                    assert(write_aus(*store, 1, 0, v2.data(), 1));
                    injected = true;
                    followup = store->raw().flush(aq);
                }
            };
        }
        bool done = false;
        auto fl = spawn_then(store->raw().flush(aq), [&](bool ok) {
            assert(ok);
            if (injected)
                assert(write_aus(*store, 1, 2, v3.data(), 1));
            done = true;
        });
        aq.drain();
        assert(done && fl.done());
        if (injected) {
            assert(followup.done() && followup.get());
            injected_any = true;
            // Urgent async compaction must quiesce and flush v2 before
            // filtering the old segment rather than skipping compaction
            // indefinitely.
            assert(store->stats().meta_compactions > compactions_before);
            break;
        }
    }
    assert(injected_any);

    assert(store->flush());
    store.reset();
    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1));
    assert(got == v2);
    // The old segment held both the original PUT and SNAP_CREATE.
    // The injected overwrite must preserve v1 as history across rotation.
    assert(reopened->read(1, 0, got.data(), 1, snap));
    assert(got == v1);
    assert(reopened->read(1, 2, got.data(), 1));
    assert(got == v3);

    std::cout << "[PASS] test_async_compaction_drains_dirty_staging\n";
}

void test_same_worker_sync_flush_and_multi_adapter_no_deadlock() {
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("store.img");
    ::unlink(path.c_str());

    {
        StoreFormatConfig cfg;
        cfg.au_size = 4096;
        cfg.seg_aus = 128;
        cfg.total_bytes = 16ULL << 20;

        RawDevice dev(path, cfg.total_bytes, /*direct_io=*/true);
        auto store = TestStore::format(&dev, cfg);
        assert(store != nullptr);
        assert(store->create_object(1, 64));
        assert(store->flush());

        auto rq = rawio::Queue::create(128);

        // 1. Two concurrent flush() coroutines on the same rawio::Queue must
        //    share the flush lane without deadlocking the worker thread.
        auto b1 = make_pattern(4096, 1, 1111);
        auto b2 = make_pattern(4096, 1, 2222);
        assert(write_aus(*store, 1, 0, b1.data(), 1));
        auto f1 = store->raw().flush(*rq);
        assert(write_aus(*store, 1, 1, b2.data(), 1));
        auto f2 = store->raw().flush(*rq);
        wait_for_async(
            [&] { return f1.done() && f2.done(); }, [&] { rq->wait_timeout(1); }
        );
        assert(f1.get() && f2.get());

        // 2. Concurrent write_bytes + flush on the same event loop completes
        //    without blocking or nested wait().
        auto b3 = make_pattern(4096, 1, 3333);
        auto b4 = make_pattern(4096, 1, 4444);
        assert(write_aus(*store, 1, 2, b3.data(), 1));
        auto f3 = store->raw().flush(*rq);
        auto write_and_flush = [&]() -> rawstd::Task<bool> {
            auto res = co_await store->raw().write_bytes(
                *rq, 1, 3 * 4096, b4.data(), 4096
            );
            assert(res);
            co_return co_await store->raw().flush(*rq);
        }();
        wait_for_async(
            [&] { return f3.done() && write_and_flush.done(); },
            [&] { rq->wait_timeout(1); }
        );
        assert(f3.get() && write_and_flush.get());

        store.reset();
        auto reopened = TestStore::open(&dev);
        assert(reopened != nullptr);
        std::vector<uint8_t> got(4096);
        assert(reopened->read(1, 0, got.data(), 1) && got == b1);
        assert(reopened->read(1, 1, got.data(), 1) && got == b2);
        assert(reopened->read(1, 2, got.data(), 1) && got == b3);
        assert(reopened->read(1, 3, got.data(), 1) && got == b4);
    }
    ::unlink(path.c_str());
    std::cout
        << "[PASS] test_same_worker_sync_flush_and_multi_adapter_no_deadlock\n";
}

void test_async_quiesce_try_ops_and_write_bytes_no_deadlock() {
    MemBlockDevice dev(8ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = 8ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 32));
    assert(store->create_object(2, 16));

    auto v1 = make_pattern(4096, 1, 101);
    auto v2 = make_pattern(4096, 1, 202);
    auto v3 = make_pattern(4096, 1, 303);
    auto v4 = make_pattern(4096, 1, 404);
    assert(write_aus(*store, 1, 0, v1.data(), 1));
    uint64_t snap1 = 0;
    assert(store->create_snapshot(1, snap1));
    assert(store->flush());

    // Drive meta-log to 2 segments so the next flush rolls onto a 3rd segment
    // and enters forced compaction quiesce.
    bool tested_quiesce = false;
    for (int i = 0; i < 160 && !tested_quiesce; ++i) {
        auto blk = make_pattern(4096, 1, 500 + i);
        assert(write_aus(*store, 1, 1 + (i % 15), blk.data(), 1));
        DeferredMockQueue aq(&dev);
        if (store->stats().meta_segments == 2) {
            aq.on_next_fsync = [&]() {
                if (store->stats().meta_segments >= 3) {
                    assert(write_aus(*store, 1, 0, v2.data(), 1));
                }
            };
        }
        auto flush_task = store->raw().flush(aq);

        bool saw_quiesce = false;
        uint64_t async_snap_gen = 0;
        rawstd::Task<WriteResult> w1, w2;
        rawstd::Task<bool> snap_task;
        rawstd::Task<void> writable_task;
        while (!flush_task.done()) {
            if (!saw_quiesce &&
                store->try_set_object_meta(1, "probe", 5) == TryStatus::Busy) {
                saw_quiesce = true;
                // All non-blocking try_* operations must return Busy without
                // blocking or pumping the queue.
                assert(store->try_create_object(99, 4) == TryStatus::Busy);
                assert(
                    store->try_create_object_with_meta(99, 4, "m", 1) ==
                    TryStatus::Busy
                );
                assert(store->try_delete_object(2) == TryStatus::Busy);
                assert(store->try_discard(1, 20, 1) == TryStatus::Busy);
                assert(store->try_delete_snapshot(1, snap1) == TryStatus::Busy);

                // Two aligned write_bytes() calls targeting the SAME LBA
                // (same rmw_locks_ stripe) during compact_quiesce_ must not
                // self-deadlock on rmw_locks_.
                w1 = store->raw().write_bytes(aq, 1, 0, v3.data(), 4096);
                w2 = store->raw().write_bytes(aq, 1, 0, v4.data(), 4096);
                snap_task = store->raw().create_snapshot(aq, 1, async_snap_gen);
                writable_task = store->raw().wait_writable(aq);
                assert(!writable_task.done());
                assert(!w1.done() && !w2.done());
                assert(!snap_task.done());
            }
            assert(aq.step_one());
        }
        assert(flush_task.get());
        // Drain any remaining queued completions (wait_writable, writes, snap).
        aq.drain();
        if (saw_quiesce) {
            assert(writable_task.done());
            assert(w1.done() && w1.get() && w2.done() && w2.get());
            assert(snap_task.done() && snap_task.get());
            assert(async_snap_gen > snap1);
            // After quiesce lifts, all try_* operations must succeed.
            assert(
                store->try_create_object_with_meta(99, 4, "m", 1) ==
                TryStatus::Ok
            );
            assert(store->try_set_object_meta(1, "meta2", 5) == TryStatus::Ok);
            assert(store->try_discard(1, 20, 1) == TryStatus::Ok);
            assert(store->try_delete_snapshot(1, snap1) == TryStatus::Ok);
            assert(store->try_delete_object(2) == TryStatus::Ok);
            tested_quiesce = true;
        }
    }
    assert(tested_quiesce);
    assert(store->flush());
    std::cout
        << "[PASS] test_async_quiesce_try_ops_and_write_bytes_no_deadlock\n";
}

void test_async_unaligned_rmw_concurrent() {
    for (uint32_t au_size : {4096u, 65536u}) {
        MemBlockDevice dev(32ULL << 20);
        StoreFormatConfig cfg;
        cfg.au_size = au_size;
        cfg.seg_aus = std::max(64u, (1u << 20) / au_size);
        cfg.total_bytes = 32ULL << 20;

        auto store = TestStore::format(&dev, cfg);
        assert(store != nullptr);
        assert(store->create_object(1, 16));

        // Seed 2 sectors (8 KiB) with a known base pattern and flush to disk
        // so async RMW must perform real disk reads.
        std::vector<uint8_t> base(8192);
        for (size_t i = 0; i < base.size(); ++i)
            base[i] = static_cast<uint8_t>((i * 7 + 3) & 0xFF);
        assert(store->write_bytes(1, 0, base.data(), base.size()));
        assert(store->flush());

        std::vector<uint8_t> patch1(100, 0xA1);
        std::vector<uint8_t> patch2(150, 0xB2);
        std::vector<uint8_t> patch3(300, 0xC3); // crosses 4 KiB boundary

        DeferredMockQueue aq(&dev);
        // Issue all three concurrently so their initial reads overlap in flight
        // on the same stripe.
        auto w1 =
            store->raw().write_bytes(aq, 1, 17, patch1.data(), patch1.size());
        auto w2 =
            store->raw().write_bytes(aq, 1, 200, patch2.data(), patch2.size());
        auto w3 =
            store->raw().write_bytes(aq, 1, 3900, patch3.data(), patch3.size());
        aq.drain();
        assert(w1.done() && w1.get());
        assert(w2.done() && w2.get());
        assert(w3.done() && w3.get());

        // Flush asynchronously and verify after reopen.
        auto fl = store->raw().flush(aq);
        aq.drain();
        assert(fl.done() && fl.get());

        std::vector<uint8_t> expected = base;
        std::memcpy(expected.data() + 17, patch1.data(), patch1.size());
        std::memcpy(expected.data() + 200, patch2.data(), patch2.size());
        std::memcpy(expected.data() + 3900, patch3.data(), patch3.size());

        store.reset();
        auto reopened = TestStore::open(&dev);
        assert(reopened != nullptr);
        std::vector<uint8_t> got(8192);
        assert(reopened->read_bytes(1, 0, got.data(), got.size()));
        assert(got == expected);
    }
    std::cout << "[PASS] test_async_unaligned_rmw_concurrent\n";
}

void test_large_write_bytes_65537_aus_and_prepare() {
    constexpr uint32_t kNumAus = 65537;
    constexpr uint32_t kAuSize = 4096;
    const uint64_t dev_bytes = 300ULL << 20;

    MemBlockDevice dev(dev_bytes);
    StoreFormatConfig cfg;
    cfg.au_size = kAuSize;
    cfg.seg_aus = 1024; // 4 MiB segments
    cfg.total_bytes = dev_bytes;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, kNumAus));

    std::vector<uint8_t> wbuf(static_cast<size_t>(kNumAus) * kAuSize, 0x11);
    std::memset(
        wbuf.data() + static_cast<size_t>(kNumAus - 1) * kAuSize, 34, kAuSize
    );
    assert(store->write_bytes(1, 0, wbuf.data(), wbuf.size()));
    assert(store->flush());

    std::vector<uint8_t> rbuf(wbuf.size(), 0);
    assert(store->read_bytes(1, 0, rbuf.data(), rbuf.size()));
    assert(rbuf[0] == 0x11);
    assert(rbuf[static_cast<size_t>(kNumAus - 1) * kAuSize] == 34);
    assert(rbuf.back() == 34);

    // Also test prepare() with > kStagingSlots (1024) AUs so it never overflows
    // staging buffer!
    std::vector<uint8_t> big_prep(1500ULL * kAuSize, 0x7A);
    assert(store->prepare(42, 1, 0, big_prep.data(), 1500));
    assert(store->commit(42));
    assert(store->flush());
    std::vector<uint8_t> got_one(kAuSize, 0);
    assert(store->read(1, 1499, got_one.data(), 1));
    assert(got_one[0] == 0x7A && got_one.back() == 0x7A);

    std::cout << "[PASS] test_large_write_bytes_65537_aus_and_prepare\n";
}

void test_no_lsn_gap_after_io_error() {
    FailInjectMemDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));
    assert(store->flush());

    auto b1 = make_pattern(4096, 1, 10);
    auto b2 = make_pattern(4096, 1, 20);
    auto b3 = make_pattern(4096, 1, 30);

    assert(write_aus(*store, 1, 0, b1.data(), 1));
    assert(store->flush());

    // Inject submit_batch failure: flush MUST fail and roll back
    // next_lsn_/meta_head_off_!
    dev.fail_next_submit = true;
    assert(write_aus(*store, 1, 1, b2.data(), 1));
    assert(!store->flush());

    assert(!write_aus(*store, 1, 2, b3.data(), 1) && !store->flush());
    store.reset();
    store = TestStore::open(&dev);
    assert(store && write_aus(*store, 1, 1, b2.data(), 1));
    assert(write_aus(*store, 1, 2, b3.data(), 1));
    // Also verify create + set_object_meta + delete in same batch never
    // resurrects on replay!
    assert(store->create_object(99, 4));
    const char* tmp_meta = "transient";
    assert(store->set_object_meta(99, tmp_meta, 9));
    assert(store->delete_object(99));
    assert(store->flush());
    store.reset();

    OpenStatus st = OpenStatus::Ok;
    auto reopened = TestStore::open(&dev, &st);
    assert(reopened != nullptr && st == OpenStatus::Ok);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == b1);
    assert(reopened->read(1, 1, got.data(), 1) && got == b2);
    assert(reopened->read(1, 2, got.data(), 1) && got == b3);
    std::vector<uint8_t> dead_meta;
    assert(!reopened->get_object_meta(99, dead_meta));

    std::cout << "[PASS] test_no_lsn_gap_after_io_error\n";
}

void test_recovery_data_read_error_preserves_log() {
    FailInjectMemDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 8));
    auto old_data = make_pattern(4096, 1, 1650);
    auto new_data = make_pattern(4096, 1, 1651);
    assert(write_aus(*store, 1, 0, old_data.data(), 1));
    assert(store->flush());
    assert(write_aus(*store, 1, 0, new_data.data(), 1));
    assert(store->flush());
    store.reset();
    MemBlockDevice before = dev.snapshot();

    dev.fail_data_reads = true;
    OpenStatus status = OpenStatus::Ok;
    auto recovered = TestStore::open(&dev, &status);
    assert(recovered == nullptr);
    assert(status == OpenStatus::IoError);
    dev.fail_data_reads = false;
    MemBlockDevice after = dev.snapshot();
    std::vector<uint8_t> before_bytes(dev.size());
    std::vector<uint8_t> after_bytes(dev.size());
    assert(before.pread_exact(0, before_bytes.data(), before_bytes.size()));
    assert(after.pread_exact(0, after_bytes.data(), after_bytes.size()));
    assert(after_bytes == before_bytes);

    recovered = TestStore::open(&dev, &status);
    assert(recovered != nullptr && status == OpenStatus::Ok);
    std::vector<uint8_t> got(4096);
    assert(recovered->read(1, 0, got.data(), 1));
    assert(got == new_data);

    std::cout << "[PASS] test_recovery_data_read_error_preserves_log\n";
}

void test_cached_sub_au_read_without_io() {
    StoreFormatConfig cfg{65536, 64, 32ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    auto base = make_pattern(cfg.au_size, 1, 21);
    assert(s && s->create_object(1, 1));
    assert(write_aus(*s, 1, 0, base.data(), 1) && s->flush());
    uint64_t gen;
    assert(s->create_snapshot(1, gen) && s->flush());

    constexpr uint32_t off = 3 * kBlockAlign;
    auto dirty = make_pattern(kBlockAlign, 2, 22);
    assert(s->write_bytes(1, off, dirty.data(), dirty.size()));
    std::vector<uint8_t> got(dirty.size());
    const auto reads = s->stats().reads_total;
    dev.throw_pread = true;
    assert(s->read_bytes(1, off, got.data(), got.size()));
    assert(s->stats().reads_total == reads + 1);
    assert(dev.throw_pread && got == dirty);
    dev.throw_pread = false;

    // A snapshot must bypass the live cache, even on a full cache hit.
    assert(s->read_bytes(1, off, got.data(), got.size(), gen));
    assert(std::equal(got.begin(), got.end(), base.begin() + off));
    DeferredMockQueue queue(&dev);
    auto r = s->raw().read_bytes(queue, 1, off, got.data(), got.size());
    assert(r.done() && r.get() && got == dirty && queue.reads_submitted == 0);
    assert(s->stats().reads_total == reads + 3);
    // Completion must run outside both the mapping and cache locks.
    assert(s->flush());
    std::copy(dirty.begin(), dirty.end(), base.begin() + off);
    got.resize(base.size());
    assert(s->read_bytes(1, 0, got.data(), got.size()) && got == base);
    std::cout << "[PASS] test_cached_sub_au_read_without_io\n";
}

void test_sub_au_512k_no_corruption() {
    constexpr uint32_t kAuSize = 512 * 1024; // 128 x 4 KiB slices (> 64!)
    const uint64_t dev_bytes = 256ULL << 20;

    MemBlockDevice dev(dev_bytes);
    StoreFormatConfig cfg;
    cfg.au_size = kAuSize;
    cfg.seg_aus = 64; // 32 MiB segments -> 8 segments in 256 MiB
    cfg.total_bytes = dev_bytes;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 4));

    auto s0 = make_pattern(4096, 1, 600);
    auto s64 = make_pattern(4096, 1, 664);
    auto s127 = make_pattern(4096, 1, 727);
    std::vector<uint8_t> zeros(4096, 0);

    assert(store->write_bytes(1, 0, s0.data(), 4096));
    assert(store->write_bytes(1, 64ULL * 4096, s64.data(), 4096));
    assert(store->write_bytes(1, 127ULL * 4096, s127.data(), 4096));

    // Verify BEFORE flush (reading from sub_au_cache_)
    std::vector<uint8_t> got(4096);
    assert(store->read_bytes(1, 0, got.data(), 4096) && got == s0);
    assert(store->read_bytes(1, 4096, got.data(), 4096) && got == zeros);
    assert(store->read_bytes(1, 64ULL * 4096, got.data(), 4096) && got == s64);
    assert(
        store->read_bytes(1, 65ULL * 4096, got.data(), 4096) && got == zeros
    );
    assert(
        store->read_bytes(1, 127ULL * 4096, got.data(), 4096) && got == s127
    );

    // Start inside the first AU, span two bitmap words and end in a hole
    // in the next AU. Only the two dirty slices in range should be visible.
    constexpr uint32_t start = 63 * kBlockAlign;
    std::vector<uint8_t> expected(66 * kBlockAlign, 0);
    std::copy(s64.begin(), s64.end(), expected.begin() + kBlockAlign);
    std::copy(s127.begin(), s127.end(), expected.begin() + 64 * kBlockAlign);
    std::vector<uint8_t> range(expected.size(), 0xff);
    assert(store->read_bytes(1, start, range.data(), range.size()));
    assert(range == expected);
    std::fill(range.begin(), range.end(), 0xff);
    DeferredMockQueue queue(&dev);
    auto r =
        store->raw().read_bytes(queue, 1, start, range.data(), range.size());
    queue.drain();
    assert(r.done() && r.get() && range == expected);

    // Flush + reopen and verify AFTER recovery
    assert(store->flush());
    store.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    assert(reopened->read_bytes(1, 0, got.data(), 4096) && got == s0);
    assert(reopened->read_bytes(1, 4096, got.data(), 4096) && got == zeros);
    assert(
        reopened->read_bytes(1, 64ULL * 4096, got.data(), 4096) && got == s64
    );
    assert(
        reopened->read_bytes(1, 65ULL * 4096, got.data(), 4096) && got == zeros
    );
    assert(
        reopened->read_bytes(1, 127ULL * 4096, got.data(), 4096) && got == s127
    );

    std::cout << "[PASS] test_sub_au_512k_no_corruption\n";
}

void test_exclusive_device_flock() {
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("store.img");
    ::unlink(path.c_str());

    {
        RawDevice dev1(path, 8ULL << 20, /*direct_io=*/true);
        bool threw = false;
        try {
            RawDevice dev2(path, 8ULL << 20, /*direct_io=*/true);
            (void)dev2;
        } catch (const std::system_error& e) {
            threw =
                (e.code().value() == EWOULDBLOCK || e.code().value() == EAGAIN);
        }
        assert(threw);
    }

    // After dev1 is closed, opening the same path succeeds again
    {
        RawDevice dev3(path, 8ULL << 20, /*direct_io=*/true);
        assert(dev3.size() == (8ULL << 20));
    }

    const std::string target = path + ".target";
    const std::string link = path + ".link";
    ::unlink(target.c_str());
    ::unlink(link.c_str());
    int target_fd = ::open(target.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600);
    assert(target_fd >= 0);
    assert(::ftruncate(target_fd, 4096) == 0);
    assert(::close(target_fd) == 0);
    assert(::symlink(target.c_str(), link.c_str()) == 0);
    bool symlink_threw = false;
    try {
        RawDevice dev(link, 8ULL << 20, /*direct_io=*/true);
        (void)dev;
    } catch (const std::runtime_error&) {
        symlink_threw = true;
    }
    assert(symlink_threw);

    const std::string parent_link = path + ".parent";
    assert(::symlink(temp_dir.path().c_str(), parent_link.c_str()) == 0);
    const std::string intermediate =
        parent_link + "/" + target.substr(temp_dir.path().size() + 1);
    bool intermediate_threw = false;
    try {
        RawDevice dev(intermediate, 8ULL << 20, /*direct_io=*/true);
        (void)dev;
    } catch (const std::runtime_error&) {
        intermediate_threw = true;
    }
    assert(intermediate_threw);
    ::unlink(parent_link.c_str());

    struct stat target_stat{};
    assert(::stat(target.c_str(), &target_stat) == 0);
    assert(target_stat.st_size == 4096);
    ::unlink(link.c_str());
    ::unlink(target.c_str());

    ::unlink(path.c_str());
    std::cout << "[PASS] test_exclusive_device_flock\n";
}

void test_obj_meta_preserved_after_create_compacted() {
    // Regression: OBJ_CREATE in segment 0, OBJ_META in segment 1.
    // Compacting segment 0 moves OBJ_CREATE to segment 2 (after OBJ_META).
    // On reopen, replay must still preserve OBJ_META for live objects while
    // never resurrecting deleted objects.
    const uint64_t dev_bytes = 32ULL << 20;
    MemBlockDevice dev(dev_bytes);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64; // 256 KiB segments -> rolls over quickly
    cfg.total_bytes = dev_bytes;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));
    assert(store->create_object(2, 64));
    assert(store->flush());

    // Push enough small meta batches to roll over from segment 0 into segment 1
    auto blk = make_pattern(4096, 1, 900);
    while (store->stats().meta_segments < 2) {
        assert(write_aus(*store, 1, 0, blk.data(), 1));
        assert(store->flush());
    }
    assert(store->stats().meta_segments >= 2);

    // Emit OBJ_META in segment 1+ (NOT segment 0!)
    const std::string meta1 = "live-catalog-meta-v1";
    const std::string meta2 = "doomed-catalog-meta";
    assert(store->set_object_meta(1, meta1.data(), meta1.size()));
    assert(store->set_object_meta(2, meta2.data(), meta2.size()));
    assert(store->flush());

    // Delete object 2 in a subsequent batch (so its OBJ_META stays in segment
    // 1 while OBJ_DELETE is later in the log)
    assert(store->delete_object(2));
    assert(store->flush());

    // Compact segment 0: moves OBJ_CREATE(1) to the head segment (AFTER
    // OBJ_META(1))
    assert(store->compact_meta_log());
    store.reset();

    OpenStatus st = OpenStatus::Ok;
    auto reopened = TestStore::open(&dev, &st);
    assert(reopened != nullptr && st == OpenStatus::Ok);

    std::vector<uint8_t> got_meta;
    assert(reopened->get_object_meta(1, got_meta));
    assert(std::string(got_meta.begin(), got_meta.end()) == meta1);

    std::vector<uint8_t> dead_meta;
    assert(!reopened->get_object_meta(2, dead_meta));
    std::cout << "[PASS] test_obj_meta_preserved_after_create_compacted\n";
}

void test_sub_au_drain_race_and_error_retry_and_quarantine() {
    // Custom device wrapper that can inject a one-shot pread error or pause
    // during pread to deterministically exercise:
    // 1) concurrent full-AU write vs in-progress drain of the last cached AU;
    // 2) transient read error during flush_sub_au_cache() retaining dirty data;
    // 3) low-space quarantine flush during sub-AU drain of same-stripe LBAs.
    struct HookDev : MockBlockDevice {
        MemBlockDevice inner;
        std::atomic<bool> fail_next_pread{false};
        std::atomic<bool> pause_pread{false};
        std::atomic<bool> in_pread{false};
        std::atomic<bool> release_pread{false};

        explicit HookDev(uint64_t bytes) : inner(bytes) {}
        uint64_t size() const override { return inner.size(); }
        bool pread_exact(uint64_t off, void* buf, size_t len) override {
            if (fail_next_pread.exchange(false, std::memory_order_acq_rel)) {
                return false;
            }
            if (pause_pread.exchange(false, std::memory_order_acq_rel)) {
                in_pread.store(true, std::memory_order_release);
                while (!release_pread.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
            }
            return inner.pread_exact(off, buf, len);
        }
        bool pwrite_exact(uint64_t off, const void* buf, size_t len) override {
            return inner.pwrite_exact(off, buf, len);
        }
        bool submit_batch(const std::vector<IoRequest>& reqs) override {
            for (const auto& r : reqs) {
                if (r.op == IoRequest::Op::READ) {
                    if (!pread_exact(r.offset, r.buf, r.length))
                        return false;
                } else {
                    if (!pwrite_exact(r.offset, r.buf, r.length))
                        return false;
                }
            }
            return true;
        }
        bool flush() override { return inner.flush(); }
    };

    constexpr uint32_t kAuSize = 64 * 1024;
    const uint64_t dev_bytes = 64ULL << 20;
    HookDev dev(dev_bytes);
    StoreFormatConfig cfg;
    cfg.au_size = kAuSize;
    cfg.seg_aus = 64; // 4 MiB segments -> 16 segments total
    cfg.total_bytes = dev_bytes;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 2049));

    // Seed LBA 0 on disk so partial sub-AU drain must issue a pread()
    auto base_au = make_pattern(kAuSize, 1, 100);
    assert(store->write_bytes(1, 0, base_au.data(), kAuSize));
    assert(store->flush());

    // --- Part 1: Transient pread error during drain must NOT lose sub-AU write
    auto sub_slice = make_pattern(4096, 1, 200);
    assert(store->write_bytes(1, 0, sub_slice.data(), 4096));
    dev.fail_next_pread.store(true, std::memory_order_release);
    assert(!store->flush()); // Fails on read() inside flush_sub_au_cache()

    // Retry flush -> must still drain sub_slice and persist it!
    assert(store->flush());
    std::vector<uint8_t> got_slice(4096);
    assert(store->read_bytes(1, 0, got_slice.data(), 4096));
    assert(got_slice == sub_slice);

    // --- Part 2: Concurrent full-AU write while draining the ONLY cached AU
    auto stale_slice = make_pattern(4096, 1, 300);
    auto newer_full_au = make_pattern(kAuSize, 1, 400);
    assert(store->write_bytes(1, 0, stale_slice.data(), 4096));

    dev.in_pread.store(false, std::memory_order_release);
    dev.release_pread.store(false, std::memory_order_release);
    dev.pause_pread.store(true, std::memory_order_release);

    std::atomic<bool> drain_done{false};
    std::thread drain_thr([&] {
        assert(store->flush());
        drain_done.store(true, std::memory_order_release);
    });
    bool drain_checkpoint =
        wait_for_first_read_checkpoint(dev.in_pread, drain_done);
    if (!drain_checkpoint) {
        dev.release_pread.store(true, std::memory_order_release);
        drain_thr.join();
        assert(drain_checkpoint);
    }

    // Now drain_thr is mid-RMW on the ONLY cached AU!
    // Launch a full-AU write on LBA 0 while drain_thr is reading the base AU:
    // drain_thr unlocks across the read and rechecks the cache entry, so the
    // full-AU write must complete and never get overwritten by drain_thr's
    // stale merged image!
    std::thread full_thr([&] {
        assert(store->write_bytes(1, 0, newer_full_au.data(), kAuSize));
    });
    full_thr.join();
    dev.release_pread.store(true, std::memory_order_release);
    drain_thr.join();
    assert(store->flush());

    std::vector<uint8_t> got_au(kAuSize);
    assert(store->read_bytes(1, 0, got_au.data(), kAuSize));
    assert(got_au == newer_full_au);

    // --- Part 3: Low-space quarantine flush during sub-AU drain of same-stripe
    // LBAs (0 and 2048) must NOT deadlock!
    assert(store->create_object(2, 1024));
    std::vector<uint8_t> filler(kAuSize, 0x5A);
    for (uint32_t i = 0; i < 511; ++i) {
        assert(write_aus(*store, 1, i, filler.data(), 1));
    }
    assert(write_aus(*store, 1, 2048, filler.data(), 1));
    assert(store->flush());
    uint32_t obj2_written = 0;
    while (obj2_written < 1024) {
        if (!write_aus(*store, 2, obj2_written, filler.data(), 1))
            break;
        obj2_written++;
    }
    assert(obj2_written > 10);
    assert(store->flush());

    // Free 8 AUs via discard + flush, then overwrite 8 AUs on obj 2 without
    // flushing so free_aus_ drops back to reserved while quarantine_ has 8 AUs!
    assert(store->discard(2, obj2_written - 8, 8));
    assert(store->flush());
    for (uint32_t i = 0; i < 8; ++i) {
        assert(write_aus(*store, 2, i, filler.data(), 1));
    }
    assert(store->stats().quarantined_aus >= 8);

    // Stage two sub-AU writes on obj 1 at LBA 0 and LBA 2048 (same rmw_stripe!)
    auto s0 = make_pattern(4096, 1, 501);
    auto s2048 = make_pattern(4096, 1, 502);
    assert(store->write_bytes(1, 0, s0.data(), 4096));
    assert(store->write_bytes(1, 2048ULL * kAuSize, s2048.data(), 4096));

    // An outstanding async read on the same event loop must turn the low-space
    // retry into a transient failure, not a busy loop that blocks its callback.
    DeferredMockQueue read_queue(&dev);
    AlignedBuffer async_buf(kAuSize, kBlockAlign);
    auto r_task = store->raw().read(read_queue, 2, 8, async_buf.ptr, 1);
    uint64_t qf_before = store->stats().quarantine_flushes;
    assert(!store->flush());
    assert(!r_task.done());
    read_queue.drain();
    assert(r_task.done() && r_task.get());

    // With the reader completed, retry must reclaim quarantine and drain both
    // same-stripe overlays without deadlocking.
    assert(store->flush());
    assert(store->stats().quarantine_flushes > qf_before);
    assert(store->read_bytes(1, 0, got_slice.data(), 4096) && got_slice == s0);
    assert(
        store->read_bytes(1, 2048ULL * kAuSize, got_slice.data(), 4096) &&
        got_slice == s2048
    );

    std::cout
        << "[PASS] test_sub_au_drain_race_and_error_retry_and_quarantine\n";
}

void test_async_sub_au_drain_allows_same_loop_write() {
    constexpr uint32_t kAuSize = 64 * 1024;
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = kAuSize;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));
    auto base = make_pattern(kAuSize, 1, 600);
    assert(store->write_bytes(1, 0, base.data(), kAuSize));
    assert(store->flush());

    auto old_slice = make_pattern(4096, 1, 601);
    auto new_slice = make_pattern(4096, 1, 602);
    assert(store->write_bytes(1, 0, old_slice.data(), old_slice.size()));

    DeferredMockQueue queue(&dev);
    auto fl = store->raw().flush(queue);
    assert(!fl.done());
    assert(queue.reads_submitted == 1);

    assert(store->write_bytes(1, 0, new_slice.data(), new_slice.size()));
    queue.drain();
    assert(fl.done() && fl.get());

    std::vector<uint8_t> got(4096);
    assert(store->read_bytes(1, 0, got.data(), got.size()));
    assert(got == new_slice);
    store.reset();
    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    assert(reopened->read_bytes(1, 0, got.data(), got.size()));
    assert(got == new_slice);

    std::cout << "[PASS] test_async_sub_au_drain_allows_same_loop_write\n";
}

void test_non_durable_meta_gap_recovers() {
    class CrashWaveDevice final : public MockBlockDevice {
    public:
        explicit CrashWaveDevice(uint64_t bytes) :
            durable_(bytes, 0),
            visible_(durable_) {}

        uint64_t size() const override { return durable_.size(); }
        bool pread_exact(uint64_t off, void* buf, size_t len) override {
            if (off + len > visible_.size())
                return false;
            std::memcpy(buf, visible_.data() + off, len);
            return true;
        }
        bool pwrite_exact(uint64_t off, const void* buf, size_t len) override {
            if (off + len > visible_.size())
                return false;
            std::memcpy(visible_.data() + off, buf, len);
            const auto* bytes = static_cast<const uint8_t*>(buf);
            pending_.push_back({off, std::vector<uint8_t>(bytes, bytes + len)});
            return true;
        }
        bool submit_batch(const std::vector<IoRequest>& reqs) override {
            for (const auto& req : reqs) {
                bool ok = req.op == IoRequest::Op::READ
                              ? pread_exact(req.offset, req.buf, req.length)
                              : pwrite_exact(req.offset, req.buf, req.length);
                if (!ok)
                    return false;
            }
            return true;
        }
        bool flush() override {
            if (fail_flush)
                return false;
            for (const auto& pw : pending_) {
                std::memcpy(
                    durable_.data() + pw.offset, pw.data.data(), pw.data.size()
                );
            }
            pending_.clear();
            visible_ = durable_;
            return true;
        }
        void crash_with_only_last_pending() {
            assert(!pending_.empty());
            const auto& pw = pending_.back();
            std::memcpy(
                durable_.data() + pw.offset, pw.data.data(), pw.data.size()
            );
            pending_.clear();
            visible_ = durable_;
            fail_flush = false;
        }

        bool fail_flush = false;

    private:
        struct PendingWrite {
            uint64_t offset;
            std::vector<uint8_t> data;
        };
        std::vector<uint8_t> durable_;
        std::vector<uint8_t> visible_;
        std::vector<PendingWrite> pending_;
    };

    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;
    CrashWaveDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));

    auto old_data = make_pattern(4096, 1, 7101);
    auto new_data = make_pattern(4096, 1, 7102);
    const std::string old_meta = "old-catalog";
    const std::string new_meta = "new-catalog";
    assert(write_aus(*store, 1, 0, old_data.data(), 1));
    assert(store->set_object_meta(1, old_meta.data(), old_meta.size()));
    assert(store->flush());

    assert(write_aus(*store, 1, 0, new_data.data(), 1));
    assert(store->set_object_meta(1, new_meta.data(), new_meta.size()));
    dev.fail_flush = true;
    assert(!store->flush());

    // Keep only the later OBJ_META from the failed flush wave. Its preceding
    // normal batch is absent, just as after a reordered power-loss writeback.
    dev.crash_with_only_last_pending();
    store.reset();
    OpenStatus status = OpenStatus::Ok;
    auto reopened = TestStore::open(&dev, &status);
    assert(reopened != nullptr && status == OpenStatus::Ok);

    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == old_data);
    std::vector<uint8_t> got_meta;
    assert(reopened->get_object_meta(1, got_meta));
    assert(std::string(got_meta.begin(), got_meta.end()) == old_meta);
    std::cout << "[PASS] test_non_durable_meta_gap_recovers\n";
}

void test_reformat_after_compaction() {
    MemBlockDevice disk(8192 + 6 * 64 * 4096);
    StoreFormatConfig cfg{4096, 64, disk.size()};
    auto s = TestStore::format(&disk, cfg);
    assert(s && s->create_object(1, 1));
    while (s->stats().meta_segments == 1)
        assert(s->set_object_meta(1, "x", 1) && s->flush());
    assert(s->compact_meta_log());
    s.reset();
    Superblock sb{};
    assert(disk.pread_exact(0, &sb, sizeof(sb)));
    assert(sb.version == kFormatVersion && sb.sb_seqno == 2);
    s = TestStore::open(&disk);
    assert(s && s->list_objects() == std::vector<uint32_t>{1});
    s.reset();
    // A previous compacted superblock has a higher sequence number.
    s = TestStore::format(&disk, cfg);
    assert(s && s->create_object(2, 1) && s->flush());
    s.reset();
    s = TestStore::open(&disk);
    assert(s && s->list_objects() == std::vector<uint32_t>{2});
    std::cout << "[PASS] test_reformat_after_compaction\n";
}

void test_reformat_rejects_stale_journal() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    for (unsigned batches : {1u, 64u}) {
        MemBlockDevice disk(cfg.total_bytes);
        auto populate = [&](uint32_t id) {
            auto s = TestStore::format(&disk, cfg);
            assert(s && s->create_object(id, 1) && s->flush());
            for (unsigned i = 1; i < batches; ++i)
                assert(s->set_object_meta(id, "x", 1) && s->flush());
            assert(s->stats().meta_segments == (batches == 1 ? 1u : 2u));
            return s;
        };
        auto old = populate(1);
        assert(old->create_object(2, 1) && old->flush());
        old.reset();
        // Keep the entire old META chain behind an unformatted header.
        std::vector<uint8_t> header(2 * kBlockAlign);
        assert(
            disk.pwrite_exact(0, header.data(), header.size()) && disk.flush()
        );
        OpenStatus status{};
        assert(
            !TestStore::open(&disk, &status) &&
            status == OpenStatus::Unformatted
        );
        populate(3);
        for (int pass = 0; pass < 2; ++pass) {
            auto s = TestStore::open(&disk);
            assert(s && s->list_objects() == std::vector<uint32_t>{3});
        }
    }
    std::cout << "[PASS] test_reformat_rejects_stale_journal\n";
}

void test_replay_rejects_inconsistent_durability_proof() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store);
    for (unsigned id = 1; id <= 3; ++id) {
        assert(store->create_object(id, 1));
        assert(store->flush());
    }
    store.reset();

    // A valid checksum must not let a later batch retract a proof already
    // used by replay, or claim that its own data was previously flushed.
    constexpr uint64_t offset = 8192 + 2 * kBlockAlign;
    struct {
        MetaBatchHeader hdr;
        MetaRecord record;
    } batch{};
    static_assert(
        sizeof(batch) == sizeof(MetaBatchHeader) + sizeof(MetaRecord)
    );
    assert(dev.pread_exact(offset, &batch, sizeof(batch)));
    assert(batch.hdr.lsn == 3 && batch.hdr.durable_lsn == 2);
    assert(batch.hdr.record_count == 1);
    Superblock sb{};
    assert(dev.pread_exact(kBlockAlign, &sb, sizeof(sb)));
    for (auto proof : {0, 3}) {
        batch.hdr.durable_lsn = proof;
        batch.hdr.header_and_body_hash = 0;
        batch.hdr.header_and_body_hash =
            XXH3_64bits_withSeed(&batch, sizeof(batch), sb.journal_seed);
        assert(dev.pwrite_exact(offset, &batch, sizeof(batch)));
        OpenStatus status = OpenStatus::Ok;
        assert(
            !TestStore::open(&dev, &status) && status == OpenStatus::Corrupt
        );
    }
    std::cout << "[PASS] test_replay_rejects_inconsistent_durability_proof\n";
}

void test_meta_gap_truncates_suffix(bool cross_segment) {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));

    auto old_data = make_pattern(4096, 1, 7151);
    auto new_data = make_pattern(4096, 1, 7152);
    const std::string new_meta = "new-catalog";
    assert(write_aus(*store, 1, 0, old_data.data(), 1));
    assert(store->flush());
    if (cross_segment) {
        // Leave the last PUT in this segment and its OBJ_META in the next.
        for (uint32_t id = 2; id < cfg.seg_aus - 1; ++id) {
            assert(store->create_object(id, 1));
            assert(store->flush());
        }
    }
    assert(write_aus(*store, 1, 0, new_data.data(), 1));
    assert(store->set_object_meta(1, new_meta.data(), new_meta.size()));
    assert(store->flush());
    assert(store->stats().meta_segments == (cross_segment ? 2u : 1u));
    store.reset();

    uint64_t last_put_data_off = 0;
    for (uint32_t pos = 0; pos + kBlockAlign <= cfg.seg_aus * cfg.au_size;) {
        MetaBatchHeader hdr{};
        assert(dev.pread_exact(8192 + pos, &hdr, sizeof(hdr)));
        if (hdr.magic != kMetaBatchMagic)
            break;
        if (hdr.flags == kBatchFlagNormal && hdr.record_count > 0) {
            std::vector<MetaRecord> recs(hdr.record_count);
            assert(dev.pread_exact(
                8192 + pos + sizeof(hdr), recs.data(),
                hdr.record_count * sizeof(MetaRecord)
            ));
            for (const auto& rec : recs) {
                if (static_cast<MetaOp>(rec.op) == MetaOp::PUT &&
                    rec.obj_id == 1) {
                    last_put_data_off =
                        8192 + static_cast<uint64_t>(rec.pba_au) * cfg.au_size;
                }
            }
        }
        pos += hdr.total_bytes;
    }
    assert(last_put_data_off != 0);
    uint8_t byte = 0;
    assert(dev.pread_exact(last_put_data_off, &byte, 1));
    byte ^= 0xFF;
    assert(dev.pwrite_exact(last_put_data_off, &byte, 1));

    OpenStatus status = OpenStatus::Ok;
    auto reopened = TestStore::open(&dev, &status);
    assert(reopened != nullptr && status == OpenStatus::Ok);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == old_data);
    std::vector<uint8_t> got_meta;
    assert(reopened->get_object_meta(1, got_meta));
    assert(got_meta.empty());
    reopened.reset();
    auto reopened_twice = TestStore::open(&dev, &status);
    assert(reopened_twice != nullptr && status == OpenStatus::Ok);
    assert(reopened_twice->read(1, 0, got.data(), 1) && got == old_data);
    got_meta.clear();
    assert(reopened_twice->get_object_meta(1, got_meta));
    assert(got_meta.empty());
    std::cout << "[PASS] test_meta_gap_truncates_suffix cross_segment="
              << cross_segment << "\n";
}

void test_replay_delete_matches_live_commit() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(77, 8));
    assert(store->flush());

    auto data = make_pattern(4096, 1, 7201);
    assert(store->prepare(9001, 77, 0, data.data(), 1));
    assert(store->delete_object(77));
    assert(store->commit(9001));
    assert(store->flush());
    store.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    const auto ids = reopened->list_objects();
    assert(std::find(ids.begin(), ids.end(), 77) == ids.end());
    assert(reopened->list_pending_txs().empty());

    assert(reopened->create_object(77, 8));
    assert(reopened->flush());
    auto recreated_data = make_pattern(4096, 1, 7202);
    assert(reopened->prepare(9002, 77, 0, recreated_data.data(), 1));
    assert(reopened->delete_object(77));
    assert(reopened->create_object(77, 8));
    assert(reopened->commit(9002));
    assert(reopened->flush());
    reopened.reset();

    auto recreated = TestStore::open(&dev);
    assert(recreated != nullptr);
    std::vector<uint8_t> got(4096, 0xFF);
    assert(recreated->read(77, 0, got.data(), 1));
    assert(got == std::vector<uint8_t>(4096, 0));
    assert(recreated->list_pending_txs().empty());
    std::cout << "[PASS] test_replay_delete_matches_live_commit\n";
}

void test_oversized_device_rejected() {
    class OversizedDevice final : public MockBlockDevice {
    public:
        uint64_t size() const override { return 17ULL << 40; }
        bool pread_exact(uint64_t, void*, size_t) override {
            assert(false);
            return false;
        }
        bool pwrite_exact(uint64_t, const void*, size_t) override {
            assert(false);
            return false;
        }
        bool submit_batch(const std::vector<IoRequest>&) override {
            assert(false);
            return false;
        }
        bool flush() override {
            assert(false);
            return false;
        }
    } dev;

    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 1024;
    cfg.total_bytes = dev.size();
    assert(TestStore::format(&dev, cfg) == nullptr);
    std::cout << "[PASS] test_oversized_device_rejected\n";
}

void test_large_metadata_batches_split() {
    for (bool async : {false, true}) {
        MemBlockDevice dev(32ULL << 20);
        StoreFormatConfig cfg;
        cfg.au_size = 4096;
        cfg.seg_aus = 64;
        cfg.total_bytes = 32ULL << 20;
        auto store = TestStore::format(&dev, cfg);
        assert(store != nullptr);

        constexpr uint32_t object_count = 7000;
        for (uint32_t id = 1; id <= object_count; ++id) {
            assert(store->create_object(id, 1));
        }
        if (async) {
            DeferredMockQueue queue(&dev);
            auto fl = store->raw().flush(queue);
            queue.drain();
            assert(fl.done() && fl.get());
        } else {
            assert(store->flush());
        }
        store.reset();

        auto reopened = TestStore::open(&dev);
        assert(reopened != nullptr);
        assert(reopened->list_objects().size() == object_count);
    }
    std::cout << "[PASS] test_large_metadata_batches_split\n";
}

void test_compaction_rejects_corrupt_segment() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = 16ULL << 20;
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 64));
    assert(store->flush());

    auto latest = make_pattern(4096, 1, 7301);
    while (store->stats().meta_segments < 2) {
        latest = make_pattern(4096, 1, 7301 + store->stats().meta_batches);
        assert(write_aus(*store, 1, 0, latest.data(), 1));
        assert(store->flush());
    }

    const uint64_t corrupt_off = 8192 + 60;
    uint8_t original = 0;
    assert(dev.pread_exact(corrupt_off, &original, 1));
    const uint8_t corrupt = original ^ 0xFF;
    assert(dev.pwrite_exact(corrupt_off, &corrupt, 1));
    const uint64_t compactions = store->stats().meta_compactions;
    assert(!store->compact_meta_log());
    assert(store->stats().meta_compactions == compactions);
    assert(dev.pwrite_exact(corrupt_off, &original, 1));

    assert(store->compact_meta_log());
    store.reset();
    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == latest);
    std::cout << "[PASS] test_compaction_rejects_corrupt_segment\n";
}

void test_interrupted_compaction_after_last_snapshot_delete() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    auto value = make_pattern(4096, 1, 21);
    assert(store && store->create_object(1, 1));
    assert(write_aus(*store, 1, 0, value.data(), 1));
    uint64_t first, second;
    assert(store->create_snapshot(1, first));
    assert(store->delete_snapshot(1, first));
    assert(store->create_snapshot(1, second));
    assert(store->discard(1, 0, 1) && store->flush());
    while (store->stats().meta_segments == 1)
        assert(store->set_object_meta(1, "x", 1) && store->flush());

    // Lose the superblock update. Replay sees both the original PUT
    // and a COMPACT_HIST with a collapsed birth generation.
    std::unique_ptr<FaultInjectDevice> crash;
    dev.before_flush = [&] { crash = dev.simulate_clean_power_loss(); };
    assert(store->compact_meta_log() && crash);
    store = TestStore::open(crash.get());
    std::vector<uint8_t> got(4096);
    assert(store && store->read(1, 0, got.data(), 1, second) && got == value);
    (void)store->stats();
    assert(store->delete_snapshot(1, second));
    assert(store->stats().quarantined_aus == 1);
    std::cout
        << "[PASS] test_interrupted_compaction_after_last_snapshot_delete\n";
}

void test_compacted_prepare_preserves_later_snapshot() {
    for (bool overwrite : {false, true}) {
        StoreFormatConfig cfg{4096, 64, 2ULL << 20};
        MemBlockDevice dev(cfg.total_bytes);
        auto store = TestStore::format(&dev, cfg);
        auto prepared = make_pattern(4096, 1, 23);
        auto old = make_pattern(4096, 1, 24);
        assert(store && store->create_object(1, 1));
        assert(store->prepare(7, 1, 0, prepared.data(), 1) && store->flush());
        while (store->stats().meta_segments == 1)
            assert(store->set_object_meta(1, "x", 1) && store->flush());

        // Only PREPARE rotates out. The surviving COMMIT no longer knows
        // which mapping it displaced in the second segment.
        uint64_t snap;
        assert(write_aus(*store, 1, 0, old.data(), 1));
        assert(store->create_snapshot(1, snap));
        assert(store->commit(7) && store->flush());
        uint64_t after = kGenInfinity;
        if (overwrite) {
            assert(store->create_snapshot(1, after));
            assert(write_aus(*store, 1, 0, old.data(), 1) && store->flush());
        }
        assert(store->compact_meta_log());
        store.reset();
        store = TestStore::open(&dev);
        std::vector<uint8_t> got(4096);
        assert(store && store->read(1, 0, got.data(), 1, snap) && got == old);
        assert(store->read(1, 0, got.data(), 1, after) && got == prepared);
        (void)store->stats();
    }
    std::cout << "[PASS] test_compacted_prepare_preserves_later_snapshot\n";
}

void test_interrupted_compaction_pending_commit() {
    // Two META segments, two reserved segments and one DATA segment.
    StoreFormatConfig cfg{4096, 64, 8192 + 5 * 64 * 4096};
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    auto value = make_pattern(4096, 1, 21);
    assert(store && store->create_object(1, 64));
    assert(store->prepare(7, 1, 0, value.data(), 1) && store->flush());
    while (store->stats().meta_segments == 1) {
        assert(store->set_object_meta(1, "x", 1) && store->flush());
    }
    // The last flush publishes the new superblock. Lose it, preserving
    // both the original PREPARE and its durable compaction copy.
    std::unique_ptr<FaultInjectDevice> crash;
    dev.before_flush = [&] { crash = dev.simulate_clean_power_loss(); };
    assert(store->compact_meta_log() && crash);
    store = TestStore::open(crash.get());
    assert(store && store->commit(7) && store->flush());

    // Fill the remaining space. Recycling the committed PBA would allow
    // the final write to overwrite LBA 0.
    auto other = make_pattern(4096, 62, 22);
    assert(write_aus(*store, 1, 1, other.data(), 62) && store->flush());
    assert(write_aus(*store, 1, 63, other.data(), 1) && store->flush());
    std::vector<uint8_t> got(4096);
    assert(store->read(1, 0, got.data(), 1) && got == value);
    store.reset();
    store = TestStore::open(crash.get());
    assert(store && store->read(1, 0, got.data(), 1) && got == value);
    assert(store->stats().quarantined_aus == 0);
    std::cout << "[PASS] test_interrupted_compaction_pending_commit\n";
}

void test_compaction_reused_transaction_id() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 2));
    auto first = make_pattern(4096, 1, 51);
    auto second = make_pattern(4096, 1, 52);
    assert(store->prepare(7, 1, 0, first.data(), 1));
    assert(store->commit(7) && store->flush());
    while (store->stats().meta_segments == 1) {
        assert(store->set_object_meta(1, "x", 1) && store->flush());
    }
    assert(store->prepare(7, 1, 1, second.data(), 1) && store->flush());
    assert(store->compact_meta_log());
    store.reset();
    store = TestStore::open(&dev);
    std::vector<uint8_t> got(4096);
    assert(store && store->read(1, 0, got.data(), 1) && got == first);
    assert(store->commit(7) && store->flush());
    store.reset();
    store = TestStore::open(&dev);
    assert(store && store->read(1, 0, got.data(), 1) && got == first);
    assert(store->read(1, 1, got.data(), 1) && got == second);
    std::cout << "[PASS] test_compaction_reused_transaction_id\n";
}

void test_compaction_preserves_split_pending_transaction() {
    MemBlockDevice dev(8ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 64;
    cfg.total_bytes = 8ULL << 20;
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 32));
    assert(store->flush());

    constexpr uint64_t tx_id = 7400;
    auto first = make_pattern(4096, 1, 7401);
    auto second = make_pattern(4096, 1, 7402);
    assert(store->prepare(tx_id, 1, 0, first.data(), 1));
    assert(store->flush());
    while (store->stats().meta_segments < 2) {
        auto filler = make_pattern(4096, 1, 7500 + store->stats().meta_batches);
        assert(write_aus(*store, 1, 2, filler.data(), 1));
        assert(store->flush());
    }
    assert(store->prepare(tx_id, 1, 1, second.data(), 1));
    // The later write to LBA 0 must win even when the first PREPARE
    // moves to the end of the journal.
    auto last = make_pattern(4096, 1, 7403);
    assert(store->prepare(tx_id, 1, 0, last.data(), 1));
    assert(store->flush());
    assert(store->compact_meta_log());
    store.reset();

    auto recovered = TestStore::open(&dev);
    assert(recovered != nullptr);
    const auto txs = recovered->list_pending_txs();
    assert(txs.size() == 1 && txs.front() == tx_id);
    assert(recovered->commit(tx_id));
    assert(recovered->flush());
    recovered.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == last);
    assert(reopened->read(1, 1, got.data(), 1) && got == second);
    std::cout << "[PASS] test_compaction_preserves_split_pending_transaction\n";
}

void test_sub_au_rejects_invalid_ranges() {
    MemBlockDevice dev(64ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 64 * 1024;
    cfg.seg_aus = 64;
    cfg.total_bytes = 64ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    auto data = make_pattern(4096, 1, 1201);

    assert(!store->write_bytes(99, 0, data.data(), data.size()));
    assert(store->create_object(1, 2));
    assert(
        !store->write_bytes(1, 2ULL * cfg.au_size, data.data(), data.size())
    );
    assert(!store->write_bytes(1, UINT64_MAX - 4095, data.data(), data.size()));
    assert(store->write_bytes(1, 0, data.data(), data.size()));
    assert(store->flush());
    std::vector<uint8_t> got(4096);
    assert(!store->read_bytes(1, 2ULL * cfg.au_size, got.data(), got.size()));
    assert(!store->read_bytes(
        1, (1ULL << 32) * cfg.au_size, got.data(), got.size()
    ));
    uint64_t snap_gen = 0;
    assert(store->create_snapshot(1, snap_gen));
    assert(!store->delete_snapshot(1, 0x10000));
    assert(store->list_snapshots(1) == std::vector<uint64_t>{snap_gen});
    assert(store->delete_snapshot(1, snap_gen));

    std::cout << "[PASS] test_sub_au_rejects_invalid_ranges\n";
}

void test_async_sub_au_flush_uses_queue() {
    MemBlockDevice dev(64ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 64 * 1024;
    cfg.seg_aus = 64;
    cfg.total_bytes = 64ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 4));
    auto base = make_pattern(cfg.au_size, 1, 1301);
    assert(store->write_bytes(1, 0, base.data(), base.size()));
    assert(store->flush());

    auto slice = make_pattern(4096, 1, 1302);
    assert(store->write_bytes(1, 8192, slice.data(), slice.size()));
    DeferredMockQueue queue(&dev);
    auto fl = store->raw().flush(queue);
    assert(!fl.done());
    assert(queue.reads_submitted == 1);
    queue.drain();
    assert(fl.done() && fl.get());
    store.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> got(4096);
    assert(reopened->read_bytes(1, 8192, got.data(), got.size()));
    assert(got == slice);

    std::cout << "[PASS] test_async_sub_au_flush_uses_queue\n";
}

void test_async_flush_cross_loop_does_not_block() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 8));
    assert(store->flush());

    auto first = make_pattern(4096, 1, 1401);
    auto second = make_pattern(4096, 1, 1402);
    assert(write_aus(*store, 1, 0, first.data(), 1));
    DeferredMockQueue first_queue(&dev);
    auto f1 = store->raw().flush(first_queue);

    assert(write_aus(*store, 1, 1, second.data(), 1));
    std::atomic<bool> second_returned{false};
    std::atomic<bool> poll_second{false};
    std::atomic<bool> second_done{false};
    std::thread waiter([&] {
        DeferredMockQueue second_queue(&dev);
        auto f2 = store->raw().flush(second_queue);
        second_returned.store(true, std::memory_order_release);
        while (!poll_second.load(std::memory_order_acquire))
            std::this_thread::yield();
        while (!f2.done())
            second_queue.wait_timeout(1);
        assert(f2.get());
        second_done.store(true, std::memory_order_release);
    });
    auto return_deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (!second_returned.load(std::memory_order_acquire) &&
           std::chrono::steady_clock::now() < return_deadline) {
        std::this_thread::yield();
    }
    bool returned_before_poll = second_returned.load(std::memory_order_acquire);

    first_queue.drain();
    assert(f1.done() && f1.get());
    poll_second.store(true, std::memory_order_release);
    waiter.join();
    assert(returned_before_poll);
    assert(second_done.load(std::memory_order_acquire));
    store.reset();

    auto reopened = TestStore::open(&dev);
    assert(reopened != nullptr);
    std::vector<uint8_t> got(4096);
    assert(reopened->read(1, 0, got.data(), 1) && got == first);
    assert(reopened->read(1, 1, got.data(), 1) && got == second);

    std::cout << "[PASS] test_async_flush_cross_loop_does_not_block\n";
}

void test_async_byte_write_cross_loop_resume() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = dev.size();

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 2048));
    auto block = make_pattern(4096, 1, 1450);
    assert(write_aus(*store, 1, 0, block.data(), 1));
    DeferredMockQueue first_queue(&dev);
    auto f1 = store->raw().flush(first_queue);
    for (uint32_t i = 1; i <= 1024; ++i)
        assert(write_aus(*store, 1, i, block.data(), 1));

    std::atomic<bool> submitted{false};
    std::atomic<bool> poll_second{false};
    std::atomic<bool> done{false};
    std::thread::id worker_id;
    std::thread::id callback_id;
    std::thread worker([&] {
        DeferredMockQueue second_queue(&dev);
        worker_id = std::this_thread::get_id();
        auto w = spawn_then(
            store->raw().write_bytes(
                second_queue, 1, 1025ULL * 4096, block.data(), 4096
            ),
            [&](WriteResult ok) {
                assert(ok);
                callback_id = std::this_thread::get_id();
                done.store(true, std::memory_order_release);
            }
        );
        submitted.store(true, std::memory_order_release);
        while (!poll_second.load(std::memory_order_acquire))
            std::this_thread::yield();
        while (!w.done())
            second_queue.wait_timeout(1);
    });
    while (!submitted.load(std::memory_order_acquire))
        std::this_thread::yield();
    assert(!done.load(std::memory_order_acquire));
    first_queue.drain();
    assert(f1.done() && f1.get());
    assert(!done.load(std::memory_order_acquire));
    poll_second.store(true, std::memory_order_release);
    worker.join();
    assert(done.load(std::memory_order_acquire));
    assert(callback_id == worker_id);

    std::cout << "[PASS] test_async_byte_write_cross_loop_resume\n";
}

void test_meta_batch_overflow_rejected() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = 16ULL << 20;

    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 8));
    auto data = make_pattern(4096, 1, 1501);
    assert(write_aus(*store, 1, 0, data.data(), 1));
    assert(store->flush());
    assert(write_aus(*store, 1, 1, data.data(), 1));
    assert(store->flush());

    const uint64_t second_batch = 8192 + kBlockAlign;
    const uint32_t bad_count = UINT32_MAX;
    const uint32_t bad_bytes = 0xFFFFF000u;
    store.reset();
    MemBlockDevice pristine = dev;
    auto expect_rejected = [&] {
        OpenStatus status = OpenStatus::Ok;
        auto reopened = TestStore::open(&dev, &status);
        assert(reopened != nullptr);
        assert(status == OpenStatus::Ok);
        std::vector<uint8_t> got(4096);
        std::vector<uint8_t> zeros(4096, 0);
        assert(reopened->read(1, 0, got.data(), 1) && got == data);
        assert(reopened->read(1, 1, got.data(), 1) && got == zeros);
    };

    // Make the malformed length the only reason to reject the batch.
    struct {
        MetaBatchHeader hdr;
        MetaRecord record;
    } batch{};
    static_assert(
        sizeof(batch) == sizeof(MetaBatchHeader) + sizeof(MetaRecord)
    );
    Superblock sb{};
    assert(dev.pread_exact(kBlockAlign, &sb, sizeof(sb)));
    assert(dev.pread_exact(second_batch, &batch, sizeof(batch)));
    assert(batch.hdr.record_count == 1);
    batch.hdr.total_bytes = bad_bytes;
    batch.hdr.header_and_body_hash = 0;
    batch.hdr.header_and_body_hash =
        XXH3_64bits_withSeed(&batch, sizeof(batch), sb.journal_seed);
    assert(dev.pwrite_exact(second_batch, &batch, sizeof(batch)));
    expect_rejected();

    dev = pristine;
    assert(dev.pwrite_exact(
        second_batch + offsetof(MetaBatchHeader, record_count), &bad_count,
        sizeof(bad_count)
    ));
    expect_rejected();

    std::cout << "[PASS] test_meta_batch_overflow_rejected\n";
}

void test_unaligned_write_rmw_is_serialized() {
    for (uint32_t au_size : {4096u, 65536u}) {
        FailInjectMemDevice dev(32ULL << 20);
        StoreFormatConfig cfg;
        cfg.au_size = au_size;
        cfg.seg_aus = 64;
        cfg.total_bytes = dev.size();
        auto store = TestStore::format(&dev, cfg);
        assert(store != nullptr);
        assert(store->create_object(1, 1));
        auto base = make_pattern(au_size, 1, 1599);
        assert(write_aus(*store, 1, 0, base.data(), 1));
        assert(store->flush());

        dev.pause_next_pread.store(true, std::memory_order_release);
        uint8_t first = 0xA1;
        uint8_t second = 0xB2;
        std::atomic<bool> first_done{false};
        std::thread first_writer([&] {
            assert(store->write_bytes(1, 1, &first, 1));
            first_done.store(true, std::memory_order_release);
        });
        bool first_checkpoint =
            wait_for_first_read_checkpoint(dev.in_pread, first_done);
        if (!first_checkpoint) {
            dev.release_pread.store(true, std::memory_order_release);
            first_writer.join();
            assert(first_checkpoint);
        }
        // Optimistic RMW: second_writer completes while first_writer is paused
        // in pread; first_writer must detect the rmw_gen_ conflict and retry so
        // neither byte is lost.
        std::thread second_writer([&] {
            assert(store->write_bytes(1, 2, &second, 1));
        });
        second_writer.join();
        dev.release_pread.store(true, std::memory_order_release);
        first_writer.join();

        std::vector<uint8_t> got(au_size, 0);
        assert(store->read_bytes(1, 0, got.data(), got.size()));
        assert(got[1] == first && got[2] == second);
        assert(store->flush());

        auto aligned = make_pattern(au_size, 1, 1600);
        dev.release_pread.store(false, std::memory_order_release);
        dev.pause_next_pread.store(true, std::memory_order_release);
        std::atomic<bool> rmw_done{false};
        std::thread rmw_writer([&] {
            assert(store->write_bytes(1, 1, &first, 1));
            rmw_done.store(true, std::memory_order_release);
        });
        bool rmw_checkpoint =
            wait_for_first_read_checkpoint(dev.in_pread, rmw_done);
        if (!rmw_checkpoint) {
            dev.release_pread.store(true, std::memory_order_release);
            rmw_writer.join();
            assert(rmw_checkpoint);
        }
        std::thread aligned_writer([&] {
            assert(store->write_bytes(1, 0, aligned.data(), aligned.size()));
        });
        aligned_writer.join();
        dev.release_pread.store(true, std::memory_order_release);
        rmw_writer.join();
        assert(store->read_bytes(1, 0, got.data(), got.size()));
        auto expected = aligned;
        expected[1] = first;
        assert(got == expected);
        assert(store->flush());
    }
    std::cout << "[PASS] test_unaligned_write_rmw_is_serialized\n";
}

void test_async_byte_io_and_submit_without_fsync() {
    MemBlockDevice dev(64ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 65536;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto store = TestStore::format(&dev, cfg);
    assert(store != nullptr);
    assert(store->create_object(1, 4));

    auto base = make_pattern(cfg.au_size, 1, 1601);
    auto slice = make_pattern(4096, 1, 1602);
    assert(store->write_bytes(1, 0, base.data(), base.size()));
    assert(store->flush());
    uint64_t snap_gen = 0;
    assert(store->create_snapshot(1, snap_gen));
    assert(store->flush());
    DeferredMockQueue queue(&dev);
    {
        auto w = store->raw().write_bytes(queue, 1, 8192, slice.data(), 4096);
        assert(w.done() && w.get());
    }

    std::vector<uint8_t> got(16384, 0);
    auto r = store->raw().read_bytes(queue, 1, 0, got.data(), got.size());
    assert(!r.done());
    // Drain the acknowledged slice while the old disk read is in flight.
    assert(store->flush());
    queue.drain();
    assert(r.done() && r.get());
    assert(queue.reads_submitted == 1);
    assert(std::memcmp(got.data(), base.data(), 8192) == 0);
    assert(std::memcmp(got.data() + 8192, slice.data(), 4096) == 0);
    assert(std::memcmp(got.data() + 12288, base.data() + 12288, 4096) == 0);

    std::vector<uint8_t> snapshot_got(16384, 0);
    auto sr = store->raw().read_bytes(
        queue, 1, 0, snapshot_got.data(), snapshot_got.size(), snap_gen
    );
    assert(!sr.done());
    queue.drain();
    assert(sr.done() && sr.get());
    assert(
        std::memcmp(snapshot_got.data(), base.data(), snapshot_got.size()) == 0
    );

    MemBlockDevice small_dev(32ULL << 20);
    StoreFormatConfig small_cfg;
    small_cfg.total_bytes = small_dev.size();
    small_cfg.seg_aus = 128;
    auto small_store = TestStore::format(&small_dev, small_cfg);
    assert(small_store != nullptr);
    assert(small_store->create_object(1, 4096));
    DeferredMockQueue write_queue(&small_dev);
    auto block = make_pattern(4096, 1, 1603);
    for (uint32_t i = 0; i <= 1024; ++i) {
        auto w = small_store->raw().write_bytes(
            write_queue, 1, static_cast<uint64_t>(i) * 4096, block.data(), 4096
        );
        if (i == 1024) {
            assert(!w.done());
        }
        write_queue.drain();
        assert(w.done() && w.get());
    }
    assert(write_queue.fsyncs_submitted == 0);

    rawstd::Task<bool> fl;
    for (uint32_t i = 1025; i <= 2048; ++i) {
        auto w = small_store->raw().write_bytes(
            write_queue, 1, static_cast<uint64_t>(i) * 4096, block.data(), 4096
        );
        if (i == 2048) {
            assert(!w.done());
            fl = small_store->raw().flush(write_queue);
        }
        write_queue.drain();
        assert(w.done() && w.get());
    }
    assert(fl.done() && fl.get());
    assert(write_queue.fsyncs_submitted == 1);

    MemBlockDevice large_dev(192ULL << 20);
    StoreFormatConfig large_cfg;
    large_cfg.au_size = 65536;
    large_cfg.seg_aus = 64;
    large_cfg.total_bytes = large_dev.size();
    auto large_store = TestStore::format(&large_dev, large_cfg);
    assert(large_store != nullptr);
    assert(large_store->create_object(1, 1032));
    std::vector<uint8_t> large_write(1030ULL * 65536, 0x5C);
    DeferredMockQueue large_queue(&large_dev);
    large_queue.drain_all = false;
    auto lw = large_store->raw().write_bytes(
        large_queue, 1, 4096, large_write.data(), large_write.size()
    );
    wait_for_async(
        [&] { return lw.done(); }, [&] { assert(large_queue.drain() > 0); }
    );
    assert(lw.get());
    std::vector<uint8_t> large_got(large_write.size());
    assert(
        large_store->read_bytes(1, 4096, large_got.data(), large_got.size())
    );
    assert(large_got == large_write);
    assert(large_store->flush());
    large_store.reset();
    large_store = TestStore::open(&large_dev);
    std::fill(large_got.begin(), large_got.end(), 0);
    assert(
        large_store &&
        large_store->read_bytes(1, 4096, large_got.data(), large_got.size())
    );
    assert(large_got == large_write);
    std::cout << "[PASS] test_async_byte_io_and_submit_without_fsync\n";
}

void test_recovery_gap() {
    StoreFormatConfig cfg{4096, 64, 2ULL << 20};
    for (unsigned count : {0u, 3u, 4u, cfg.seg_aus - 1}) {
        for (bool resume : {false, true}) {
            FaultInjectDevice dev(cfg.total_bytes);
            auto store = TestStore::format(&dev, cfg);
            assert(store);
            const bool rollover = count == cfg.seg_aus - 1;
            for (unsigned id = 1; id <= count; ++id)
                assert(store->create_object(id, 1) && store->flush());
            // Exercise a gap immediately after a complete recovery barrier.
            if (count == 4) {
                store.reset();
                store = TestStore::open(&dev);
                assert(store);
            }

            // Lose the first sector (CREATE, LINK or OBJ_META). Later
            // valid batches must stay invisible as the journal grows.
            std::unique_ptr<FaultInjectDevice> crash;
            dev.before_flush = [&] {
                assert(
                    dev.pending_sector_count() == (rollover || !count ? 4u : 3u)
                );
                crash = dev.simulate_power_loss([](size_t sector) {
                    return sector != 0;
                });
            };
            if (!count)
                for (unsigned id = 1; id <= 3; ++id)
                    assert(store->create_object(id, 1));
            for (unsigned id = 1; id <= 3; ++id)
                assert(store->set_object_meta(id, "x", 1));
            assert(store->flush() && crash);
            auto rec = TestStore::open(crash.get());
            assert(rec);
            if (!count) {
                assert(rec->list_objects().empty());
                for (unsigned id = 1; id <= 3; ++id)
                    assert(rec->create_object(id, 1));
                assert(rec->flush());
            }
            if (resume)
                assert(rec->create_object(100, 1) && rec->flush());
            rec.reset();
            rec = TestStore::open(crash.get());
            assert(rec);
            std::vector<uint8_t> blob;
            if (resume)
                assert(rec->get_object_meta(100, blob) && blob.empty());
            for (unsigned id = 1; id <= 3; ++id)
                assert(rec->get_object_meta(id, blob) && blob.empty());
        }
    }
    std::cout << "[PASS] test_recovery_gap\n";
}

void test_recovery_barrier_rollover() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store);
    // Leave room for one normal batch and the link to the next segment.
    for (unsigned id = 1; id <= 62; ++id) {
        assert(store->create_object(id, 1));
        assert(store->flush());
    }
    // The PUT is absent from the final map but still needed to verify the
    // last batch if a crash interrupts publication of the recovery barrier.
    auto data = make_pattern(4096, 1, 73);
    assert(write_aus(*store, 1, 0, data.data(), 1));
    assert(store->discard(1, 0, 1));
    assert(store->flush());
    assert(store->stats().meta_segments == 1);
    store.reset();

    MetaRecord put{};
    assert(dev.pread_exact(
        8192 + 62 * 4096 + sizeof(MetaBatchHeader), &put, sizeof(put)
    ));
    assert(static_cast<MetaOp>(put.op) == MetaOp::PUT);
    auto offset = 8192 + uint64_t(put.pba_au) * cfg.au_size;
    auto reopened = TestStore::open(&dev);
    assert(reopened && reopened->stats().meta_segments == 2);
    std::vector<uint8_t> got(4096);
    assert(dev.pread_exact(offset, got.data(), got.size()) && got == data);
    assert(reopened->stats().live_aus == 2 * cfg.seg_aus);
    reopened.reset();
    reopened = TestStore::open(&dev);
    assert(reopened && reopened->read(1, 0, got.data(), 1));
    assert(got == std::vector<uint8_t>(4096, 0));
    std::cout << "[PASS] test_recovery_barrier_rollover\n";
}

void test_recovery_barrier_retry() {
    // open() flushes recovered data, submits the proof, then flushes it.
    for (unsigned fail_at : {1u, 2u, 3u}) {
        StoreFormatConfig cfg{4096, 64, 16ULL << 20};
        FailInjectMemDevice dev(cfg.total_bytes);
        auto store = TestStore::format(&dev, cfg);
        assert(store && store->create_object(1, 8));
        auto data = make_pattern(4096, 1, 71);
        assert(write_aus(*store, 1, 0, data.data(), 1) && store->flush());
        store.reset();
        dev.fail_next_submit = fail_at == 2;
        dev.fail_flush_number = fail_at == 1 ? 1 : fail_at == 3 ? 2 : 0;
        OpenStatus status = OpenStatus::Ok;
        assert(
            !TestStore::open(&dev, &status) && status == OpenStatus::IoError
        );
        assert(!dev.fail_next_submit && !dev.fail_flush_number);
        for (int i = 0; i < 2; ++i) {
            auto recovered = TestStore::open(&dev, &status);
            assert(recovered && status == OpenStatus::Ok);
            std::vector<uint8_t> got(4096);
            assert(recovered->read(1, 0, got.data(), 1) && got == data);
        }
    }
    std::cout << "[PASS] test_recovery_barrier_retry\n";
}

void test_async_write_retry_priority() {
    // Use 16 AUs (64 KiB), below the 128 KiB direct-write threshold, so
    // writes exercise staging buffer contention and StagingReservation.
    constexpr uint32_t kWriteAus = 16;
    constexpr uint32_t kFillAus = 1024 - kWriteAus;
    auto fill_staged = [&](TestStore& st, uint32_t obj_id, uint32_t lba,
                           const uint8_t* ptr, uint32_t aus) {
        uint32_t pos = 0;
        while (pos < aus) {
            uint32_t chunk = std::min<uint32_t>(kWriteAus, aus - pos);
            if (!write_aus(st, obj_id, lba + pos, ptr + pos * 4096ULL, chunk))
                return false;
            pos += chunk;
        }
        return true;
    };
    for (bool expire : {false, true}) {
        StoreFormatConfig cfg{4096, 256, 64ULL << 20};
        MemBlockDevice dev(cfg.total_bytes);
        auto store = TestStore::format(&dev, cfg);
        assert(store && store->create_object(1, 3072));
        auto data = make_pattern(4096, 1024, 17);
        auto older = make_pattern(4096, kWriteAus, 91);
        assert(fill_staged(*store, 1, 0, data.data(), 1024));

        DeferredMockQueue first(&dev), next(&dev), leader(&dev);
        first.drain_all = false;
        rawstd::Task<bool> f_leader;
        if (expire) {
            // Let a separate queue own the flush lane while w_first wakes and
            // reserves slots, so we can complete f_leader and cycle buffers
            // before w_first resumes from its Wake.
            f_leader = store->raw().flush(leader);
            assert(fill_staged(*store, 1, 0, data.data(), 1024));
        }
        auto w_first = store->raw().write_bytes(
            first, 1, 1024ULL * 4096, older.data(), older.size()
        );
        rawstd::Task<WriteResult> w_next;
        if (!expire) {
            // Race a fresh writer against every retry before dispatching the
            // older writer's completion. The older writer must eventually win.
            for (int wave = 0; wave < 16; ++wave) {
                assert(!w_first.done());
                assert(fill_staged(*store, 1, 1280, data.data(), kFillAus));
                w_next = store->raw().write_bytes(
                    next, 1, 2048ULL * 4096, data.data(), kWriteAus * 4096
                );
                if (!w_next.done())
                    break;
                assert(w_next.get());
                bool switched = false;
                first.on_first_pwrite = [&] { switched = true; };
                while (!switched)
                    assert(first.drain() > 0);
            }
            assert(!w_next.done());
            first.drain_all = true;
            first.drain();
            assert(w_first.done() && w_first.get() && !w_next.done());
            next.drain();
            assert(w_next.done() && w_next.get() && store->flush());
        } else {
            // Drive 8 misses while leader owns the flush lane so w_first
            // acquires a reservation on the next generation and suspends on
            // f_leader's Wake.
            for (int wave = 0; wave < 8; ++wave) {
                assert(!w_first.done());
                leader.drain();
                assert(f_leader.done() && f_leader.get());
                f_leader = store->raw().flush(leader);
                assert(fill_staged(*store, 1, 0, data.data(), 1024));
                assert(first.drain() > 0);
            }
            // Complete f_leader without waking w_first, then cycle through both
            // buffers so w_first's reservation expires before it resumes.
            leader.drain();
            assert(f_leader.done() && f_leader.get() && !w_first.done());
            assert(store->flush());
            assert(fill_staged(*store, 1, 0, data.data(), 1024));
            assert(store->flush());
            assert(fill_staged(*store, 1, 0, data.data(), kWriteAus));
            w_next = store->raw().write_bytes(
                next, 1, 2048ULL * 4096, data.data(), kWriteAus * 4096
            );
            next.drain();
            assert(w_next.done() && w_next.get());
            first.drain_all = true;
            first.drain();
            assert(w_first.done() && w_first.get() && store->flush());
        }
        store.reset();
        auto recovered = TestStore::open(&dev);
        std::vector<uint8_t> got(older.size());
        assert(recovered && recovered->read(1, 1024, got.data(), kWriteAus));
        assert(got == older);
        for (uint32_t lba : {0u, 2048u}) {
            assert(recovered->read(1, lba, got.data(), kWriteAus));
            assert(std::equal(got.begin(), got.end(), data.begin()));
        }
    }
    std::cout << "[PASS] test_async_write_retry_priority\n";
}

void test_async_byte_write_reports_failed_submit() {
    StoreFormatConfig cfg{4096, 128, 16ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 1056) && store->flush());
    auto data = make_pattern(4096, 960, 45);
    assert(write_aus(*store, 1, 0, data.data(), 960));
    DeferredMockQueue queue(&dev);
    dev.fail_next_pwrite = true;
    auto w =
        store->raw().write_bytes(queue, 1, 960 * 4096, data.data(), 96 * 4096);
    assert(!w.done());
    queue.drain();
    assert(!dev.fail_next_pwrite && w.done() && w.get().error == EIO);
    assert(store->faulted() && !store->flush());
    store.reset();
    auto recovered = TestStore::open(&dev);
    std::vector<uint8_t> got(96 * 4096);
    assert(recovered && recovered->read(1, 960, got.data(), 96));
    assert(got == std::vector<uint8_t>(got.size(), 0));
    assert(recovered->read(1, 0, got.data(), 96));
    assert(got == std::vector<uint8_t>(got.size(), 0));
    std::cout << "[PASS] test_async_byte_write_reports_failed_submit\n";
}

void test_fragmented_byte_write_recovery() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 96));
    // Leave one record in the first batch. The write needs two segments.
    constexpr size_t batch_bytes = 62 * 4096;
    constexpr size_t capacity =
        (batch_bytes - sizeof(MetaBatchHeader)) / sizeof(MetaRecord);
    for (size_t i = 1; i < capacity - 1; ++i)
        assert(store->discard(1, 0, 1));
    auto data = make_pattern(4096, 96, 31);
    assert(store->write_bytes(1, 0, data.data(), data.size()));
    assert(store->flush());
    store.reset();

    // Simulate loss of the last metadata block before it became durable.
    MetaBatchHeader hdr{};
    assert(dev.pread_exact(8192 + batch_bytes, &hdr, sizeof(hdr)));
    assert(hdr.magic == kMetaBatchMagic && hdr.flags == kBatchFlagNormal);
    std::vector<uint8_t> zero(4096);
    assert(dev.pwrite_exact(8192 + batch_bytes, zero.data(), zero.size()));
    auto recovered = TestStore::open(&dev);
    assert(recovered && recovered->read(1, 0, data.data(), 96));
    assert(data == std::vector<uint8_t>(data.size(), 0));
    std::cout << "[PASS] test_fragmented_byte_write_recovery\n";
}

void test_aligned_byte_write_enospc() {
    // One data segment fits only the first 64 of 96 blocks.
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 96) && store->flush());
    auto data = make_pattern(4096, 96, 71);
    auto result = store->write_bytes(1, 0, data.data(), data.size());
    assert(result.error == ENOSPC);
    assert(store->flush());
    store.reset();
    auto recovered = TestStore::open(&dev);
    assert(recovered && recovered->read(1, 0, data.data(), 96));
    assert(data == std::vector<uint8_t>(data.size(), 0));
    std::cout << "[PASS] test_aligned_byte_write_enospc\n";
}

void test_aligned_byte_write_bounds() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 1024));
    auto data = make_pattern(4096, 1025, 72);
    assert(!store->write_bytes(2, 0, data.data(), 4096));
    for (uint64_t lba : {1024ULL, 0xffffffffULL, 0x100000000ULL})
        assert(!store->write_bytes(1, lba * 4096, data.data(), 4096));

    // The first batch fits, but the complete request does not.
    assert(!store->write_bytes(1, 0, data.data(), data.size()));
    assert(store->stats().writes_total == 0);
    assert(store->write_bytes(1, 1023 * 4096, data.data(), 4096));
    assert(store->flush());
    auto got = make_pattern(4096, 1, 73);
    assert(store->read(1, 0, got.data(), 1));
    assert(got == std::vector<uint8_t>(4096, 0));
    assert(store->read(1, 1023, got.data(), 1));
    assert(std::equal(got.begin(), got.end(), data.begin()));
    std::cout << "[PASS] test_aligned_byte_write_bounds\n";
}

void test_aligned_byte_write_batches() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(2048, 3072));
    DeferredMockQueue queue(&dev);
    auto data = make_pattern(4096, 1024, 42);
    // Cross both a stripe wrap and a map region boundary.
    auto w = store->raw().write_bytes(
        queue, 2048, 2032 * 4096, data.data(), data.size()
    );
    queue.drain();
    assert(w.done() && w.get() && store->flush());
    assert(store->stats().writes_total == 1);
    store.reset();
    auto recovered = TestStore::open(&dev);
    std::vector<uint8_t> got(data.size());
    assert(
        recovered && recovered->read(2048, 2032, got.data(), 1024) &&
        got == data
    );
    std::cout << "[PASS] test_aligned_byte_write_batches\n";
}

void test_async_read_error_allows_reentry() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store);
    DeferredMockQueue queue(&dev);
    AlignedBuffer buf(4096, 4096);
    // On both a missing object and an out-of-range read the caller can
    // take the write lock immediately, on the same thread.
    for (uint32_t id : {1u, 2u}) {
        auto r = store->raw().read_bytes(queue, 1, 4096, buf.ptr, 4096);
        assert(r.done() && !r.get());
        assert(store->create_object(id, 1));
    }
    std::cout << "[PASS] test_async_read_error_allows_reentry\n";
}

void test_aligned_byte_read_batches() {
    StoreFormatConfig cfg{65536, 64, 32ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 2));
    auto data = make_pattern(cfg.au_size, 2, 43);
    assert(write_aus(*store, 1, 0, data.data(), 2) && store->flush());
    DeferredMockQueue queue(&dev);
    AlignedBuffer got(data.size(), 4096);
    auto read = [&] {
        auto r = store->raw().read_bytes(queue, 1, 0, got.ptr, data.size());
        queue.drain();
        assert(
            r.done() && r.get() &&
            std::memcmp(data.data(), got.ptr, data.size()) == 0
        );
    };
    read();
    assert(queue.reads_submitted == 1);
    // The full-AU path must still respect dirty slices.
    std::fill_n(data.data() + 65536, 4096, 0x33);
    assert(store->write_bytes(1, 65536, data.data() + 65536, 4096));
    read();
    std::cout << "[PASS] test_aligned_byte_read_batches\n";
}

void test_flush_avoids_map_scan() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 32));
    auto data = make_pattern(4096, 1, 44);
    test_hooks::map_scans = 0;
    for (unsigned i = 0; i < 150; ++i) {
        assert(write_aus(*store, 1, 0, data.data(), 1));
        assert(store->flush());
    }
    assert(test_hooks::map_scans == 0);
    assert(store->stats().meta_compactions > 0);
    assert(test_hooks::map_scans > 0);
    std::cout << "[PASS] test_flush_avoids_map_scan\n";
}

void test_flush_waiter_snapshot_drain() {
    MemBlockDevice dev(32ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 65536;
    cfg.seg_aus = 64;
    cfg.total_bytes = dev.size();
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 8));
    std::vector<uint8_t> base(65536, 1), a(4096, 2), b(4096, 3), out(4096);
    assert(s->write_bytes(1, 0, base.data(), base.size()));
    assert(s->flush());
    DeferredMockQueue q(&dev);
    assert(s->write_bytes(1, 0, a.data(), a.size()));
    auto f1 = s->raw().flush(q);
    assert(q.reads_submitted && !f1.done());
    assert(s->write_bytes(1, 65536, b.data(), b.size()));
    auto f2 = s->raw().flush(q);
    q.on_next_fsync = [&] {
        uint64_t gen = 0;
        assert(s->create_snapshot(1, gen));
    };
    while (q.drain()) {
    }
    assert(f1.done() && f1.get() && f2.done() && f2.get());
    assert(s->read_bytes(1, 65536, out.data(), 4096) && out == b);
    s.reset();
    s = TestStore::open(&dev);
    assert(s);
    assert(s->read_bytes(1, 65536, out.data(), 4096));
    assert(out == b);
    std::cout << "[PASS] test_flush_waiter_snapshot_drain\n";
}

void test_overlapping_ec_parity_rejected() {
    MemBlockDevice dev(16ULL << 20);
    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 128;
    cfg.total_bytes = dev.size();
    auto s = TestStore::format(&dev, cfg);
    for (int i = 1; i <= 3; ++i)
        assert(s->create_object(i, 64));
    assert(s->flush());
    std::vector<uint8_t> a(4096, 1), b(4096, 2), x(4096), y(4096), p(4096);
    assert(s->swap_write(1, 1, 0, a.data(), 1, x.data()));
    assert(s->xor_apply(1, 3, 0, x.data(), 1));
    assert(s->swap_write(2, 2, 0, b.data(), 1, y.data()));
    // Overlapping parity prepare must be rejected while tx 1 is pending.
    assert(!s->xor_apply(2, 3, 0, y.data(), 1));
    assert(s->flush());
    assert(s->commit(1));
    // Once tx 1 commits, tx 2 can safely apply its delta to the updated parity.
    assert(s->xor_apply(2, 3, 0, y.data(), 1));
    assert(s->flush());
    assert(s->commit(2));
    assert(s->flush());
    s.reset();
    s = TestStore::open(&dev);
    assert(s);
    assert(s->read(1, 0, a.data(), 1));
    assert(s->read(2, 0, b.data(), 1));
    assert(s->read(3, 0, p.data(), 1));
    for (size_t i = 0; i < p.size(); ++i)
        assert((a[i] ^ b[i]) == p[i]);
    std::cout << "[PASS] test_overlapping_ec_parity_rejected\n";
}

void test_coalesce_invalidates_sub_au_cache() {
    StoreFormatConfig cfg{65536, 64, 32ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store);
    assert(store->create_object(1, 4));

    auto full_a = make_pattern(cfg.au_size, 1, 0x11);
    auto part_b = make_pattern(4096, 1, 0x22);
    auto full_c = make_pattern(cfg.au_size, 1, 0x33);

    // Stage full AU A, overlay partial 4 KiB B in sub_au_cache_, then overwrite
    // the full AU with C while A is still in the active staging buffer.
    assert(store->write_bytes(1, 0, full_a.data(), full_a.size()));
    assert(store->write_bytes(1, 0, part_b.data(), part_b.size()));
    assert(store->write_bytes(1, 0, full_c.data(), full_c.size()));

    std::vector<uint8_t> got(cfg.au_size);
    assert(store->read_bytes(1, 0, got.data(), got.size()));
    assert(got == full_c);

    assert(store->flush());
    assert(store->read_bytes(1, 0, got.data(), got.size()));
    assert(got == full_c);

    store.reset();
    store = TestStore::open(&dev);
    assert(store);
    assert(store->read_bytes(1, 0, got.data(), got.size()));
    assert(got == full_c);

    std::cout << "[PASS] test_coalesce_invalidates_sub_au_cache\n";
}

void test_compacted_snapshot_preserves_history_on_recovery() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store);
    assert(store->create_object(1, 8));

    auto v1 = make_pattern(cfg.au_size, 1, 0x41);
    auto v2 = make_pattern(cfg.au_size, 1, 0x42);
    auto scratch = make_pattern(cfg.au_size, 1, 0x43);

    // Put v1 in meta segment 0, then roll over to meta segment 1.
    assert(write_aus(*store, 1, 0, v1.data(), 1));
    assert(store->flush());
    while (store->stats().meta_segments < 2) {
        assert(write_aus(*store, 1, 1, scratch.data(), 1));
        assert(store->flush());
    }

    // Create snapshot in meta segment 1 (after segment 0's PUT(v1)), then keep
    // flushing until segment 1 rolls over to segment 2 and auto-compaction
    // relocates segment 0's live PUT(v1) into segment 2 (leaving SNAP_CREATE
    // alone in segment 1).
    uint64_t snap0 = 0;
    assert(store->create_snapshot(1, snap0));
    assert(store->flush());
    const uint64_t compactions_before = store->stats().meta_compactions;
    while (store->stats().meta_compactions == compactions_before) {
        assert(write_aus(*store, 1, 1, scratch.data(), 1));
        assert(store->flush());
    }

    // Overwrite LBA 0 with v2 (recorded in segment 2 after relocated PUT(v1)).
    assert(write_aus(*store, 1, 0, v2.data(), 1));
    assert(store->flush());

    // Compact segment 1: relocates SNAP_CREATE(snap0) AFTER the v2 overwrite.
    assert(store->compact_meta_log());

    store.reset();
    store = TestStore::open(&dev);
    assert(store);

    std::vector<uint8_t> got_live(cfg.au_size);
    std::vector<uint8_t> got_snap(cfg.au_size);
    assert(store->read(1, 0, got_live.data(), 1));
    assert(got_live == v2);
    assert(store->read(1, 0, got_snap.data(), 1, snap0));
    assert(got_snap == v1);

    std::cout
        << "[PASS] test_compacted_snapshot_preserves_history_on_recovery\n";
}

void test_compaction_rollover_fence_after_open() {
    struct FenceCheckDevice final : MockBlockDevice {
        MemBlockDevice inner;
        bool check = false;
        bool saw_link = false;
        bool saw_unflushed_target_with_link = false;
        uint64_t unflushed_seg_head_off = UINT64_MAX;
        uint32_t seg_bytes = 0;

        explicit FenceCheckDevice(uint64_t size_bytes) : inner(size_bytes) {}
        uint64_t size() const override { return inner.size(); }
        bool pread_exact(uint64_t offset, void* buf, size_t len) override {
            return inner.pread_exact(offset, buf, len);
        }
        bool
        pwrite_exact(uint64_t offset, const void* buf, size_t len) override {
            if (check) {
                bool is_link = false;
                uint32_t link_target_seg = UINT32_MAX;
                if (len >= sizeof(MetaBatchHeader) + sizeof(MetaRecord)) {
                    MetaBatchHeader hdr{};
                    std::memcpy(&hdr, buf, sizeof(hdr));
                    if (hdr.magic == kMetaBatchMagic && hdr.record_count == 1) {
                        MetaRecord rec{};
                        std::memcpy(
                            &rec,
                            static_cast<const uint8_t*>(buf) +
                                sizeof(MetaBatchHeader),
                            sizeof(rec)
                        );
                        if (static_cast<MetaOp>(rec.op) ==
                            MetaOp::LINK_NEXT_SEG) {
                            is_link = true;
                            link_target_seg = static_cast<uint32_t>(rec.aux0);
                        }
                    }
                }
                if (is_link) {
                    saw_link = true;
                    uint64_t target_off =
                        8192 +
                        static_cast<uint64_t>(link_target_seg) * seg_bytes;
                    // Target segment head must already be fsynced before
                    // LINK_NEXT_SEG.
                    if (unflushed_seg_head_off == target_off)
                        saw_unflushed_target_with_link = true;
                } else if (offset >= 8192 &&
                           ((offset - 8192) % seg_bytes) == 0) {
                    unflushed_seg_head_off = offset;
                }
            }
            return inner.pwrite_exact(offset, buf, len);
        }

        bool flush() override {
            if (check)
                unflushed_seg_head_off = UINT64_MAX;
            return inner.flush();
        }
    };

    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    FenceCheckDevice dev(cfg.total_bytes);
    dev.seg_bytes = cfg.seg_aus * cfg.au_size;
    auto store = TestStore::format(&dev, cfg);
    assert(store);
    assert(store->create_object(1, 8));
    auto data = make_pattern(cfg.au_size, 1, 0x55);
    assert(write_aus(*store, 1, 0, data.data(), 1));
    assert(store->flush());

    // Fill segment 0 and roll over to segment 1 (putting batch 0 in seg 1).
    while (store->stats().meta_segments < 2) {
        assert(write_aus(*store, 1, 1, data.data(), 1));
        assert(store->flush());
    }
    // Fill segment 1 up to 62 of 63 usable slots (leaving 1 slot for the
    // recovery barrier on first open, so 0 slots remain on second open).
    for (int i = 0; i < 61; ++i) {
        assert(write_aus(*store, 1, 1, data.data(), 1));
        assert(store->flush());
    }
    assert(store->stats().meta_segments == 2);
    store.reset();

    // First open writes the recovery barrier into the last slot of segment 1.
    store = TestStore::open(&dev);
    assert(store && store->stats().meta_segments == 2);
    store.reset();

    // Second open skips the recovery barrier and arms
    // post_open_rollover_fence_.
    store = TestStore::open(&dev);
    assert(store && store->stats().meta_segments == 2);

    dev.check = true;
    assert(store->compact_meta_log());
    assert(dev.saw_link);
    assert(!dev.saw_unflushed_target_with_link);

    std::cout << "[PASS] test_compaction_rollover_fence_after_open\n";
}

void test_read_coalescing_sort_and_gap_bridge() {
    MemBlockDevice dev(16ULL << 20);
    auto s = TestStore::format(&dev, {4096, 256, dev.size()});
    assert(s && s->create_object(1, 32));
    // Write 32 x 4K blocks in reverse LBA order (physically contiguous,
    // logically out-of-order) -> must coalesce into 1 disk read!
    std::vector<uint8_t> expected(32 * 4096);
    for (uint32_t i = 0; i < 32; ++i) {
        auto blk = make_pattern(4096, 100 + i, 7);
        std::memcpy(expected.data() + i * 4096, blk.data(), 4096);
    }
    for (int i = 31; i >= 0; --i) {
        assert(write_aus(
            *s, 1, static_cast<uint32_t>(i),
            expected.data() + static_cast<size_t>(i) * 4096, 1
        ));
    }
    assert(s->flush());
    {
        DeferredMockQueue q(&dev);
        AlignedBuffer got(32 * 4096, 4096);
        auto r = s->raw().read_bytes(q, 1, 0, got.ptr, got.size);
        assert(q.reads_submitted == 1);
        q.drain();
        assert(
            r.done() && r.get() &&
            std::memcmp(got.ptr, expected.data(), expected.size()) == 0
        );
    }

    // Punch 2 x 4K overwrites into a 128K extent -> gap-bridging must merge the
    // 3 surviving runs in the 128K segment into 1 read + 1 merged read of the
    // 2 new 4K blocks = 2 reads total (down from 5)!
    assert(s->create_object(2, 32));
    auto full = make_pattern(4096, 32, 9);
    assert(write_aus(*s, 2, 0, full.data(), 32) && s->flush());
    auto p1 = make_pattern(4096, 1, 11);
    auto p2 = make_pattern(4096, 1, 12);
    std::memcpy(full.data() + 5 * 4096, p1.data(), 4096);
    std::memcpy(full.data() + 17 * 4096, p2.data(), 4096);
    assert(write_aus(*s, 2, 5, p1.data(), 1));
    assert(write_aus(*s, 2, 17, p2.data(), 1));
    assert(s->flush());
    {
        DeferredMockQueue q(&dev);
        AlignedBuffer got(32 * 4096, 4096);
        auto r = s->raw().read_bytes(q, 2, 0, got.ptr, got.size);
        assert(q.reads_submitted == 2 && q.preadv_submitted >= 1);
        while (!r.done())
            q.drain();
        assert(r.get() && std::memcmp(got.ptr, full.data(), got.size) == 0);
    }
    std::cout << "[PASS] test_read_coalescing_sort_and_gap_bridge\n";
}

void test_slab_holey_demotion_and_reopen() {
    constexpr uint64_t kDevBytes = 64ULL << 20; // 64 segs x 1 MiB (256 AUs)
    MemBlockDevice dev(kDevBytes);
    StoreFormatConfig cfg{4096, 256, kDevBytes};
    auto s = TestStore::format(&dev, cfg);
    assert(s);

    // Fill ~84% of pool with 128K writes across 3 objects (each 18 MiB = 54
    // MiB)
    constexpr uint32_t kObjAus = (18u << 20) / 4096;
    assert(s->create_object(1, kObjAus));
    assert(s->create_object(2, kObjAus));
    assert(s->create_object(3, kObjAus));
    auto pat128 = make_pattern(4096, 32, 501);
    for (uint32_t oid : {1u, 2u, 3u}) {
        for (uint32_t lba = 0; lba < kObjAus; lba += 32)
            assert(write_aus(*s, oid, lba, pat128.data(), 32));
    }
    assert(s->flush());

    // Overwrite obj 1 in 8K, obj 2 in 16K, obj 3 in 128K -> triggers Threaded
    // Logging and HOLEY segment demotion without degrading 128K or 8K/16K!
    auto pat8 = make_pattern(4096, 2, 502);
    auto pat16 = make_pattern(4096, 4, 503);
    std::mt19937 rng(42);
    for (int round = 0; round < 60; ++round) {
        for (int i = 0; i < 16; ++i) {
            uint32_t lba = (rng() % (kObjAus / 2)) * 2;
            assert(write_aus(*s, 1, lba, pat8.data(), 2));
        }
        for (int i = 0; i < 8; ++i) {
            uint32_t lba = (rng() % (kObjAus / 4)) * 4;
            assert(write_aus(*s, 2, lba, pat16.data(), 4));
        }
        uint32_t lba3 = static_cast<uint32_t>((round * 32) % kObjAus);
        assert(write_aus(*s, 3, lba3, pat128.data(), 32));
        if ((round & 1) == 1)
            assert(s->flush());
    }
    assert(s->flush());
    auto st = s->stats();
    assert(st.threaded_allocs > 0);
    assert(st.degraded_allocs == 0 && st.gang_allocs == 0);

    // Reopen must infer slab_class & free_slots cleanly (verified by
    // check_allocator inside stats()).
    s.reset();
    OpenStatus open_st{};
    auto reopened = TestStore::open(&dev, &open_st);
    assert(reopened && open_st == OpenStatus::Ok);
    (void)reopened->stats();
    std::cout << "[PASS] test_slab_holey_demotion_and_reopen\n";
}

void test_rawio_adapter_preadv_coalescing() {
    TestTempDir temp_dir;
    const std::string path = temp_dir.file("preadv.img");
    ::unlink(path.c_str());

    StoreFormatConfig cfg{4096, 256, 16ULL << 20};
    RawDevice dev(path, cfg.total_bytes, /*direct_io=*/true);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 32));

    auto expected = make_pattern(4096, 32, 1234);
    assert(write_aus(*store, 1, 0, expected.data(), 32) && store->flush());

    // Punch 2 x 4K overwrites in a separate flush wave so the 128K read uses
    // RawioQueueAdapter::preadv with gap_sink across the surviving runs.
    auto p1 = make_pattern(4096, 1, 5678);
    auto p2 = make_pattern(4096, 1, 9012);
    std::memcpy(expected.data() + 4 * 4096, p1.data(), 4096);
    std::memcpy(expected.data() + 19 * 4096, p2.data(), 4096);
    assert(write_aus(*store, 1, 4, p1.data(), 1));
    assert(write_aus(*store, 1, 19, p2.data(), 1));
    assert(store->flush());

    auto rq = rawio::Queue::create(128);
    AlignedBuffer got(32 * 4096, 4096);
    auto r = store->raw().read_bytes(*rq, 1, 0, got.ptr, got.size);
    wait_for_async([&] { return r.done(); }, [&] { rq->wait(); });
    assert(
        r.get() && std::memcmp(got.ptr, expected.data(), expected.size()) == 0
    );
    std::cout << "[PASS] test_rawio_adapter_preadv_coalescing\n";
}

void test_incarnation_rejects_replacement_object() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    assert(cfg.valid());
    StoreFormatConfig bad_cfg{4096, 63, 16ULL << 20};
    assert(!bad_cfg.valid());

    // 1. Suspended async write must not overwrite a replacement object with
    // the same obj_id.
    {
        MemBlockDevice dev(cfg.total_bytes);
        auto store = TestStore::format(&dev, cfg);
        assert(store);
        assert(store->create_object(1, 2048));
        assert(store->create_object(2, 8));

        // Fill active staging buffer (8 MiB = 2048 x 4 KiB slots) so the next
        // async write suspends waiting for submit.
        auto filler = make_pattern(cfg.au_size, 1, 0x01);
        for (uint32_t i = 0; i < 2048; ++i) {
            assert(store->write_bytes(
                1, uint64_t(i) * cfg.au_size, filler.data(), filler.size()
            ));
        }

        DeferredMockQueue q(&dev);
        auto stale_data = make_pattern(cfg.au_size, 1, 0xAA);
        auto fresh_data = make_pattern(cfg.au_size, 1, 0xBB);

        auto w = store->raw().write_bytes(
            q, 2, 0, stale_data.data(), stale_data.size()
        );
        assert(!w.done());

        // Delete object 2 and recreate it with the same ID and fresh data
        // while the suspended async write is still waiting on submit.
        assert(store->delete_object(2));
        assert(store->create_object(2, 8));
        assert(store->write_bytes(2, 0, fresh_data.data(), fresh_data.size()));

        while (!w.done())
            assert(q.step_one());
        assert(!w.get());

        std::vector<uint8_t> got(cfg.au_size);
        assert(store->read_bytes(2, 0, got.data(), got.size()));
        assert(got == fresh_data);
    }

    // 2. Multipart async byte read must not return data from a replacement
    // object recreated with the same obj_id between pieces.
    {
        StoreFormatConfig cfg64{65536, 64, 32ULL << 20};
        MemBlockDevice dev(cfg64.total_bytes);
        auto store = TestStore::format(&dev, cfg64);
        assert(store);
        assert(store->create_object(3, 4));
        auto old_au0 = make_pattern(cfg64.au_size, 1, 0x11);
        auto old_au1 = make_pattern(cfg64.au_size, 1, 0x22);
        assert(store->write_bytes(3, 0, old_au0.data(), old_au0.size()));
        assert(
            store->write_bytes(3, cfg64.au_size, old_au1.data(), old_au1.size())
        );
        assert(store->flush());

        DeferredMockQueue q(&dev);
        // Read spanning AU 0 and AU 1 starting at a sub-AU offset so
        // read_bytes issues two separate AU reads.
        std::vector<uint8_t> out(8192, 0);
        auto r = store->raw().read_bytes(
            q, 3, cfg64.au_size - 4096, out.data(), out.size()
        );
        assert(!r.done());

        // Replace object 3 before the second AU piece is issued.
        assert(store->delete_object(3));
        assert(store->create_object(3, 4));
        auto new_au1 = make_pattern(cfg64.au_size, 1, 0x99);
        assert(
            store->write_bytes(3, cfg64.au_size, new_au1.data(), new_au1.size())
        );

        while (!r.done())
            assert(q.step_one());
        assert(r.get().error == ENOENT);
    }

    std::cout << "[PASS] test_incarnation_rejects_replacement_object\n";
}

void test_snapshot_cow_meta_growth_under_fragmented_pool() {
    // 320 segments * 64 AUs (256 KiB/seg, 80 MiB pool).
    // Object uses 9,000 AUs (~44% of pool); after fragmenting all non-reserved
    // segments with overwrites, creating a snapshot and overwriting all 9,000
    // AUs via 4K CoW grows live history past 2 meta segments (> 512 KiB).
    constexpr uint32_t kSegAus = 64;
    constexpr uint32_t kTotalSegs = 750;
    constexpr uint32_t kObjAus = 22000;
    StoreFormatConfig cfg{
        4096, kSegAus,
        8192ULL + static_cast<uint64_t>(kTotalSegs) * kSegAus * 4096ULL
    };
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, kObjAus));

    // Initial write + scattered overwrites to drive free_segments down to the
    // metadata reserve while keeping ~50% of pool AUs free in holey segments.
    std::vector<uint8_t> blk(4096, 0x11);
    for (uint32_t lba = 0; lba < kObjAus; lba += 16) {
        uint16_t len =
            static_cast<uint16_t>(std::min<uint32_t>(16, kObjAus - lba));
        std::vector<uint8_t> chunk(
            len * 4096, static_cast<uint8_t>(lba & 0xFF)
        );
        assert(write_aus(*s, 1, lba, chunk.data(), len));
    }
    assert(s->flush());
    // Fragment segments with pseudo-random 4K overwrites until free_segments
    // reaches the metadata reserve while keeping ~50% of pool AUs free.
    uint32_t rng = 0x12345678u;
    auto next_lba = [&]() {
        rng = rng * 1664525u + 1013904223u;
        return rng % kObjAus;
    };
    for (uint32_t iter = 0; iter < 100000; ++iter) {
        uint32_t lba = next_lba();
        blk[0] = static_cast<uint8_t>((lba + iter) & 0xFF);
        assert(write_aus(*s, 1, lba, blk.data(), 1));
        if ((iter & 255) == 255)
            assert(s->flush());
    }
    assert(s->flush());
    assert(s->stats().free_segments > 2);

    uint64_t snap1 = 0;
    assert(s->create_snapshot(1, snap1));
    assert(s->flush());

    // CoW overwrite every LBA in 4K units with periodic flushes (like fio
    // randwrite:4k:32@snap1). Meta-log must stay bounded without EIO.
    for (uint32_t lba = 0; lba < kObjAus; ++lba) {
        blk[0] = static_cast<uint8_t>((lba ^ 0x5A) & 0xFF);
        assert(write_aus(*s, 1, lba, blk.data(), 1));
        if ((lba & 63) == 63) {
            assert(s->flush());
            assert(!s->faulted());
        }
    }
    assert(s->flush());
    assert(!s->faulted());
    assert(s->stats().meta_segments >= 3 && s->stats().meta_segments <= 12);

    // Deleting the snapshot and flushing must also succeed cleanly.
    assert(s->delete_snapshot(1, snap1));
    assert(s->flush());
    assert(!s->faulted());

    s.reset();
    s = TestStore::open(&dev);
    assert(s != nullptr);
    std::vector<uint8_t> got(4096);
    for (uint32_t lba = 0; lba < kObjAus; lba += 137) {
        assert(s->read(1, lba, got.data(), 1));
        assert(got[0] == static_cast<uint8_t>((lba ^ 0x5A) & 0xFF));
    }

    std::cout << "[PASS] test_snapshot_cow_meta_growth_under_fragmented_pool\n";
}

void test_list_objects_fails_when_faulted() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    FailInjectMemDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16) && store->flush());

    std::vector<uint32_t> ids;
    assert(store->list_objects(ids) && ids == std::vector<uint32_t>{1});

    assert(store->create_object(2, 16));
    dev.fail_next_pwrite = true;
    assert(!store->flush());
    assert(store->faulted());

    ids = {99};
    assert(!store->list_objects(ids));
    assert(ids.empty());
    std::cout << "[PASS] test_list_objects_fails_when_faulted\n";
}

void test_abandoned_direct_write_frees_space_immediately() {
    // Small pool: 6 segments x 64 AUs (1 meta + 3 reserved + 2 data = 128 AUs).
    StoreFormatConfig cfg{4096, 64, 8192 + 6 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 128) && store->flush());

    AlignedBuffer buf(32 * 4096, 4096); // 128 KiB -> direct-write path
    std::memset(buf.ptr, 0xAB, buf.size);

    DeferredMockQueue q(&dev);
    auto w = store->raw().write_bytes(q, 1, 0, buf.ptr, buf.size);
    assert(!w.done());

    // Delete and flush the object while its direct write is still in flight.
    assert(store->delete_object(1) && store->flush());
    q.drain();
    assert(w.done() && w.get().error == EIO);

    // Abandoned runs must be returned directly without needing another flush.
    assert(store->create_object(2, 128));
    auto w2 = store->write_bytes(2, 0, buf.ptr, buf.size);
    assert(w2);
    assert(store->flush());
    std::cout << "[PASS] test_abandoned_direct_write_frees_space_immediately\n";
}

void test_corrupt_durable_delete_after_reuse_fails_closed() {
    // 5 segments x 64 AUs: 1 meta + 3 reserved + 1 data segment (64 AUs),
    // forcing object 2 to reuse object 1's physical blocks immediately.
    StoreFormatConfig cfg{4096, 64, 8192 + 5 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 64));
    auto data_a = make_pattern(4096, 64, 0x11);
    assert(write_aus(*store, 1, 0, data_a.data(), 64));
    assert(store->flush()); // LSN 1: OBJ_CREATE(1) + PUT(1, 0..63)
    // Persist a subsequent batch so LSN 1 is proven durable before the
    // corrupted delete batch.
    assert(store->create_object(99, 1));
    assert(store->flush()); // LSN 2: proves LSN 1 durable

    // Delete object 1 and advance reusable_lsn_ so its blocks are freed.
    assert(store->delete_object(1));
    assert(store->flush()); // LSN 2: OBJ_DELETE(1)
    assert(store->create_object(2, 64));
    assert(store->flush()); // LSN 3: OBJ_CREATE(2), advances reusable_lsn_ >= 2

    auto data_b = make_pattern(4096, 64, 0x99);
    assert(write_aus(*store, 2, 0, data_b.data(), 64));
    assert(store->flush()); // LSN 4: PUT(2, 0..63) reuses object 1's PBAs
    store.reset();

    // Locate the OBJ_DELETE(1) batch in segment 0.
    uint32_t delete_off = 0;
    uint32_t delete_end = 0;
    for (uint32_t pos = 0; pos + kBlockAlign <= cfg.seg_aus * cfg.au_size;) {
        MetaBatchHeader hdr{};
        assert(dev.pread_exact(8192 + pos, &hdr, sizeof(hdr)));
        if (hdr.magic != kMetaBatchMagic)
            break;
        if (hdr.flags == kBatchFlagNormal && hdr.record_count > 0) {
            std::vector<MetaRecord> recs(hdr.record_count);
            assert(dev.pread_exact(
                8192 + pos + sizeof(hdr), recs.data(),
                recs.size() * sizeof(MetaRecord)
            ));
            if (std::any_of(recs.begin(), recs.end(), [](const MetaRecord& r) {
                    return static_cast<MetaOp>(r.op) == MetaOp::OBJ_DELETE &&
                           r.obj_id == 1;
                })) {
                delete_off = pos;
                delete_end = pos + hdr.total_bytes;
                break;
            }
        }
        pos += hdr.total_bytes;
    }
    assert(delete_off > 0 && delete_end > delete_off);

    MemBlockDevice pristine = dev;

    // Case 1: Corrupt OBJ_DELETE(1) while leaving object 2's durable suffix
    // intact -> durable_gap_detected fails closed with OpenStatus::Corrupt.
    {
        std::vector<uint8_t> junk(4096, 0xEE);
        assert(dev.pwrite_exact(8192 + delete_off, junk.data(), junk.size()));
        OpenStatus st = OpenStatus::Ok;
        auto reopened = TestStore::open(&dev, &st);
        assert(reopened == nullptr && st == OpenStatus::Corrupt);
    }

    // Case 2: Corrupt OBJ_DELETE(1) AND zero the entire suffix after it ->
    // surviving PUT hash verification detects overwritten block data and
    // still fails closed with OpenStatus::Corrupt (never exposes B to A).
    {
        dev = pristine;
        std::vector<uint8_t> junk(4096, 0xEE);
        assert(dev.pwrite_exact(8192 + delete_off, junk.data(), junk.size()));
        std::vector<uint8_t> zeros(cfg.seg_aus * cfg.au_size - delete_end, 0);
        assert(dev.pwrite_exact(8192 + delete_end, zeros.data(), zeros.size()));
        OpenStatus st = OpenStatus::Ok;
        auto reopened = TestStore::open(&dev, &st);
        assert(reopened == nullptr && st == OpenStatus::Corrupt);
    }

    std::cout
        << "[PASS] test_corrupt_durable_delete_after_reuse_fails_closed\n";
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string_view(argv[1]) == "--history-seed") {
        std::string_view arg(argv[2]);
        unsigned seed = 0;
        auto [end, err] = std::from_chars(arg.begin(), arg.end(), seed);
        if (err != std::errc{} || end != arg.end() || !seed)
            return 2;
        test_mixed_recovery_histories({seed});
        return 0;
    }
    if (argc != 1)
        return 2;
    test_snapshot_generation_width();
    test_full_au_replaces_cached_slice();
    test_staging_budget();
    test_faulted_reads();
    test_partial_batch_submission();
    test_partial_read_submission();
    test_sync_read_exception();
    test_deleted_snapshot_read();
    test_au_range_overflow();
    test_reformat_after_compaction();
    test_reformat_rejects_stale_journal();
    test_basic_rw_and_adaptive_map();
    test_snapshots_birth_death_and_delete();
    test_rejected_write_does_not_exhaust_staging();
    test_repeated_open_does_not_grow_journal();
    test_prepare_commit_abort_ec_semantics();
    test_threaded_logging_no_gc_endurance();
    test_crash_recovery_matrix();
    test_delete_compacted_snapshot();
    test_commit_after_compacted_snapshot();
    test_compacted_prepare_supersedes_put();
    // Include rotations that reused displaced blocks for pending transactions.
    test_mixed_recovery_histories(
        {1, 2, 3, 4, 5, 6, 7, 8, 9, 23, 83, 152, 196, 221}
    );
    test_crash_reorder_torn_write_fuzzer();
    test_group_commit_reused_pba_crash_recovery();
    test_empty_flush_reuses_only_encoded_proof();
    test_segment_crossing_extent_accounting();
    test_concurrent_readers_and_writers_iouring();
    test_dense_replay_preserves_object_size();
    test_dynamic_meta_segments_and_dense_compaction();
    test_discard_trim_and_snapshot_preservation();
    test_meta_reserve_after_rollover();
    test_meta_catch_up();
    test_live_meta_fills_pool();
    test_superseded_large_meta();
    test_meta_duplicate_wave();
    test_obj_meta_and_compaction();
    test_metadata_durability_before_compaction();
    test_deadlist_transfer_and_replay();
    test_empty_wave_exception();
    test_compaction_copy_exception_stops_writes();
    test_large_write_failure_stops_mutations();
    test_ec_dirty_slices();
    test_ec_swap_write_and_xor_apply();
    test_flush_waiter_snapshot_drain();
    test_overlapping_ec_parity_rejected();
    test_async_read_iouring_event_loop();
    test_sub_au_hdd_64k_coalescing();
    test_staged_range_overwrite();
    test_hot_block_lockfree_coalescing();
    test_sparse_object_map_allocates_only_written_regions();
    test_mid_log_corruption_truncates_suffix();
    test_rawio_queue_adapter_integration();
    test_async_flush_compaction_and_mixed_sync();
    test_failed_delete_requires_reopen();
    test_async_flush_schedules();
    test_staged_seq_not_stolen_across_buffers();
    test_async_compaction_drains_dirty_staging();
    test_same_worker_sync_flush_and_multi_adapter_no_deadlock();
    test_async_quiesce_try_ops_and_write_bytes_no_deadlock();
    test_async_unaligned_rmw_concurrent();
    test_large_write_bytes_65537_aus_and_prepare();
    test_no_lsn_gap_after_io_error();
    test_recovery_data_read_error_preserves_log();
    test_cached_sub_au_read_without_io();
    test_sub_au_512k_no_corruption();
    test_exclusive_device_flock();
    test_obj_meta_preserved_after_create_compacted();
    test_sub_au_drain_race_and_error_retry_and_quarantine();
    test_async_sub_au_drain_allows_same_loop_write();
    test_non_durable_meta_gap_recovers();
    test_replay_rejects_inconsistent_durability_proof();
    test_meta_gap_truncates_suffix(false);
    test_meta_gap_truncates_suffix(true);
    test_replay_delete_matches_live_commit();
    test_oversized_device_rejected();
    test_large_metadata_batches_split();
    test_compaction_rejects_corrupt_segment();
    test_interrupted_compaction_after_last_snapshot_delete();
    test_compacted_prepare_preserves_later_snapshot();
    test_interrupted_compaction_pending_commit();
    test_compaction_reused_transaction_id();
    test_compaction_preserves_split_pending_transaction();
    test_sub_au_rejects_invalid_ranges();
    test_async_sub_au_flush_uses_queue();
    test_async_flush_cross_loop_does_not_block();
    test_async_byte_write_cross_loop_resume();
    test_meta_batch_overflow_rejected();
    test_unaligned_write_rmw_is_serialized();
    test_async_byte_io_and_submit_without_fsync();
    test_recovery_gap();
    test_recovery_barrier_rollover();
    test_recovery_barrier_retry();
    test_fragmented_byte_write_recovery();
    test_async_write_retry_priority();
    test_async_byte_write_reports_failed_submit();
    test_aligned_byte_write_enospc();
    test_aligned_byte_write_bounds();
    test_aligned_byte_write_batches();
    test_async_read_error_allows_reentry();
    test_aligned_byte_read_batches();
    test_flush_avoids_map_scan();
    test_coalesce_invalidates_sub_au_cache();
    test_compacted_snapshot_preserves_history_on_recovery();
    test_compaction_rollover_fence_after_open();
    test_read_coalescing_sort_and_gap_bridge();
    test_slab_holey_demotion_and_reopen();
    test_rawio_adapter_preadv_coalescing();
    test_incarnation_rejects_replacement_object();
    test_snapshot_cow_meta_growth_under_fragmented_pool();
    test_list_objects_fails_when_faulted();
    test_abandoned_direct_write_frees_space_immediately();
    test_corrupt_durable_delete_after_reuse_fails_closed();
    std::cout << "ALL TESTS PASSED!\n";
    return 0;
}
