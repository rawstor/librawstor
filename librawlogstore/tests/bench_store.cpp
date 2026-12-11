#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <random>
#include <thread>
#include <unistd.h>
#include <vector>

using namespace rawlog;
using Clock = std::chrono::steady_clock;

namespace {

[[noreturn]] void
bench_assertion_failed(const char* expression, const char* file, int line) {
    std::cerr << file << ':' << line << ": check failed: " << expression
              << '\n';
    std::abort();
}

} // namespace

#undef assert
#define assert(expression)                                                     \
    ((expression) ? static_cast<void>(0)                                       \
                  : bench_assertion_failed(#expression, __FILE__, __LINE__))

namespace {

double sec_since(Clock::time_point t0) {
    return std::chrono::duration<double>(Clock::now() - t0).count();
}

void run_suite(const std::string& label, BlockDevice* dev, uint64_t dev_bytes) {
    std::cout << "\n==========================================================="
                 "=======\n";
    std::cout << "Benchmark suite: " << label << " (" << (dev_bytes >> 20)
              << " MiB RAM)\n";
    std::cout << "============================================================="
                 "=====\n";

    StoreFormatConfig cfg;
    cfg.au_size = 4096;
    cfg.seg_aus = 1024; // 4 MiB segments
    cfg.total_bytes = dev_bytes;

    auto store = Store::format(dev, cfg);
    assert(store != nullptr);

    // 256 MiB logical object on 512 MiB device (~50% fill, then >100% turnover
    // -> triggers Threaded mode!)
    const uint32_t obj_aus = 65536; // 256 MiB
    assert(store->create_object(1, obj_aus));
    assert(store->flush());

    AlignedBuffer wbuf64k(64 * 1024, 4096);
    std::memset(wbuf64k.ptr, 0xA5, 64 * 1024);
    AlignedBuffer wbuf4k(4096, 4096);
    std::memset(wbuf4k.ptr, 0x5A, 4096);
    AlignedBuffer rbuf4k(4096, 4096);

    // 1. Sequential 64 KiB prefill (256 MiB)
    {
        auto t0 = Clock::now();
        const uint32_t ops = obj_aus / 16; // 4096 ops of 64 KiB
        for (uint32_t i = 0; i < ops; ++i) {
            *reinterpret_cast<uint32_t*>(wbuf64k.ptr) = i;
            assert(store->write(1, i * 16, wbuf64k.ptr, 16));
            if ((i & 63) == 63)
                assert(store->flush());
        }
        assert(store->flush());
        double dt = sec_since(t0);
        auto st = store->stats();
        std::cout << std::fixed << std::setprecision(1)
                  << "1. Seq 64K prefill (256 MiB, flush/64): " << (ops / dt)
                  << " IOPS, " << ((256.0) / dt) << " MiB/s | "
                  << "extent_reg=" << st.extent_regions
                  << " dense_reg=" << st.dense_regions
                  << " map_ram=" << (st.map_ram_bytes / 1024.0) << " KiB\n";
    }

    std::mt19937_64 rng(42);

    // 2. Random 4K writes WITHOUT flush (hot path + in-RAM coalescing)
    {
        const uint32_t ops = 100000;
        auto t0 = Clock::now();
        for (uint32_t i = 0; i < ops; ++i) {
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            *reinterpret_cast<uint32_t*>(wbuf4k.ptr) = i;
            assert(store->write(1, lba, wbuf4k.ptr, 1));
        }
        double dt = sec_since(t0);
        assert(store->flush());
        auto st = store->stats();
        std::cout << "2. Rand 4K write (NO flush, 100k ops):  " << (ops / dt)
                  << " IOPS, " << (ops * 4.0 / 1024.0 / dt) << " MiB/s | "
                  << "append=" << st.append_allocs
                  << " threaded=" << st.threaded_allocs << "\n";
    }

    // 3. Random 4K writes WITH group-commit flush every 64 ops (saturates ->
    // Threaded Logging!)
    {
        const uint32_t ops = 100000;
        std::vector<double> flush_us;
        flush_us.reserve(ops / 64 + 1);
        auto t0 = Clock::now();
        for (uint32_t i = 0; i < ops; ++i) {
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            *reinterpret_cast<uint32_t*>(wbuf4k.ptr) = i + 200000;
            assert(store->write(1, lba, wbuf4k.ptr, 1));
            if ((i & 63) == 63) {
                auto ft0 = Clock::now();
                assert(store->flush());
                flush_us.push_back(sec_since(ft0) * 1e6);
            }
        }
        assert(store->flush());
        double dt = sec_since(t0);
        std::sort(flush_us.begin(), flush_us.end());
        double p50 = flush_us[flush_us.size() / 2];
        double p99 = flush_us[(flush_us.size() * 99) / 100];
        auto st = store->stats();
        std::cout << "3. Rand 4K write (flush/64, 100k ops):  " << (ops / dt)
                  << " IOPS, " << (ops * 4.0 / 1024.0 / dt) << " MiB/s | "
                  << "flush p50=" << p50 << "us p99=" << p99 << "us | "
                  << "threaded=" << st.threaded_allocs
                  << " compact=" << st.meta_compactions << "\n";
    }

    // 4. Random 4K writes WITH active snapshot (CoW birth_gen/death_gen) +
    // delete_snapshot
    {
        uint64_t snap_gen = 0;
        assert(store->create_snapshot(1, snap_gen));
        assert(store->flush());

        const uint32_t ops = 50000;
        auto t0 = Clock::now();
        for (uint32_t i = 0; i < ops; ++i) {
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            *reinterpret_cast<uint32_t*>(wbuf4k.ptr) = i + 400000;
            assert(store->write(1, lba, wbuf4k.ptr, 1));
            if ((i & 63) == 63)
                assert(store->flush());
        }
        assert(store->flush());
        double dt = sec_since(t0);
        auto st_snap = store->stats();

        auto td0 = Clock::now();
        assert(store->delete_snapshot(1, snap_gen));
        assert(store->flush());
        double del_ms = sec_since(td0) * 1e3;

        std::cout << "4. Rand 4K write + active snap (50k):   " << (ops / dt)
                  << " IOPS | "
                  << "hist=" << st_snap.history_entries << " ("
                  << (st_snap.history_ram_bytes / 1024.0) << " KiB)"
                  << " | snap_delete=" << del_ms << " ms\n";
    }

    // 5. Random 4K 2PC prepare+commit (EC write-hole-free path, flush/64)
    {
        const uint32_t ops = 50000;
        auto t0 = Clock::now();
        for (uint32_t i = 0; i < ops; ++i) {
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            *reinterpret_cast<uint32_t*>(wbuf4k.ptr) = i + 600000;
            uint64_t tx = 1000000ULL + i;
            assert(store->prepare(tx, 1, lba, wbuf4k.ptr, 1));
            assert(store->commit(tx));
            if ((i & 63) == 63)
                assert(store->flush());
        }
        assert(store->flush());
        double dt = sec_since(t0);
        std::cout << "5. Rand 4K prepare+commit (flush/64):   " << (ops / dt)
                  << " IOPS, " << (ops * 4.0 / 1024.0 / dt) << " MiB/s\n";
    }

    // 6. Random 4K reads (live, QD=1 vs batched QD=64)
    {
        const uint32_t ops = 100000;
        auto t0 = Clock::now();
        for (uint32_t i = 0; i < ops; ++i) {
            uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
            assert(store->read(1, lba, rbuf4k.ptr, 1));
        }
        double dt = sec_since(t0);
        std::cout << "6a. Rand 4K read (1T, sync QD=1):       " << (ops / dt)
                  << " IOPS, " << (ops * 4.0 / 1024.0 / dt) << " MiB/s\n";
    }
    {
        const uint32_t batch = 64;
        const uint32_t batches = 1563; // ~100k ops
        AlignedBuffer bbuf(batch * 4096, 4096);
        std::vector<ReadOp> rops(batch);
        auto t0 = Clock::now();
        for (uint32_t b = 0; b < batches; ++b) {
            for (uint32_t k = 0; k < batch; ++k) {
                uint32_t lba = static_cast<uint32_t>(rng() % obj_aus);
                rops[k] = {1, lba, bbuf.bytes() + k * 4096, 1, kGenInfinity};
            }
            assert(store->read_batch(rops));
        }
        double dt = sec_since(t0);
        uint32_t total_ops = batches * batch;
        std::cout << "6b. Rand 4K read_batch (1T, QD=64):     "
                  << (total_ops / dt) << " IOPS, "
                  << (total_ops * 4.0 / 1024.0 / dt) << " MiB/s\n";
    }
    // 6c. Multi-threaded parallel read_batch (4T and 8T, QD=64 per thread)
    for (int nthreads : {4, 8}) {
        const uint32_t batch = 64;
        const uint32_t batches_per_t = 800; // 51.2k ops per thread
        auto t0 = Clock::now();
        std::vector<std::thread> threads;
        for (int t = 0; t < nthreads; ++t) {
            threads.emplace_back([&, t]() {
                std::mt19937_64 trng(5000 + t);
                AlignedBuffer bbuf(batch * 4096, 4096);
                std::vector<ReadOp> rops(batch);
                for (uint32_t b = 0; b < batches_per_t; ++b) {
                    for (uint32_t k = 0; k < batch; ++k) {
                        uint32_t lba = static_cast<uint32_t>(trng() % obj_aus);
                        rops[k] = {
                            1, lba, bbuf.bytes() + k * 4096, 1, kGenInfinity
                        };
                    }
                    assert(store->read_batch(rops));
                }
            });
        }
        for (auto& th : threads)
            th.join();
        double dt = sec_since(t0);
        uint64_t total_ops =
            static_cast<uint64_t>(nthreads) * batches_per_t * batch;
        std::cout << "6c. Rand 4K read_batch (" << nthreads
                  << "T, QD=64):     " << (total_ops / dt) << " IOPS, "
                  << (total_ops * 4.0 / 1024.0 / dt) << " MiB/s\n";
    }

    // 7. Multi-threaded write scaling (4T, 8T) — NO flush & flush/64
    for (int nthreads : {4, 8}) {
        const uint32_t ops_per_t = 25000;
        auto t0 = Clock::now();
        std::vector<std::thread> threads;
        for (int t = 0; t < nthreads; ++t) {
            threads.emplace_back([&, t]() {
                std::mt19937_64 trng(7000 + t);
                AlignedBuffer wb(4096, 4096);
                std::memset(wb.ptr, 0x33 + t, 4096);
                for (uint32_t i = 0; i < ops_per_t; ++i) {
                    uint32_t lba = static_cast<uint32_t>(trng() % obj_aus);
                    *reinterpret_cast<uint32_t*>(wb.ptr) = i;
                    assert(store->write(1, lba, wb.ptr, 1));
                }
            });
        }
        for (auto& th : threads)
            th.join();
        double dt = sec_since(t0);
        assert(store->flush());
        uint64_t total_ops = static_cast<uint64_t>(nthreads) * ops_per_t;
        std::cout << "7a. Rand 4K write (" << nthreads
                  << "T, NO flush):       " << (total_ops / dt) << " IOPS, "
                  << (total_ops * 4.0 / 1024.0 / dt) << " MiB/s\n";
    }

    for (int nthreads : {4, 8}) {
        const uint32_t ops_per_t = 15000;
        auto t0 = Clock::now();
        std::vector<std::thread> threads;
        for (int t = 0; t < nthreads; ++t) {
            threads.emplace_back([&, t]() {
                std::mt19937_64 trng(8000 + t);
                AlignedBuffer wb(4096, 4096);
                std::memset(wb.ptr, 0x44 + t, 4096);
                for (uint32_t i = 0; i < ops_per_t; ++i) {
                    uint32_t lba = static_cast<uint32_t>(trng() % obj_aus);
                    *reinterpret_cast<uint32_t*>(wb.ptr) = i;
                    assert(store->write(1, lba, wb.ptr, 1));
                    if ((i & 63) == 63)
                        assert(store->flush());
                }
            });
        }
        for (auto& th : threads)
            th.join();
        assert(store->flush());
        double dt = sec_since(t0);
        uint64_t total_ops = static_cast<uint64_t>(nthreads) * ops_per_t;
        std::cout << "7b. Rand 4K write (" << nthreads
                  << "T, flush/64):       " << (total_ops / dt) << " IOPS, "
                  << (total_ops * 4.0 / 1024.0 / dt) << " MiB/s\n";
    }

    // 8. Mixed concurrent workload: 6 readers (QD=16) + 2 writers (flush/64)
    {
        std::atomic<bool> stop{false};
        std::atomic<uint64_t> r_ops{0};
        std::atomic<uint64_t> w_ops{0};
        auto t0 = Clock::now();
        std::vector<std::thread> readers;
        for (int t = 0; t < 6; ++t) {
            readers.emplace_back([&, t]() {
                std::mt19937_64 trng(9100 + t);
                AlignedBuffer bbuf(16 * 4096, 4096);
                std::vector<ReadOp> rops(16);
                while (!stop.load(std::memory_order_relaxed)) {
                    for (int k = 0; k < 16; ++k) {
                        uint32_t lba = static_cast<uint32_t>(trng() % obj_aus);
                        rops[k] = {
                            1, lba, bbuf.bytes() + k * 4096, 1, kGenInfinity
                        };
                    }
                    assert(store->read_batch(rops));
                    r_ops.fetch_add(16, std::memory_order_relaxed);
                }
            });
        }
        std::vector<std::thread> writers;
        for (int t = 0; t < 2; ++t) {
            writers.emplace_back([&, t]() {
                std::mt19937_64 trng(9500 + t);
                AlignedBuffer wb(4096, 4096);
                for (uint32_t i = 0; i < 15000; ++i) {
                    uint32_t lba = static_cast<uint32_t>(trng() % obj_aus);
                    *reinterpret_cast<uint32_t*>(wb.ptr) = i;
                    assert(store->write(1, lba, wb.ptr, 1));
                    if ((i & 63) == 63)
                        assert(store->flush());
                    w_ops.fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        for (auto& th : writers)
            th.join();
        stop.store(true, std::memory_order_relaxed);
        for (auto& th : readers)
            th.join();
        assert(store->flush());
        double dt = sec_since(t0);
        std::cout << "8. Mixed 6R(QD16)+2W(flush/64):         "
                  << "R=" << (r_ops.load() / dt) << " IOPS, "
                  << "W=" << (w_ops.load() / dt) << " IOPS\n";
    }

    auto st = store->stats();
    std::cout << "   RAM footprint (256 MiB obj / 512 MiB dev): "
              << "map=" << (st.map_ram_bytes / 1024.0) << " KiB "
              << "(extent_reg=" << st.extent_regions
              << ", dense_reg=" << st.dense_regions << "), "
              << "bitmap+segs=" << (st.bitmap_ram_bytes / 1024.0) << " KiB, "
              << "meta_segs=" << st.meta_segments
              << " (compactions=" << st.meta_compactions
              << ", dense_comp=" << st.dense_compactions << ")\n";

    // 7. Mount / Recovery time (Store::open)
    store.reset();
    {
        auto t0 = Clock::now();
        auto reopened = Store::open(dev);
        assert(reopened != nullptr);
        double ms = sec_since(t0) * 1e3;
        std::cout << "7. Cold mount / meta-log replay:        " << ms
                  << " ms\n";
    }
}

} // namespace

int main(int argc, char** argv) {
    const uint64_t dev_bytes = 512ULL << 20; // 512 MiB

    if (argc >= 2) {
        const std::string dev_path = argv[1];
        IoUringDevice dev(dev_path, dev_bytes, /*direct_io=*/true, 256);
        std::string mode = dev.direct_io() ? "O_DIRECT" : "buffered";

        // Prefill entire 512 MiB test range so brd lazily-allocated pages are
        // faulted in before measurement
        {
            AlignedBuffer z(4ULL << 20, 4096);
            std::memset(z.ptr, 0, 4ULL << 20);
            for (uint64_t off = 0; off < dev_bytes; off += (4ULL << 20)) {
                assert(dev.pwrite_exact(off, z.ptr, 4ULL << 20));
            }
            assert(dev.flush());
        }

        run_suite(
            "IoUringDevice (" + dev_path + ", " + mode + ", prefilled)", &dev,
            dev_bytes
        );
        return 0;
    }

    // Suite A: Pure in-RAM software path (no kernel syscalls)
    {
        MemBlockDevice mem_dev(dev_bytes);
        run_suite(
            "MemBlockDevice (pure RAM software-path)", &mem_dev, dev_bytes
        );
    }

    // Suite B: io_uring on a unique temporary-directory file
    {
        const char* tmpdir = std::getenv("TMPDIR");
        std::string pattern = std::string(tmpdir != nullptr ? tmpdir : "/tmp") +
                              "/rawlogstore-bench-XXXXXX";
        std::vector<char> dir_buf(pattern.begin(), pattern.end());
        dir_buf.push_back('\0');
        char* dir = ::mkdtemp(dir_buf.data());
        assert(dir != nullptr);
        const std::string path = std::string(dir) + "/store.img";
        {
            IoUringDevice uring_dev(path, dev_bytes, /*direct_io=*/true, 256);
            std::string mode =
                uring_dev.direct_io() ? "O_DIRECT" : "buffered tmpfs";
            run_suite(
                "IoUringDevice (temporary file, " + mode + ")", &uring_dev,
                dev_bytes
            );
        }
        ::unlink(path.c_str());
        ::rmdir(dir);
    }

    return 0;
}
