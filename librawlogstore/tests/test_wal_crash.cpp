#undef NDEBUG
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include "store_internal.hpp"
#include "test_devices.hpp"

#include <rawio/queue.hpp>
#include <rawstd/coro.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <thread>
#include <vector>
#include <xxhash.h>

using namespace rawlog;
using rawlog::detail::compute_batch_hash;
using rawlog::detail::decode_meta_batch;
using rawlog::detail::DecodedMetaBatch;

namespace {

uint64_t compute_sb_checksum(const Superblock& sb) {
    Superblock tmp = sb;
    tmp.checksum = 0;
    return XXH3_64bits(&tmp, sizeof(tmp));
}

std::vector<uint8_t> make_pattern(size_t bytes, uint64_t seed) {
    std::vector<uint8_t> out(bytes);
    uint64_t x = seed ^ 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < bytes; ++i) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out[i] = static_cast<uint8_t>(x & 0xFFu);
    }
    return out;
}

bool read_sb(MockBlockDevice& dev, int slot, Superblock& out) {
    std::vector<uint8_t> blk(block_align);
    if (!dev.pread_exact(
            static_cast<uint64_t>(slot) * block_align, blk.data(), block_align
        ))
        return false;
    std::memcpy(&out, blk.data(), sizeof(out));
    return true;
}

void write_sb_raw(MockBlockDevice& dev, int slot, const Superblock& sb) {
    std::vector<uint8_t> blk(block_align, 0);
    std::memcpy(blk.data(), &sb, sizeof(sb));
    assert(dev.pwrite_exact(
        static_cast<uint64_t>(slot) * block_align, blk.data(), block_align
    ));
}

uint64_t seg_offset(const Superblock& sb, uint32_t seg_id) {
    return sb.data_offset +
           static_cast<uint64_t>(seg_id) * sb.seg_aus * sb.au_size;
}

// Mock device that can inject EIO specifically on flush() (simulating
// PostgreSQL fsyncgate: EIO on fsync/RWF_DSYNC).
class FsyncFailDevice final : public MockBlockDevice {
public:
    explicit FsyncFailDevice(uint64_t size_bytes) : mem_(size_bytes) {}

    uint64_t size() const override { return mem_.size(); }

    bool pread_exact(uint64_t offset, void* buf, size_t len) override {
        return mem_.pread_exact(offset, buf, len);
    }

    bool pwrite_exact(uint64_t offset, const void* buf, size_t len) override {
        if (fail_writes.load(std::memory_order_acquire))
            return false;
        return mem_.pwrite_exact(offset, buf, len);
    }

    bool flush() override {
        if (fail_fsync.load(std::memory_order_acquire))
            return false;
        return mem_.flush();
    }

    std::atomic<bool> fail_fsync{false};
    std::atomic<bool> fail_writes{false};

private:
    MemBlockDevice mem_;
};

// 1. SQLite non-PSOW / InnoDB / XFS: 512-byte sector torn writes inside 4 KiB
// superblock and MetaBatch blocks.
void test_torn_512b_superblock_and_meta_batch() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 32));
    auto v1 = make_pattern(4096, 101);
    auto v2 = make_pattern(4096, 202);
    assert(store->write_bytes(1, 0, v1.data(), v1.size()));
    assert(store->flush());
    store.reset();

    // Part A: tear the newer superblock at every 512B boundary (1..7 sectors).
    Superblock sb0{}, sb1{};
    assert(read_sb(dev, 0, sb0) && read_sb(dev, 1, sb1));
    int newer = (sb1.sb_seqno > sb0.sb_seqno) ? 1 : 0;
    int older = 1 - newer;
    std::vector<uint8_t> orig_newer(block_align);
    assert(dev.pread_exact(
        static_cast<uint64_t>(newer) * block_align, orig_newer.data(),
        block_align
    ));

    for (size_t cut = 512; cut < block_align; cut += 512) {
        std::vector<uint8_t> torn = orig_newer;
        std::memset(torn.data() + cut, 0xA5, block_align - cut);
        // Also flip a byte inside the header if cut == 512 doesn't touch it
        // (Superblock is < 512 bytes, so tearing sectors 1..7 tests the tail;
        // also test tearing at byte 64 inside the header).
        if (cut == 512) {
            std::memset(torn.data() + 64, 0x5A, 64);
        }
        assert(dev.pwrite_exact(
            static_cast<uint64_t>(newer) * block_align, torn.data(), block_align
        ));

        OpenStatus st = OpenStatus::Ok;
        auto rec = TestStore::open(&dev, &st);
        assert(rec && st == OpenStatus::Ok);
        std::vector<uint8_t> got(4096);
        assert(rec->read_bytes(1, 0, got.data(), got.size()) && got == v1);
        rec.reset();

        // Restore newer SB for next iteration.
        assert(dev.pwrite_exact(
            static_cast<uint64_t>(newer) * block_align, orig_newer.data(),
            block_align
        ));
    }

    // Tear BOTH superblocks -> must fail closed with Corrupt.
    {
        std::vector<uint8_t> orig_older(block_align);
        assert(dev.pread_exact(
            static_cast<uint64_t>(older) * block_align, orig_older.data(),
            block_align
        ));
        std::vector<uint8_t> bad0 = orig_newer;
        std::vector<uint8_t> bad1 = orig_older;
        bad0[16] ^= 0xFF;
        bad1[16] ^= 0xFF;
        assert(dev.pwrite_exact(
            static_cast<uint64_t>(newer) * block_align, bad0.data(), block_align
        ));
        assert(dev.pwrite_exact(
            static_cast<uint64_t>(older) * block_align, bad1.data(), block_align
        ));
        OpenStatus st = OpenStatus::Ok;
        assert(TestStore::open(&dev, &st) == nullptr);
        assert(st == OpenStatus::Corrupt);
        assert(dev.pwrite_exact(
            static_cast<uint64_t>(newer) * block_align, orig_newer.data(),
            block_align
        ));
        assert(dev.pwrite_exact(
            static_cast<uint64_t>(older) * block_align, orig_older.data(),
            block_align
        ));
    }

    // Part B: 512B torn MetaBatch at tail -> atomic rejection, v1 survives.
    {
        auto s = TestStore::open(&dev);
        assert(s);
        // Write 96 non-contiguous blocks (with 1-AU gaps) so each becomes its
        // own MetaRecord (96 * 40 = 3840 bytes > 3584 bytes, spanning all 8
        // 512-byte sectors of the 4 KiB meta batch).
        assert(s->create_object(2, 256));
        assert(s->flush());
        for (uint32_t i = 0; i < 96; ++i) {
            assert(s->write_bytes(2, (i * 2) * 4096ULL, v2.data(), v2.size()));
        }
        assert(s->write_bytes(1, 0, v2.data(), v2.size()));
        assert(s->flush());
        s.reset();

        Superblock sb{};
        assert(read_sb(dev, newer, sb));
        const uint32_t seg_bytes = sb.seg_aus * sb.au_size;
        std::vector<uint8_t> seg(seg_bytes);
        assert(dev.pread_exact(
            seg_offset(sb, sb.meta_tail_seg), seg.data(), seg_bytes
        ));
        // Find the last valid batch in the tail segment.
        uint32_t pos = 0;
        uint32_t last_pos = 0;
        uint32_t last_bytes = 0;
        uint64_t lsn = sb.meta_tail_lsn;
        while (pos + block_align <= seg_bytes) {
            DecodedMetaBatch b;
            if (!decode_meta_batch(
                    seg.data(), seg_bytes, pos, lsn, sb.journal_seed, b
                ))
                break;
            last_pos = pos;
            last_bytes = b.hdr.total_bytes;
            pos += b.hdr.total_bytes;
            ++lsn;
        }
        assert(last_pos > 0 && last_bytes >= block_align);
        std::vector<uint8_t> orig_batch(
            seg.begin() + last_pos, seg.begin() + last_pos + last_bytes
        );

        for (size_t cut = 512; cut < last_bytes; cut += 512) {
            MemBlockDevice torn_dev = dev;
            std::vector<uint8_t> torn = orig_batch;
            std::memset(torn.data() + cut, 0xEE, last_bytes - cut);
            assert(torn_dev.pwrite_exact(
                seg_offset(sb, sb.meta_tail_seg) + last_pos, torn.data(),
                last_bytes
            ));
            OpenStatus st = OpenStatus::Ok;
            auto rec = TestStore::open(&torn_dev, &st);
            assert(rec && st == OpenStatus::Ok);
            std::vector<uint8_t> got(4096);
            assert(rec->read_bytes(1, 0, got.data(), got.size()) && got == v1);
        }
    }

    std::cout << "[PASS] test_torn_512b_superblock_and_meta_batch\n";
}

// 2. ZFS / Btrfs / TigerBeetle: superblock slot-parity (misdirected write),
// field corruption, and newer-SB pointing to corrupt meta_tail_seg.
void test_superblock_corruption_and_misdirected_slot() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16));
    auto v1 = make_pattern(4096, 303);
    assert(store->write_bytes(1, 0, v1.data(), v1.size()));
    assert(store->flush());
    store.reset();

    Superblock sb0{}, sb1{};
    assert(read_sb(dev, 0, sb0) && read_sb(dev, 1, sb1));
    assert((sb0.sb_seqno & 1) == 0);
    assert((sb1.sb_seqno & 1) == 1);

    // Case A: Misdirected write — copy valid odd sb1 into slot 0 and corrupt
    // slot 1. Slot 0 must be rejected because its seqno parity doesn't match.
    {
        MemBlockDevice bad = dev;
        write_sb_raw(bad, 0, sb1);
        Superblock corrupt = sb1;
        corrupt.checksum ^= 1;
        write_sb_raw(bad, 1, corrupt);
        OpenStatus st = OpenStatus::Ok;
        assert(TestStore::open(&bad, &st) == nullptr);
        assert(st == OpenStatus::Corrupt);
    }

    // Case B: Misdirected write of odd sb1 into slot 0 while slot 1 stays
    // valid — open() ignores wrong-parity slot 0 and opens using slot 1.
    {
        MemBlockDevice mixed = dev;
        Superblock high_odd = sb1;
        high_odd.sb_seqno = sb1.sb_seqno + 100; // still odd!
        high_odd.checksum = compute_sb_checksum(high_odd);
        write_sb_raw(mixed, 0, high_odd);
        OpenStatus st = OpenStatus::Ok;
        auto rec = TestStore::open(&mixed, &st);
        assert(rec && st == OpenStatus::Ok);
        std::vector<uint8_t> got(4096);
        assert(rec->read_bytes(1, 0, got.data(), got.size()) && got == v1);
    }

    // Case C: Newer SB has valid checksum & parity, but meta_tail_seg points
    // to a zeroed segment with meta_tail_lsn > 1 -> must fail closed.
    {
        MemBlockDevice bad = dev;
        Superblock forged = sb0;
        forged.sb_seqno = std::max(sb0.sb_seqno, sb1.sb_seqno) + 2;
        if ((forged.sb_seqno & 1) != 0)
            forged.sb_seqno += 1;
        forged.meta_tail_seg = 5; // untouched zeroed segment
        forged.meta_tail_lsn = 10;
        forged.checksum = compute_sb_checksum(forged);
        write_sb_raw(bad, 0, forged);
        OpenStatus st = OpenStatus::Ok;
        assert(TestStore::open(&bad, &st) == nullptr);
        assert(st == OpenStatus::Corrupt);
    }

    std::cout << "[PASS] test_superblock_corruption_and_misdirected_slot\n";
}

// 3. ext4 / XFS / Btrfs: corrupt, self-loop, cyclic, and OOB LINK_NEXT_SEG.
void test_corrupt_and_cyclic_link_next_seg() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16));

    // Roll the meta-log across at least 2 segments (64 blocks per seg).
    for (int i = 0; i < 70; ++i) {
        auto blk = make_pattern(4096, 1000 + i);
        assert(
            store->write_bytes(1, (i % 8) * 4096ULL, blk.data(), blk.size())
        );
        assert(store->flush());
    }
    assert(store->stats().meta_segments >= 2);
    store.reset();

    Superblock sb0{}, sb1{}, sb{};
    assert(read_sb(dev, 0, sb0) && read_sb(dev, 1, sb1));
    sb = (sb1.sb_seqno > sb0.sb_seqno) ? sb1 : sb0;

    // Locate the LINK_NEXT_SEG batch in the tail segment.
    const uint32_t seg_bytes = sb.seg_aus * sb.au_size;
    std::vector<uint8_t> seg(seg_bytes);
    assert(
        dev.pread_exact(seg_offset(sb, sb.meta_tail_seg), seg.data(), seg_bytes)
    );
    uint32_t pos = 0;
    uint32_t link_pos = UINT32_MAX;
    uint64_t lsn = sb.meta_tail_lsn;
    MetaBatchHeader link_hdr{};
    MetaRecord link_rec{};
    while (pos + block_align <= seg_bytes) {
        DecodedMetaBatch b;
        if (!decode_meta_batch(
                seg.data(), seg_bytes, pos, lsn, sb.journal_seed, b
            ))
            break;
        if (b.hdr.flags == batch_flag_normal && b.hdr.record_count == 1 &&
            static_cast<MetaOp>(b.recs[0].op) == MetaOp::LINK_NEXT_SEG) {
            link_pos = pos;
            link_hdr = b.hdr;
            link_rec = b.recs[0];
            break;
        }
        pos += b.hdr.total_bytes;
        ++lsn;
    }
    assert(link_pos != UINT32_MAX);

    auto reject_link = [&](std::vector<MetaRecord> records) {
        MemBlockDevice bad = dev;
        MetaBatchHeader h = link_hdr;
        h.record_count = records.size();
        const size_t bytes = records.size() * sizeof(MetaRecord);
        h.header_and_body_hash =
            compute_batch_hash(sb.journal_seed, h, records.data(), bytes);
        std::vector<uint8_t> blk(block_align, 0);
        std::memcpy(blk.data(), &h, sizeof(h));
        std::memcpy(blk.data() + sizeof(h), records.data(), bytes);
        assert(bad.pwrite_exact(
            seg_offset(sb, sb.meta_tail_seg) + link_pos, blk.data(), block_align
        ));
        OpenStatus st = OpenStatus::Ok;
        assert(TestStore::open(&bad, &st) == nullptr);
        assert(st == OpenStatus::Corrupt);
    };

    // Reject self-loops and out-of-range IDs even if the low bits are valid.
    for (uint64_t target :
         {uint64_t{sb.meta_tail_seg}, uint64_t{sb.total_segments},
          link_rec.aux0 | (uint64_t{1} << 32)}) {
        MetaRecord forged = link_rec;
        forged.aux0 = target;
        reject_link({forged});
    }

    // A segment link must occupy its own batch.
    reject_link({link_rec, link_rec});

    // Zeroed LINK_NEXT_SEG block -> must not loop or crash; either
    // recovers valid prefix of seg0 cleanly or fails closed.
    {
        MemBlockDevice bad = dev;
        std::vector<uint8_t> zeros(block_align, 0);
        assert(bad.pwrite_exact(
            seg_offset(sb, sb.meta_tail_seg) + link_pos, zeros.data(),
            block_align
        ));
        OpenStatus st = OpenStatus::Ok;
        auto rec = TestStore::open(&bad, &st);
        if (rec) {
            assert(st == OpenStatus::Ok);
            std::vector<uint8_t> got(4096);
            assert(rec->read_bytes(1, 0, got.data(), got.size()));
        } else {
            assert(st == OpenStatus::Corrupt);
        }
    }

    std::cout << "[PASS] test_corrupt_and_cyclic_link_next_seg\n";
}

// 4. PostgreSQL fsyncgate: EIO on fsync must fault the store permanently
// (never silently succeed on retry after kernel clears AS_EIO).
void test_fsyncgate_eio_faults_store_permanently() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    FsyncFailDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16));

    auto v1 = make_pattern(4096, 401);
    auto v2 = make_pattern(4096, 402);
    auto v3 = make_pattern(4096, 403);
    assert(store->write_bytes(1, 0, v1.data(), v1.size()));
    assert(store->flush());

    // Arm EIO on fsync, write v2, flush -> must fail and fault store.
    dev.fail_fsync.store(true, std::memory_order_release);
    assert(store->write_bytes(1, 0, v2.data(), v2.size()));
    assert(!store->flush());

    // Disarm EIO (simulating kernel clearing AS_EIO after first fsync).
    dev.fail_fsync.store(false, std::memory_order_release);

    // Every mutating / metadata operation on the faulted store must fail.
    assert(!store->flush());
    assert(!store->write_bytes(1, 4096, v3.data(), v3.size()));
    uint64_t snap = 0;
    assert(!store->create_snapshot(1, snap));
    assert(!store->delete_object(1));
    std::vector<uint32_t> objs;
    assert(!store->list_objects(objs));
    store.reset();

    // Reopen must succeed cleanly and recover an atomic state (v1 or v2),
    // and accept new writes cleanly.
    auto rec = TestStore::open(&dev);
    assert(rec);
    std::vector<uint8_t> got(4096);
    assert(rec->read_bytes(1, 0, got.data(), got.size()));
    assert(got == v1 || got == v2);
    assert(rec->write_bytes(1, 4096, v3.data(), v3.size()));
    assert(rec->flush());
    rec.reset();

    auto rec2 = TestStore::open(&dev);
    assert(rec2);
    assert(rec2->read_bytes(1, 4096, got.data(), got.size()) && got == v3);

    std::cout << "[PASS] test_fsyncgate_eio_faults_store_permanently\n";
}

// 5. Btrfs / ZFS ENOSPC wedge: fill pool to ENOSPC with snapshots -> crash ->
// reopen -> delete snapshots & object -> flush -> write again.
void check_enospc_crash_reopen_delete_reclaim(bool persist_fill) {
    StoreFormatConfig cfg{4096, 64, 4ULL << 20}; // 16 segments (1024 AUs)
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(
        store && store->create_object(1, 512) && store->create_object(2, 512)
    );
    assert(store->flush());

    auto blk = make_pattern(4096, 501);
    // Snapshot generation zero is valid. Persist it before filling the pool.
    for (uint32_t i = 0; i < 65; ++i)
        assert(store->write_bytes(2, i * 4096ULL, blk.data(), blk.size()));
    assert(store->flush());
    uint64_t snap1 = 0;
    assert(store->create_snapshot(2, snap1));
    assert(store->flush());

    auto fill = [&](uint32_t id, uint32_t begin, uint32_t end) {
        for (uint32_t i = begin; i < end; ++i) {
            auto result =
                store->write_bytes(id, i * 4096ULL, blk.data(), blk.size());
            if (!result) {
                assert(result.error == ENOSPC);
                return true;
            }
        }
        return false;
    };
    assert(fill(2, 65, 400) || fill(1, 0, 512));

    // A crash can discard staged writes and leave space available on reopen.
    // Also exercise a durable full pool where deletion must free space.
    if (persist_fill)
        assert(store->flush());
    auto crashed = dev.simulate_clean_power_loss();
    store.reset();

    auto rec = TestStore::open(crashed.get());
    assert(rec);

    if (persist_fill) {
        auto result =
            rec->write_bytes(1, 511 * 4096ULL, blk.data(), blk.size());
        assert(result.error == ENOSPC);
    }
    assert(rec->list_snapshots(2) == std::vector<uint64_t>{snap1});
    assert(rec->delete_snapshot(2, snap1));
    assert(rec->list_snapshots(2).empty());
    assert(rec->delete_object(2));
    assert(rec->flush());

    // Now we must be able to write new data to object 1 and recover it.
    auto fresh = make_pattern(4096, 999);
    for (uint32_t i = 480; i < 512; ++i) {
        assert(rec->write_bytes(1, i * 4096ULL, fresh.data(), fresh.size()));
    }
    assert(rec->flush());
    rec.reset();

    auto rec2 = TestStore::open(crashed.get());
    assert(rec2);
    std::vector<uint8_t> got(4096);
    for (uint32_t i = 480; i < 512; ++i) {
        assert(rec2->read_bytes(1, i * 4096ULL, got.data(), got.size()));
        assert(got == fresh);
    }
}

void test_enospc_crash_reopen_delete_reclaim() {
    check_enospc_crash_reopen_delete_reclaim(false);
    check_enospc_crash_reopen_delete_reclaim(true);
    std::cout << "[PASS] test_enospc_crash_reopen_delete_reclaim\n";
}

// 6. PostgreSQL pg_wal recycle / RocksDB / ext4: recycle a meta-segment across
// compaction cycles (same journal_seed_), then crash mid-segment while stale
// valid batches from the earlier cycle still sit in the tail.
void test_recycled_meta_segment_stale_batches_same_seed() {
    StoreFormatConfig cfg{4096, 64, 4ULL << 20}; // small 16-seg pool
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16));
    assert(store->flush());

    std::vector<uint8_t> expected(4096);
    // Run enough flushes to cycle through many meta segments and trigger
    // multiple compactions so early meta segments are freed and reused.
    for (int i = 0; i < 600; ++i) {
        expected = make_pattern(4096, 2000 + i);
        assert(store->write_bytes(1, 0, expected.data(), expected.size()));
        assert(store->flush());
    }
    assert(store->stats().meta_compactions >= 5);

    // Write one more wave and simulate a crash (both clean and partial).
    auto next_v = make_pattern(4096, 9999);
    assert(store->write_bytes(1, 0, next_v.data(), next_v.size()));
    auto crashed = dev.simulate_clean_power_loss();
    store.reset();

    OpenStatus st = OpenStatus::Ok;
    auto rec = TestStore::open(crashed.get(), &st);
    assert(rec && st == OpenStatus::Ok);
    std::vector<uint8_t> got(4096);
    assert(rec->read_bytes(1, 0, got.data(), got.size()) && got == expected);

    std::cout << "[PASS] test_recycled_meta_segment_stale_batches_same_seed\n";
}

// 7. XFS / PostgreSQL crash-loop: 5 consecutive crashes during open() /
// write_recovery_barrier(), including rollover on the last block of a segment.
void test_repeated_recovery_crashes_with_rollover() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16));

    // Leave only the link block free. Recovery must persist the new
    // segment head before publishing the link in the old segment.
    std::vector<uint8_t> last_durable;
    for (uint32_t i = 0; i < cfg.seg_aus - 1; ++i) {
        last_durable = make_pattern(4096, 3000 + i);
        assert(
            store->write_bytes(1, 0, last_durable.data(), last_durable.size())
        );
        assert(store->flush());
    }
    assert(store->stats().meta_segments == 1);
    auto cur_disk = dev.simulate_clean_power_loss();
    store.reset();

    // Alternate losing the head and losing the link. Keep the final link
    // to exercise reopening a fully published recovery barrier as well.
    for (int round = 0; round < 5; ++round) {
        std::unique_ptr<FaultInjectDevice> next_crash;
        int writes = 0;
        cur_disk->before_flush = [&]() {
            if (!cur_disk->pending_write_count())
                return;
            ++writes;
            const int crash_at = round == 4 ? 2 : 1 + round % 2;
            if (writes == crash_at) {
                next_crash = cur_disk->simulate_power_loss([round](size_t) {
                    return round == 4;
                });
            }
        };
        auto rec = TestStore::open(cur_disk.get());
        assert(rec);
        std::vector<uint8_t> got(4096);
        assert(
            rec->read_bytes(1, 0, got.data(), got.size()) && got == last_durable
        );
        assert(writes == 2 && next_crash);
        assert(rec->stats().meta_segments == 2);
        rec.reset();
        cur_disk = std::move(next_crash);
    }

    // Final clean open + new write + flush + reopen.
    cur_disk->before_flush = nullptr;
    auto final_store = TestStore::open(cur_disk.get());
    assert(final_store && final_store->stats().meta_segments == 2);
    std::vector<uint8_t> got(4096);
    assert(
        final_store->read_bytes(1, 0, got.data(), got.size()) &&
        got == last_durable
    );
    auto v_after = make_pattern(4096, 5555);
    assert(final_store->write_bytes(1, 0, v_after.data(), v_after.size()));
    assert(final_store->flush());
    final_store.reset();

    auto verify = TestStore::open(cur_disk.get());
    assert(verify);
    assert(verify->read_bytes(1, 0, got.data(), got.size()) && got == v_after);

    std::cout << "[PASS] test_repeated_recovery_crashes_with_rollover\n";
}

// 8. ZFS / ext4 revoke + our two-barrier proactive reclaim under crash
// injection on >=128 KiB aligned direct writes.
void test_proactive_two_barrier_reclaim_crash_safety() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20}; // 16 MiB pool (64 segs)
    FaultInjectDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 1024)); // 4 MiB object
    assert(store->flush());

    // 4K-aligned 128 KiB buffer so write_bytes takes write_large_direct_bytes.
    AlignedBuffer buf(128 * 1024, block_align);
    std::mt19937_64 rng(777);
    unsigned checked_crashes = 0;
    uint32_t submitted = 0;

    auto recovered_prefix = [&](std::unique_ptr<FaultInjectDevice> snap) {
        OpenStatus st = OpenStatus::Ok;
        auto rec = TestStore::open(snap.get(), &st);
        assert(rec && st == OpenStatus::Ok);
        // Each write uses its one-based sequence as the fill byte. All
        // slots must describe the same prefix of the round-robin writes.
        std::array<uint8_t, 32> recovered{};
        std::vector<uint8_t> got(128 * 1024);
        for (uint32_t slot = 0; slot < 32; ++slot) {
            uint64_t slot_off = static_cast<uint64_t>(slot) * got.size();
            assert(rec->read_bytes(1, slot_off, got.data(), got.size()));
            const uint8_t expected = got[0];
            recovered[slot] = expected;
            assert(std::all_of(got.begin(), got.end(), [expected](uint8_t b) {
                return b == expected;
            }));
        }
        const uint32_t last =
            *std::max_element(recovered.begin(), recovered.end());
        assert(last <= submitted);
        std::array<uint8_t, 32> prefix{};
        for (uint32_t i = 0; i < last; ++i)
            prefix[i % prefix.size()] = i + 1;
        assert(recovered == prefix);
        return last;
    };
    uint32_t durable = 0;
    dev.before_flush = [&]() {
        if (checked_crashes >= 24 || dev.pending_write_count() == 0)
            return;
        const auto persisted =
            recovered_prefix(dev.simulate_clean_power_loss());
        // The first barrier commits this batch. Its entire prefix must
        // survive before the retirement proof is submitted.
        assert(persisted == (checked_crashes % 2 ? submitted : durable));
        durable = persisted;
        const auto last = recovered_prefix(dev.simulate_power_loss(rng));
        assert(last >= durable);
        ++checked_crashes;
    };

    // Overwrite 128 KiB chunks repeatedly (> 24 MiB total > 16 MiB pool) to
    // force proactive two-barrier quarantine reclaim multiple times.
    std::array<uint8_t, 32> expected_slot{};
    for (uint32_t wave = 0; wave < 200; ++wave) {
        submitted = wave + 1;
        uint8_t val = static_cast<uint8_t>(submitted);
        std::memset(buf.ptr, val, buf.size);
        uint32_t slot = wave % 32;
        uint64_t off = static_cast<uint64_t>(slot) * (128ULL * 1024);
        assert(store->write_bytes(1, off, buf.ptr, buf.size));
        // Two overwrites retire one segment. Neither barrier should
        // fire on the first overwrite, and both must run on the second.
        if (wave == 32)
            assert(checked_crashes == 0);
        if (wave == 33)
            assert(checked_crashes == 2 && durable == submitted);
        expected_slot[slot] = val;
    }
    dev.before_flush = nullptr;
    assert(store->flush());
    assert(checked_crashes == 24);
    store.reset();

    auto rec = TestStore::open(&dev);
    assert(rec);
    std::vector<uint8_t> final_got(128 * 1024);
    for (uint32_t slot = 0; slot < 32; ++slot) {
        uint64_t slot_off = static_cast<uint64_t>(slot) * final_got.size();
        assert(
            rec->read_bytes(1, slot_off, final_got.data(), final_got.size())
        );
        assert(
            std::all_of(
                final_got.begin(), final_got.end(),
                [exp = expected_slot[slot]](uint8_t b) { return b == exp; }
            )
        );
    }
    std::cout << "[PASS] test_proactive_two_barrier_reclaim_crash_safety "
                 "(crashes="
              << checked_crashes << ")\n";
}

// 9. PostgreSQL / XFS counter wrap: recovery_epoch == UINT32_MAX must fail
// closed instead of wrapping to 0.
void test_recovery_epoch_overflow_fails_closed() {
    StoreFormatConfig cfg{4096, 64, 8ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto store = TestStore::format(&dev, cfg);
    assert(store && store->create_object(1, 16));
    auto v1 = make_pattern(4096, 808);
    assert(store->write_bytes(1, 0, v1.data(), v1.size()));
    assert(store->flush());
    store.reset();

    // Patch both superblocks to recovery_epoch = UINT32_MAX with valid
    // checksums. Since last batch was a normal PUT (not an empty barrier),
    // open() needs write_recovery_barrier() and must refuse epoch overflow.
    for (int slot = 0; slot < 2; ++slot) {
        Superblock sb{};
        assert(read_sb(dev, slot, sb));
        sb.recovery_epoch = UINT32_MAX;
        sb.checksum = compute_sb_checksum(sb);
        write_sb_raw(dev, slot, sb);
    }

    OpenStatus st = OpenStatus::Ok;
    assert(TestStore::open(&dev, &st) == nullptr);
    assert(st != OpenStatus::Ok);

    std::cout << "[PASS] test_recovery_epoch_overflow_fails_closed\n";
}

// 10. Concurrent flushes on a real device with the selected RawIO backend.
void test_rawio_concurrent_same_and_cross_queue_flush() {
    TestTempDir temp_dir;
    const auto path = temp_dir.file("wal.img");
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    {
        RawDevice rdev(path, cfg.total_bytes, /*direct_io=*/false);
        auto q = rawio::Queue::create(256);
        auto store = sync_run(*q, Store::format(*q, rdev, cfg));
        assert(store);
        assert(sync_run(*q, store->create_object(*q, 1, 128)));
        assert(sync_run(*q, store->flush(*q)));

        // Part A: 8 concurrent coroutines on the SAME RawIO queue.
        constexpr int kWorkers = 8;
        constexpr int kIters = 20;
        std::vector<std::vector<uint8_t>> expected(kWorkers);
        auto run_same_queue = [&]() -> rawstd::Task<bool> {
            auto results = co_await rawstd::gather(
                kWorkers, [&](size_t w) -> rawstd::Task<bool> {
                    for (int it = 0; it < kIters; ++it) {
                        auto data = make_pattern(4096, w * 1000 + it);
                        auto res = co_await store->write_bytes(
                            *q, 1, w * 4096ULL, data.data(), data.size()
                        );
                        if (!res)
                            co_return false;
                        if (!co_await store->flush(*q))
                            co_return false;
                        if (it == kIters - 1)
                            expected[w] = std::move(data);
                    }
                    co_return true;
                }
            );
            for (bool ok : results) {
                if (!ok)
                    co_return false;
            }
            co_return true;
        };
        assert(sync_run(*q, run_same_queue()));

        // Part B: 2 threads with 2 separate RawIO queues flushing
        // concurrently (cross-queue Wake + same-queue wakeup).
        std::atomic<bool> cross_ok{true};
        std::vector<uint8_t> t0_last, t1_last;
        auto thread_fn = [&](int tid, std::vector<uint8_t>& out_last) {
            auto tq = rawio::Queue::create(256);
            auto task = [&]() -> rawstd::Task<bool> {
                auto results = co_await rawstd::gather(
                    4, [&](size_t sub) -> rawstd::Task<bool> {
                        uint32_t lba =
                            static_cast<uint32_t>(16 + tid * 4 + sub);
                        for (int it = 0; it < 15; ++it) {
                            auto data =
                                make_pattern(4096, 50000 + lba * 100 + it);
                            auto res = co_await store->write_bytes(
                                *tq, 1, lba * 4096ULL, data.data(), data.size()
                            );
                            if (!res)
                                co_return false;
                            if (!co_await store->flush(*tq))
                                co_return false;
                            if (sub == 0 && it == 14)
                                out_last = std::move(data);
                        }
                        co_return true;
                    }
                );
                for (bool ok : results) {
                    if (!ok)
                        co_return false;
                }
                co_return true;
            };
            if (!sync_run(*tq, task()))
                cross_ok.store(false, std::memory_order_release);
        };
        std::thread th0(thread_fn, 0, std::ref(t0_last));
        std::thread th1(thread_fn, 1, std::ref(t1_last));
        th0.join();
        th1.join();
        assert(cross_ok.load(std::memory_order_acquire));

        store.reset();

        // Reopen on real RawDevice and verify all blocks.
        OpenStatus st = OpenStatus::Ok;
        auto rec = sync_run(*q, Store::open(*q, rdev, &st));
        assert(rec && st == OpenStatus::Ok);
        std::vector<uint8_t> got(4096);
        for (int w = 0; w < kWorkers; ++w) {
            assert(sync_run(
                *q, rec->read_bytes(*q, 1, w * 4096ULL, got.data(), got.size())
            ));
            assert(got == expected[w]);
        }
        assert(sync_run(
            *q, rec->read_bytes(*q, 1, 16 * 4096ULL, got.data(), got.size())
        ));
        assert(got == t0_last);
        assert(sync_run(
            *q, rec->read_bytes(*q, 1, 20 * 4096ULL, got.data(), got.size())
        ));
        assert(got == t1_last);
    }

    std::cout << "[PASS] test_rawio_concurrent_same_and_cross_queue_flush ("
              << rawio::Queue::engine_name() << ")\n";
}

} // namespace

int main() {
    test_torn_512b_superblock_and_meta_batch();
    test_superblock_corruption_and_misdirected_slot();
    test_corrupt_and_cyclic_link_next_seg();
    test_fsyncgate_eio_faults_store_permanently();
    test_enospc_crash_reopen_delete_reclaim();
    test_recycled_meta_segment_stale_batches_same_seed();
    test_repeated_recovery_crashes_with_rollover();
    test_proactive_two_barrier_reclaim_crash_safety();
    test_recovery_epoch_overflow_fails_closed();
    test_rawio_concurrent_same_and_cross_queue_flush();
    std::cout << "ALL WAL CRASH TESTS PASSED!\n";
    return 0;
}
