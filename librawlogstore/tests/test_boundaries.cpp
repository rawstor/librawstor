#undef NDEBUG
#include "test_devices.hpp"
#include "test_hooks.hpp"
#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include <atomic>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <thread>
#include <unistd.h>
#include <utility>

static void test_store_boundaries();

using namespace rawlog;

static void test_direct_write_requires_device_flush() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    MockQueue q(&dev);
    auto store = sync_run(q, Store::format(q, 0, dev.size(), cfg));
    assert(store && sync_run(q, store->create_object(q, 1, 32)));
    q.fsync_calls = q.sync_writes = 0;
    assert(sync_run(q, store->flush(q)));
    assert(q.fsync_calls == 0 && q.sync_writes == 1);

    // A synchronous journal write alone cannot persist prior direct I/O.
    AlignedBuffer data(32 * block_align, block_align);
    std::memset(data.ptr, 0x42, data.size);
    assert(sync_run(q, store->write_bytes(q, 1, 0, data.ptr, data.size)));
    assert(sync_run(q, store->flush(q)));
    assert(q.fsync_calls == 1 && q.sync_writes == 1);

    assert(sync_run(q, store->create_object(q, 2, 32)));
    auto metadata_flush = store->flush(q);
    assert(!metadata_flush.done());
    // A direct write published on another queue while the metadata write
    // is pending must remain unsynced when that wave completes.
    MockQueue writer(&dev);
    auto write = store->write_bytes(writer, 2, 0, data.ptr, data.size);
    writer.wait();
    assert(write.done() && write.get());
    assert(sync_run(q, std::move(metadata_flush)));
    assert(q.fsync_calls == 1 && q.sync_writes == 2);
    assert(sync_run(q, store->flush(q)));
    assert(q.fsync_calls == 2 && q.sync_writes == 2);
}

static void test_concurrent_same_queue_flush() {
    StoreFormatConfig cfg;
    MemBlockDevice dev(cfg.total_bytes);
    MockQueue q(&dev);
    auto store = sync_run(q, Store::format(q, 0, dev.size(), cfg));
    assert(store && sync_run(q, store->create_object(q, 1, 1)));
    auto f1 = store->flush(q);
    assert(sync_run(q, store->create_object(q, 2, 1)));
    auto f2 = store->flush(q);
    while (!f1.done() || !f2.done())
        q.wait();
    assert(f1.get() && f2.get());
}

static void test_partial_write_visibility() {
    StoreFormatConfig cfg{65536, 64, 128ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    auto s = TestStore::format(&dev, cfg);
    assert(s && s->create_object(1, 1025));
    uint8_t data[4096] = {77};
    std::vector<uint8_t> out(cfg.au_size);
    assert(s->write_bytes(1, 0, data, sizeof(data)));
    assert(s->read(1, 0, out.data(), 1) && out[0] == 77);
    // One dirty slice per AU fills the 64 MiB cache. The next write must drain
    // it.
    for (unsigned i = 1; i <= 1024; ++i)
        assert(s->write_bytes(1, i * cfg.au_size, data, sizeof(data)));
    assert(s->flush());
    assert(s->read(1, 1024, out.data(), 1) && out[0] == 77);
}

static void test_recovery_barrier_fences_old_proof() {
    StoreFormatConfig cfg{4096, 64, 16ULL << 20};
    MemBlockDevice dev(cfg.total_bytes);
    {
        auto s = TestStore::format(&dev, cfg);
        assert(s);
        assert(s->create_object(1, 1) && s->flush());
        assert(s->create_object(2, 1) && s->flush());
        assert(s->create_object(3, 1) && s->flush());
    }
    // Damage batch 2 while leaving batch 3 (which carries durable_lsn == 2)
    // intact on disk.
    std::vector<uint8_t> junk(4096, 0xCC);
    assert(dev.pwrite_exact(8192 + 4096, junk.data(), junk.size()));

    // First open truncates at batch 2 and writes a recovery barrier at LSN 2.
    {
        auto s = TestStore::open(&dev);
        assert(s);
        auto objs = s->list_objects();
        assert(objs.size() == 1 && objs[0] == 1);
    }
    // Second open must NOT accept the old batch 3 behind the recovery barrier.
    {
        auto s = TestStore::open(&dev);
        assert(s);
        auto objs = s->list_objects();
        assert(objs.size() == 1 && objs[0] == 1);
    }
}

static void test_meta_log_reserves_recovery_barrier_room() {
    StoreFormatConfig cfg{4096, 64, 8192 + 4 * 64 * 4096};
    MemBlockDevice dev(cfg.total_bytes);
    {
        auto s = TestStore::format(&dev, cfg);
        assert(s && s->create_object(1, 1) && s->flush());
        std::vector<uint8_t> blob(62 * 4096, 0x33);
        assert(s->set_object_meta(1, blob.data(), blob.size()) && s->flush());
        assert(s->set_object_meta(1, blob.data(), blob.size()) && s->flush());
        assert(s->set_object_meta(1, blob.data(), blob.size()));
        (void)s->flush();
    }
    // The store must remain reopenable after the final flush attempt.
    auto reopened = TestStore::open(&dev);
    assert(reopened);
}

int main() {
    test_recovery_barrier_fences_old_proof();
    test_meta_log_reserves_recovery_barrier_room();
    test_partial_write_visibility();
    test_direct_write_requires_device_flush();
    test_concurrent_same_queue_flush();
    AdaptiveMap map;
    map.set_range(0, 1, invalid_pba - 1, 0, {});
    try {
        map.set_range(0, 2, invalid_pba - 1, 1, [](auto...) { assert(false); });
        assert(false);
    } catch (const std::out_of_range&) {
    }
    try {
        map.set_range(UINT32_MAX - 1, 2, 10, 0, [](auto...) { assert(false); });
        assert(false);
    } catch (const std::out_of_range&) {
    }
    assert(map.size_aus() == 1 && map.lookup(0).birth_gen == 0);
    map.set_range(0, 1, 10, 0, {});
    map.set_range(1, 1, 11, 1, {});
    map.collapse_birth_gen(0);
    unsigned runs = 0;
    map.for_each_live([&](auto, auto, auto len, auto) {
        ++runs;
        assert(len == 2);
    });
    assert(runs == 1);

    try {
        AlignedBuffer invalid(1, 0);
        assert(false);
    } catch (const std::invalid_argument&) {
    }
    AlignedBuffer empty(0, 0);
    assert(empty.size == 0);

    TestTempDir temp_dir;
    auto path = temp_dir.file("device-XXXXXX");
    int fd = mkstemp(path.data());
    assert(fd >= 0);
    assert(ftruncate(fd, 8192) == 0);
    close(fd);
    try {
        RawDevice oversized(path, 16384, false);
        assert(false);
    } catch (const std::system_error&) {
    }
    assert(std::filesystem::file_size(path) == 8192);
    {
        RawDevice capped(path, 4096, false);
        capped.grow_for_format(6144);
        assert(capped.size() == 6144);
        assert(std::filesystem::file_size(path) == 8192);
        capped.grow_for_format(16384);
        assert(std::filesystem::file_size(path) == 16384);
    }

    // Reverse-order completions must work without losing unattached ops.
    {
        MemBlockDevice mem(64 * 1024);
        MockQueue mq(&mem);
        mq.reverse_order = true;
        AlignedBuffer w0(4096, 4096), w1(4096, 4096), w2(4096, 4096);
        std::memset(w0.ptr, 0x11, 4096);
        std::memset(w1.ptr, 0x22, 4096);
        std::memset(w2.ptr, 0x33, 4096);
        std::vector<IoRequest> wreqs = {
            {IoRequest::Op::WRITE, 0, 4096, w0.ptr},
            {IoRequest::Op::WRITE, 4096, 4096, w1.ptr},
            {IoRequest::Op::WRITE, 8192, 4096, w2.ptr},
        };
        assert(sync_run(mq, submit_batch(mq, 0, wreqs)));

        AlignedBuffer r0(4096, 4096), r1(4096, 4096), r2(4096, 4096);
        std::vector<IoRequest> rreqs = {
            {IoRequest::Op::READ, 0, 4096, r0.ptr},
            {IoRequest::Op::READ, 4096, 4096, r1.ptr},
            {IoRequest::Op::READ, 8192, 4096, r2.ptr},
        };
        assert(sync_run(mq, submit_batch(mq, 0, rreqs)));
        assert(std::memcmp(r0.ptr, w0.ptr, 4096) == 0);
        assert(std::memcmp(r1.ptr, w1.ptr, 4096) == 0);
        assert(std::memcmp(r2.ptr, w2.ptr, 4096) == 0);
    }
    test_store_boundaries();
}

namespace {
struct StoreFixture {
    StoreFormatConfig cfg;
    MemBlockDevice disk;
    MockQueue q;
    std::unique_ptr<Store> store;

    explicit StoreFixture(uint32_t au = 4096, uint32_t segments = 4) :
        cfg{au, 64, segments * 64ULL * au + std::max(8192u, au)},
        disk(cfg.total_bytes),
        q(&disk),
        store(sync_run(q, Store::format(q, 0, disk.size(), cfg))) {
        assert(store);
    }
    void reopen() {
        store.reset();
        store = sync_run(q, Store::open(q, 0, disk.size()));
        assert(store);
    }
    uint64_t journal() {
        Superblock sb{};
        assert(disk.pread_exact(0, &sb, sizeof(sb)));
        return sb.data_offset + static_cast<uint64_t>(sb.meta_tail_seg) *
                                    cfg.seg_aus * cfg.au_size;
    }
};

void test_relocated_snapshot_history() {
    StoreFixture f(4096, 12);
    auto& s = *f.store;
    auto& q = f.q;
    assert(sync_run(q, s.create_object(q, 1, 1)));
    assert(sync_run(q, s.create_object(q, 2, 1)));
    auto advance = [&](auto done) {
        for (unsigned i = 0; i < f.cfg.seg_aus && !done(); ++i) {
            assert(sync_run(q, s.set_object_meta(q, 2, &i, sizeof(i))));
            assert(sync_run(q, s.flush(q)));
        }
        assert(done());
    };

    // The first segment owns the block. The second owns its only reader.
    AlignedBuffer block(4096);
    uint64_t first, second;
    assert(sync_run(q, s.create_snapshot(q, 1, first)));
    std::memset(block.ptr, 0xab, block.size);
    assert(sync_run(q, s.write_bytes(q, 1, 0, block.ptr, block.size)));
    advance([&] { return s.stats().meta_segments == 2; });
    assert(sync_run(q, s.create_snapshot(q, 1, second)));
    std::memset(block.ptr, 0xcd, block.size);
    assert(sync_run(q, s.write_bytes(q, 1, 0, block.ptr, block.size)));
    advance([&] { return s.stats().meta_compactions == 1; });

    // Replay sees COMPACT_HIST, SNAP_DELETE, then the relocated SNAP_CREATE.
    assert(sync_run(q, s.delete_snapshot(q, 1, first)));
    assert(sync_run(q, s.flush(q)));
    assert(sync_run(q, s.compact_meta_log(q)));
    assert(s.stats().meta_compactions == 2);
    f.reopen();
    assert(
        sync_run(q, f.store->read_bytes(q, 1, 0, block.ptr, block.size, second))
    );
    for (size_t i = 0; i < block.size; ++i)
        assert(block.bytes()[i] == 0xab);
}

void test_snapshot_listing_after_write_failure() {
    StoreFixture f;
    auto& s = *f.store;
    assert(s.list_snapshots(1).empty());
    assert(sync_run(f.q, s.create_object(f.q, 1, 1)));
    assert(sync_run(f.q, s.flush(f.q)));
    uint64_t gen;
    assert(sync_run(f.q, s.create_snapshot(f.q, 1, gen)));
    assert(s.list_snapshots(1) == std::vector<uint64_t>{gen});

    struct FailedWriteDevice final : MockBlockDevice {
        MockBlockDevice& disk;
        explicit FailedWriteDevice(MockBlockDevice& d) : disk(d) {}
        uint64_t size() const override { return disk.size(); }
        bool pread_exact(uint64_t off, void* buf, size_t len) override {
            return disk.pread_exact(off, buf, len);
        }
        bool pwrite_exact(uint64_t, const void*, size_t) override {
            return false;
        }
        bool flush() override { return disk.flush(); }
    } failed(f.disk);
    MockQueue q(&failed);
    assert(!sync_run(q, s.flush(q)));
    assert(s.faulted());
    for (uint32_t id : {1u, 2u}) {
        bool rejected = false;
        try {
            s.list_snapshots(id);
        } catch (const std::system_error& e) {
            assert(e.code() == std::error_code(EIO, std::generic_category()));
            rejected = true;
        }
        assert(rejected);
    }
    f.reopen();
    assert(f.store->list_snapshots(1).empty());
}

void test_direct_rmw() {
    StoreFixture f;
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 64)));
    MockQueue direct(&f.disk);
    AlignedBuffer data(128 * 1024), sector(4096);
    std::memset(data.ptr, 0xaa, data.size);
    auto pending = s.write_bytes(direct, 1, 0, data.ptr, data.size);
    assert(!pending.done());
    s.stats();
    unsigned attempts = 0;
    test_hooks::before_rmw_publish = [&] {
        if (++attempts == 1)
            assert(sync_run(direct, std::move(pending)));
    };
    assert(!s.try_write_bytes(1, 0, sector.ptr, 512));
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, sector.ptr, 512)));
    test_hooks::before_rmw_publish = {};
    assert(attempts == 2);
    assert(sync_run(f.q, s.flush(f.q)));
    f.reopen();
    assert(
        sync_run(f.q, f.store->read_bytes(f.q, 1, 0, sector.ptr, sector.size))
    );
    for (size_t i = 0; i < sector.size; ++i)
        assert(sector.bytes()[i] == (i < 512 ? 0 : 0xaa));
}

void test_pinned_reclaim() {
    StoreFixture f;
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 64)));
    AlignedBuffer data(64 * 4096), read(4096);
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, data.ptr, data.size)));
    assert(sync_run(f.q, s.flush(f.q)));
    MockQueue reader(&f.disk);
    auto pending = s.read_bytes(reader, 1, 0, read.ptr, read.size);
    assert(!pending.done());
    assert(sync_run(f.q, s.discard(f.q, 1, 0, 32)));
    for (size_t len : {4096u, 128u * 1024}) {
        auto r = sync_run(f.q, s.write_bytes(f.q, 1, 0, data.ptr, len));
        assert(r.error == EAGAIN);
    }
    // A later pin on another range must not prolong this retirement.
    MockQueue later(&f.disk);
    AlignedBuffer other(4096);
    auto next = s.read_bytes(later, 1, 32 * 4096, other.ptr, other.size);
    assert(!next.done());
    assert(sync_run(reader, std::move(pending)));
    std::memset(data.ptr, 0x43, data.size);
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, data.ptr, 32 * 4096)));
    assert(!next.done());
    assert(sync_run(later, std::move(next)));
    assert(s.stats().quarantined_aus == 0);
    assert(sync_run(f.q, s.flush(f.q)));
    f.reopen();
    assert(sync_run(f.q, f.store->read_bytes(f.q, 1, 0, read.ptr, read.size)));
    assert(read.bytes()[0] == 0x43);
}

void test_sub_au_space() {
    constexpr uint32_t au = 65536;
    StoreFixture f(au);
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 65)));
    AlignedBuffer data(au);
    std::memset(data.ptr, 0x5a, au);
    for (unsigned j = 0; j < 64; ++j)
        assert(sync_run(
            f.q, s.write_bytes(
                     f.q, 1, static_cast<uint64_t>(j) * au, data.ptr,
                     j == 0 ? 4096 : au
                 )
        ));
    for (size_t len : {512u, 4096u, au})
        assert(
            sync_run(f.q, s.write_bytes(f.q, 1, 64ULL * au, data.ptr, len))
                .error == ENOSPC
        );
    assert(sync_run(f.q, s.flush(f.q)));
    f.reopen();
    std::memset(data.ptr, 0, au);
    assert(sync_run(f.q, f.store->read_bytes(f.q, 1, 0, data.ptr, au)));
    assert(data.bytes()[0] == 0x5a && data.bytes()[4096] == 0);
}

void test_torn_create() {
    StoreFixture f;
    assert(
        f.store->try_create_object_with_meta(1, 64, "a", 1) == TryStatus::Ok
    );
    assert(sync_run(f.q, f.store->flush(f.q)));
    // Keep CREATE but lose its metadata batch.
    AlignedBuffer zero(4096);
    assert(f.disk.pwrite_exact(f.journal() + 4096, zero.ptr, zero.size));
    f.reopen();
    std::vector<uint32_t> ids;
    assert(f.store->list_objects(ids) && ids.empty());
    assert(f.store->try_create_object_with_meta(1, 2, "b", 1) == TryStatus::Ok);
    assert(sync_run(f.q, f.store->flush(f.q)));
    f.reopen();
    std::vector<uint8_t> blob;
    assert(
        f.store->get_object_meta(1, blob) && blob == std::vector<uint8_t>{'b'}
    );
    assert(
        !sync_run(f.q, f.store->read_bytes(f.q, 1, 8192, zero.ptr, zero.size))
    );
}

void test_deferred_rollover() {
    StoreFixture f;
    for (unsigned j = 1; j <= 60; ++j) {
        assert(sync_run(f.q, f.store->create_object(f.q, j, 1)));
        assert(sync_run(f.q, f.store->flush(f.q)));
    }
    f.reopen(); // Write a recovery barrier.
    f.reopen(); // Last batch is already a barrier.
    for (unsigned j = 61; j <= 63; ++j) {
        assert(sync_run(f.q, f.store->create_object(f.q, j, 1)));
        assert(sync_run(f.q, f.store->flush(f.q)));
    }
    MetaBatchHeader link{}, head{};
    const auto offset = f.journal() + 63 * 4096;
    assert(f.disk.pread_exact(offset, &link, sizeof(link)));
    MetaRecord rec{};
    assert(f.disk.pread_exact(offset + sizeof(link), &rec, sizeof(rec)));
    assert(rec.op == static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG));
    assert(
        f.disk.pread_exact(8192 + rec.aux0 * 64 * 4096, &head, sizeof(head))
    );
    assert(head.epoch > link.epoch);
    f.reopen();
    std::vector<uint32_t> ids;
    assert(f.store->list_objects(ids) && ids.size() == 63);
}

void test_full_batch_rollover_fence() {
    StoreFixture f;
    assert(sync_run(f.q, f.store->create_object(f.q, 1, 1)));
    assert(sync_run(f.q, f.store->flush(f.q)));
    f.reopen(); // Write a recovery barrier.
    f.reopen(); // Last batch is already a barrier; arms rollover fence.

    Superblock sb{};
    assert(f.disk.pread_exact(0, &sb, sizeof(sb)));
    const uint64_t seg_bytes =
        static_cast<uint64_t>(f.cfg.seg_aus) * f.cfg.au_size;
    // Plant a non-zero stale block in the final link slot of every free
    // segment, simulating an orphaned rollover target segment.
    AlignedBuffer stale(block_align);
    std::memset(stale.ptr, 0xdd, stale.size);
    for (uint32_t seg = 0; seg < 4; ++seg) {
        if (seg == sb.meta_tail_seg)
            continue;
        assert(f.disk.pwrite_exact(
            sb.data_offset + seg * seg_bytes + seg_bytes - block_align,
            stale.ptr, stale.size
        ));
    }

    // A max-size metadata blob fills all 63 usable blocks of the target
    // segment on rollover, leaving no room for a leading epoch barrier.
    std::vector<uint8_t> big_blob(seg_bytes - 2ULL * block_align, 0x77);
    assert(
        f.store->try_create_object_with_meta(
            2, 1, big_blob.data(), static_cast<uint32_t>(big_blob.size())
        ) == TryStatus::Ok
    );
    assert(sync_run(f.q, f.store->flush(f.q)));

    // Find the rolled-over target segment from the link in the tail segment.
    uint32_t target_seg = 0;
    MetaBatchHeader link_hdr{};
    bool found_link = false;
    for (uint64_t off = 0; off < seg_bytes; off += block_align) {
        MetaBatchHeader hdr{};
        assert(f.disk.pread_exact(f.journal() + off, &hdr, sizeof(hdr)));
        if (hdr.magic != meta_batch_magic || hdr.record_count != 1 ||
            hdr.flags != batch_flag_normal)
            continue;
        MetaRecord rec{};
        assert(f.disk.pread_exact(
            f.journal() + off + sizeof(hdr), &rec, sizeof(rec)
        ));
        if (rec.op == static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG)) {
            target_seg = static_cast<uint32_t>(rec.aux0);
            link_hdr = hdr;
            found_link = true;
            break;
        }
    }
    assert(found_link);

    // The target segment's final link block must have been durably zeroed.
    AlignedBuffer tail_blk(block_align);
    assert(f.disk.pread_exact(
        sb.data_offset + target_seg * seg_bytes + seg_bytes - block_align,
        tail_blk.ptr, tail_blk.size
    ));
    for (size_t i = 0; i < tail_blk.size; ++i)
        assert(tail_blk.bytes()[i] == 0);

    // The fence must remain armed because the full-size batch could not bump
    // epoch; the very next rollover must emit an epoch-bumping barrier head.
    assert(sync_run(f.q, f.store->create_object(f.q, 3, 1)));
    assert(sync_run(f.q, f.store->flush(f.q)));
    MetaBatchHeader link2{};
    const uint64_t link2_off =
        sb.data_offset + target_seg * seg_bytes + seg_bytes - block_align;
    assert(f.disk.pread_exact(link2_off, &link2, sizeof(link2)));
    MetaRecord rec2{};
    assert(f.disk.pread_exact(link2_off + sizeof(link2), &rec2, sizeof(rec2)));
    assert(rec2.op == static_cast<uint8_t>(MetaOp::LINK_NEXT_SEG));
    MetaBatchHeader head2{};
    assert(f.disk.pread_exact(
        sb.data_offset + rec2.aux0 * seg_bytes, &head2, sizeof(head2)
    ));
    assert(head2.epoch > link_hdr.epoch);

    f.reopen();
    std::vector<uint8_t> got;
    assert(f.store->get_object_meta(2, got) && got == big_blob);
    std::vector<uint32_t> ids;
    assert(f.store->list_objects(ids) && ids.size() == 3);
}

void test_snapshot_stale_incarnation() {
    constexpr uint32_t au = 65536;
    StoreFixture f(au);
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 1)));
    AlignedBuffer data(au);
    std::memset(data.ptr, 0x55, au);
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, data.ptr, au)));
    assert(sync_run(f.q, s.flush(f.q)));
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, data.ptr, block_align)));

    // Snapshot creation suspends while draining the partial write.
    uint64_t gen = 0;
    auto snapshot = s.create_snapshot(f.q, 1, gen);
    assert(!snapshot.done());
    assert(s.try_delete_object(1) == TryStatus::Ok);
    assert(s.try_create_object(1, 1) == TryStatus::Ok);
    assert(!sync_run(f.q, std::move(snapshot)));
    assert(s.list_snapshots(1).empty());
}

void test_sub_au_flush_stale_incarnation() {
    constexpr uint32_t au = 65536;
    StoreFixture f(au);
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 1)));
    AlignedBuffer init_au(au);
    std::memset(init_au.ptr, 0x11, init_au.size);
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, init_au.ptr, init_au.size)));
    assert(sync_run(f.q, s.flush(f.q)));

    // Stage a partial overlay on incarnation 1, then suspend flush on its
    // base-AU read while obj 1 is deleted and recreated (incarnation 2).
    AlignedBuffer patch(block_align);
    std::memset(patch.ptr, 0xbb, patch.size);
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, patch.ptr, patch.size)));

    MockQueue flush_q(&f.disk);
    auto fl = s.flush(flush_q);
    assert(!fl.done());
    assert(s.try_delete_object(1) == TryStatus::Ok);
    assert(s.try_create_object(1, 1) == TryStatus::Ok);
    assert(sync_run(flush_q, std::move(fl)));

    AlignedBuffer got(au);
    std::memset(got.ptr, 0xff, got.size);
    assert(sync_run(f.q, s.read_bytes(f.q, 1, 0, got.ptr, got.size)));
    for (size_t i = 0; i < got.size; ++i)
        assert(got.bytes()[i] == 0);

    // Reopen to ensure no stale overlay bytes were committed to the journal.
    assert(sync_run(f.q, s.flush(f.q)));
    f.reopen();
    std::memset(got.ptr, 0xff, got.size);
    assert(sync_run(f.q, f.store->read_bytes(f.q, 1, 0, got.ptr, got.size)));
    for (size_t i = 0; i < got.size; ++i)
        assert(got.bytes()[i] == 0);

    // A buffered sub-AU overlay on object 1 must reject pristine deletion of
    // object 1 without blocking pristine deletion of untouched object 2.
    assert(sync_run(f.q, f.store->create_object(f.q, 2, 1)));
    assert(
        sync_run(f.q, f.store->write_bytes(f.q, 1, 0, patch.ptr, patch.size))
    );
    assert(
        f.store->try_delete_object(1, /*require_pristine=*/true) ==
        TryStatus::Error
    );
    assert(
        f.store->try_delete_object(2, /*require_pristine=*/true) ==
        TryStatus::Ok
    );
}

void test_concurrent_readers_and_writer() {
    StoreFixture f;
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 8)));
    assert(sync_run(f.q, s.create_object(f.q, 2, 8)));
    AlignedBuffer rdata(8ULL * block_align);
    std::memset(rdata.ptr, 0x55, rdata.size);
    assert(sync_run(f.q, s.write_bytes(f.q, 1, 0, rdata.ptr, rdata.size)));
    assert(sync_run(f.q, s.flush(f.q)));

    std::atomic<bool> stop{false};
    std::vector<std::thread> readers;
    for (int t = 0; t < 4; ++t) {
        readers.emplace_back([&] {
            MockQueue rq(&f.disk);
            AlignedBuffer buf(block_align);
            while (!stop.load(std::memory_order_relaxed)) {
                assert(sync_run(rq, s.read_bytes(rq, 1, 0, buf.ptr, buf.size)));
                assert(buf.bytes()[0] == 0x55);
            }
        });
    }

    AlignedBuffer wbuf(block_align);
    for (unsigned i = 0; i < 64; ++i) {
        std::memset(wbuf.ptr, static_cast<int>(i + 1), wbuf.size);
        assert(sync_run(
            f.q, s.write_bytes(
                     f.q, 2, static_cast<uint64_t>(i % 8) * block_align,
                     wbuf.ptr, wbuf.size
                 )
        ));
        if ((i & 7u) == 7u)
            assert(sync_run(f.q, s.flush(f.q)));
    }
    stop.store(true, std::memory_order_relaxed);
    for (auto& t : readers)
        t.join();

    f.reopen();
    assert(sync_run(f.q, f.store->read_bytes(f.q, 1, 0, wbuf.ptr, wbuf.size)));
    assert(wbuf.bytes()[0] == 0x55);
}

void test_rejected_staging_reservation_preserves_cursor() {
    StoreFixture f;
    auto& s = *f.store;
    assert(sync_run(f.q, s.create_object(f.q, 1, 64)));

    // Use a non-page-aligned source buffer so multi-AU writes stay on the
    // staging path rather than redirecting to direct I/O.
    std::vector<uint8_t> unaligned_buf(2 * 4096 + 1, 0x33);
    const uint8_t* unaligned = unaligned_buf.data() + 1;
    AlignedBuffer one_au(4096);
    std::memset(one_au.ptr, 0x44, one_au.size);

    // Measure exact staging capacity, flush, then leave exactly 1 slot free.
    uint32_t cap = 0;
    while (auto r = s.try_write_bytes(1, 0, one_au.ptr, 4096)) {
        assert(*r);
        ++cap;
        assert(cap < 100000);
    }
    assert(cap >= 2);
    assert(sync_run(f.q, s.flush(f.q)));

    for (uint32_t i = 0; i + 1 < cap; ++i) {
        auto r = s.try_write_bytes(1, 0, one_au.ptr, 4096);
        assert(r && *r);
    }

    // Repeated rejected reservations must not advance slot_cursor (which could
    // consume the last slot or wrap uint32_t on sustained retries).
    for (int i = 0; i < 128; ++i) {
        assert(!s.try_write_bytes(1, 0, unaligned, 2 * 4096).has_value());
    }

    // The single remaining slot must still be reservable and persist intact.
    AlignedBuffer last_au(4096);
    std::memset(last_au.ptr, 0x77, last_au.size);
    {
        auto r = s.try_write_bytes(1, 4096, last_au.ptr, 4096);
        assert(r && *r);
    }
    assert(!s.try_write_bytes(1, 4096, last_au.ptr, 4096).has_value());

    assert(sync_run(f.q, s.flush(f.q)));
    f.reopen();
    AlignedBuffer got(4096);
    assert(sync_run(f.q, f.store->read_bytes(f.q, 1, 4096, got.ptr, got.size)));
    for (size_t i = 0; i < got.size; ++i)
        assert(got.bytes()[i] == 0x77);
}
} // namespace

static void test_store_boundaries() {
    test_relocated_snapshot_history();
    test_snapshot_listing_after_write_failure();
    test_direct_rmw();
    test_pinned_reclaim();
    test_sub_au_space();
    test_torn_create();
    test_deferred_rollover();
    test_full_batch_rollover_fence();
    test_snapshot_stale_incarnation();
    test_sub_au_flush_stale_incarnation();
    test_concurrent_readers_and_writer();
    test_rejected_staging_reservation_preserves_cursor();
}
