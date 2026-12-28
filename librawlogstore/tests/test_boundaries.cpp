#undef NDEBUG
#include "test_devices.hpp"
#include "test_hooks.hpp"
#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <unistd.h>

static void test_store_boundaries();

using namespace rawlog;

int main() {
    AdaptiveMap map;
    map.set_range(0, 1, kInvalidPba - 1, 0, {});
    try {
        map.set_range(0, 2, kInvalidPba - 1, 1, [](auto...) { assert(false); });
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

    char path[] = "/tmp/rawlogstore-capacity-XXXXXX";
    int fd = mkstemp(path);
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
    unlink(path);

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

    explicit StoreFixture(uint32_t au = 4096) :
        cfg{au, 64, 4 * 64 * au + std::max(8192u, au)},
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
        return sb.data_offset + sb.meta_tail_seg * cfg.seg_aus * cfg.au_size;
    }
};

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
            f.q, s.write_bytes(f.q, 1, j * au, data.ptr, j == 0 ? 4096 : au)
        ));
    for (size_t len : {512u, 4096u, au})
        assert(
            sync_run(f.q, s.write_bytes(f.q, 1, 64 * au, data.ptr, len))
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
} // namespace

static void test_store_boundaries() {
    test_direct_rmw();
    test_pinned_reclaim();
    test_sub_au_space();
    test_torn_create();
    test_deferred_rollover();
}
