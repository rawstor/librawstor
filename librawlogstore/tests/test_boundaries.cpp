#undef NDEBUG
#include "test_devices.hpp"
#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>
#include <rawlogstore/store.hpp>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <unistd.h>
#include <utility>

using namespace rawlog;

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

class ReadGate : public MockBlockDevice {
public:
    MemBlockDevice dev{64ULL << 20};
    std::function<void()> after_read;
    uint64_t size() const override { return dev.size(); }
    bool pread_exact(uint64_t off, void* buf, size_t len) override {
        bool ok = dev.pread_exact(off, buf, len);
        if (after_read)
            std::exchange(after_read, {})();
        return ok;
    }
    bool pwrite_exact(uint64_t off, const void* buf, size_t len) override {
        return dev.pwrite_exact(off, buf, len);
    }
    bool submit_batch(const std::vector<IoRequest>& reqs) override {
        return dev.submit_batch(reqs);
    }
    bool flush() override { return true; }
};

static void test_recreate_during_xor() {
    ReadGate dev;
    auto s = TestStore::format(&dev, {});
    assert(s && s->create_object(1, 1));
    uint64_t data[512] = {77}, delta[512] = {1};
    assert(s->write_bytes(1, 0, data, sizeof(data)) && s->flush());
    dev.after_read = [&] {
        assert(s->delete_object(1));
        assert(s->create_object(1, 1));
    };
    assert(!s->xor_apply(42, 1, 0, delta, 1));
    assert(!dev.after_read && !s->commit(42));
    assert(s->read(1, 0, data, 1) && data[0] == 0);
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
    test_recreate_during_xor();
    test_partial_write_visibility();
    test_concurrent_same_queue_flush();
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
}
