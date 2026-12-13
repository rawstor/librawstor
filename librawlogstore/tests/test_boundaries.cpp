#undef NDEBUG
#include "test_devices.hpp"
#include <rawlogstore/adaptive_map.hpp>
#include <rawlogstore/block_device.hpp>

#include <cassert>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <unistd.h>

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
}
