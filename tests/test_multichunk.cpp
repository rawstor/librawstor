#include "chunk.hpp"
#include "object.hpp"
#include "opts.h"
#include "owner.hpp"
#include "register.hpp"
#include "slot.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/target.h>

#include <sys/uio.h>

#include <gtest/gtest.h>

#include <array>
#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {

// Duplicate of chunk.cpp's own `run()` -- see that one's doc comment for
// why it isn't shared.
template <typename T>
T run(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    return t.get();
}

// A URI's own offset path segment is hex (parse_target_path()'s own doc
// comment, target.cpp), not decimal.
std::string hex_offset(uint64_t offset) {
    char buf[17];
    snprintf(buf, sizeof(buf), "%" PRIx64, offset);
    return std::string(buf);
}

// Builds the URIs of a target naming two chunks' own uris of one object
// by hand (docs/concepts.md): "<location>/<uuid>/0" and "<location>/
// <uuid>/<chunk_size in hex>" -- the same flat, offset-sorted URI list
// rawstor-mds itself would build internally, just typed out here
// instead. Nothing about Target/Object requires an MDS server to exist;
// chunk_uris_by_offset()/Target::open()'s own multi-chunk machinery only
// ever looks at the URIs themselves.
std::vector<rawstd::URI> two_chunk_target(
    const rawstd::URI& location, const std::string& uuid_string,
    uint64_t chunk_size
) {
    rawstd::URI id_uri(location, uuid_string);
    return {
        rawstd::URI(id_uri, "0"), rawstd::URI(id_uri, hex_offset(chunk_size))
    };
}

} // namespace

// An object spanning two chunks: create() splits its own size at
// the chunk_size boundary into two full-size chunks, and open() builds a single
// Object routing reads/writes across both, entirely from the target string's
// own two offset-tagged URIs -- no chunk-placement service involved.
TEST(MultiChunkTest, create_open_read_write_across_chunk_boundary) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    const uint64_t chunk_size = 64 * 1024;
    const uint64_t total_size = 2 * chunk_size;

    rawstor::Target target(two_chunk_target(location, uuid_string, chunk_size));

    RawstorObjectSpec spec{
        .size = total_size,
        .width = 1,
        .chunk_size = chunk_size,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    // A physical chunk checks its own size, even when its object is larger.
    auto chunk =
        run(*queue, rawstor::Chunk::create(
                        *queue, {location}, id, chunk_size, 0, RawstdUUID{}
                    ));
    char bytes[8]{};
    EXPECT_THROW(
        run(*queue, chunk->pread(bytes, sizeof(bytes), chunk_size - 4)),
        std::system_error
    );
    EXPECT_THROW(
        run(*queue, chunk->pwrite(bytes, sizeof(bytes), chunk_size, false)),
        std::system_error
    );
    run(*queue, chunk->close());

    std::unique_ptr<rawstor::Object> object =
        run(*queue, target.open(*queue, 0));

    // A write straddling the chunk boundary must land split across both
    // chunks and read back whole.
    std::vector<char> pattern(16);
    for (size_t i = 0; i < pattern.size(); ++i) {
        pattern[i] = static_cast<char>('a' + i);
    }
    uint64_t straddle_offset = chunk_size - 8;
    size_t written =
        run(*queue,
            object->pwrite(
                pattern.data(), pattern.size(), straddle_offset, /*sync=*/true
            ));
    EXPECT_EQ(written, pattern.size());

    std::vector<char> readback(pattern.size());
    size_t read =
        run(*queue,
            object->pread(readback.data(), readback.size(), straddle_offset));
    EXPECT_EQ(read, readback.size());
    EXPECT_EQ(readback, pattern);

    // A write entirely inside the final chunk must also round-trip.
    uint64_t last_chunk_offset = chunk_size + 4;
    size_t written2 =
        run(*queue,
            object->pwrite(
                pattern.data(), pattern.size(), last_chunk_offset, /*sync=*/true
            ));
    EXPECT_EQ(written2, pattern.size());

    std::vector<char> readback2(pattern.size());
    size_t read2 = run(
        *queue,
        object->pread(readback2.data(), readback2.size(), last_chunk_offset)
    );
    EXPECT_EQ(read2, readback2.size());
    EXPECT_EQ(readback2, pattern);

    // Reading/writing past the object's own total size is rejected, same as a
    // plain, single-chunk object.
    std::vector<char> oob(1);
    EXPECT_THROW(
        run(*queue, object->pread(oob.data(), oob.size(), total_size)),
        std::system_error
    );

    run(*queue, object->close());
    run(*queue, target.remove(*queue));
}

TEST(MultiChunkTest, close_includes_a_chunk_still_opening_for_its_first_write) {
    rawstor::tests::TmpDir dir;
    auto queue = rawio::Queue::create(8);
    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid;
    rawstd_uuid_to_string(&id, &uuid);
    const uint64_t size = 64 * 1024;
    rawstor::Target target(
        two_chunk_target(rawstd::URI(dir.uri()), uuid, size)
    );
    RawstorObjectSpec spec{};
    spec.size = 2 * size;
    spec.chunk_size = size;
    spec.width = 1;
    run(*queue, target.create(*queue, spec));
    auto object = run(*queue, target.open(*queue, 0));
    // Only the last chunk is opened eagerly.
    auto write = object->pwrite("data", 4, 0, false);
    auto flush = object->flush();
    run(*queue, object->close());
    EXPECT_EQ(run(*queue, std::move(write)), 4u);
    run(*queue, std::move(flush));
    const auto metas =
        run(*queue, run(*queue, target.chunks(*queue)).front().meta(*queue));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_EQ(metas.front().state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    run(*queue, target.remove(*queue));
}

TEST(MultiChunkTest, rejects_wrapping_io_range) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    const uint64_t chunk_size = 64 * 1024;
    rawstor::Target target(two_chunk_target(location, uuid_string, chunk_size));
    RawstorObjectSpec spec{
        .size = 2 * chunk_size,
        .width = 1,
        .chunk_size = chunk_size,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));
    std::unique_ptr<rawstor::Object> object =
        run(*queue, target.open(*queue, 0));

    std::array<char, 1024> pattern;
    pattern.fill('x');
    const uint64_t offset = UINT64_MAX - 511;
    auto expect_einval = [&](rawstd::Task<size_t> task) {
        try {
            run(*queue, std::move(task));
            ADD_FAILURE() << "I/O accepted a wrapping range";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EINVAL);
        } catch (const std::exception& e) {
            ADD_FAILURE() << "I/O failed with an unexpected error: "
                          << e.what();
        }
    };
    expect_einval(object->pwrite(pattern.data(), pattern.size(), offset, true));
    std::array<char, 1024> readback{};
    expect_einval(object->pread(readback.data(), readback.size(), offset));

    // A rejected write must not modify the beginning of the object.
    ASSERT_EQ(
        run(*queue, object->pread(readback.data(), readback.size(), 0)),
        readback.size()
    );
    EXPECT_EQ(readback, (std::array<char, 1024>{}));

    run(*queue, object->close());
    run(*queue, target.remove(*queue));
}

// Cross-chunk vectored I/O: MultiChunkObject::_rwv_segments() slices each
// iovec entry per chunk via rawstd_iovec_discard_front()/_back() instead
// of bouncing the whole payload through a flat buffer -- exercised here
// with write-side and read-side iovec entries that don't line up with
// the chunk boundary, or with each other, at all.
TEST(MultiChunkTest, preadv_pwritev_across_chunk_boundary) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    const uint64_t chunk_size = 64 * 1024;
    const uint64_t total_size = 2 * chunk_size;

    rawstor::Target target(two_chunk_target(location, uuid_string, chunk_size));

    RawstorObjectSpec spec{
        .size = total_size,
        .width = 1,
        .chunk_size = chunk_size,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    std::unique_ptr<rawstor::Object> object =
        run(*queue, target.open(*queue, 0));

    // 24 bytes straddling the boundary (8 land in chunk 0, 16 in chunk
    // 1), written as three 8-byte iovecs that don't line up with that
    // split at all.
    std::string pattern;
    for (size_t i = 0; i < 24; ++i) {
        pattern.push_back(static_cast<char>('a' + i));
    }
    uint64_t straddle_offset = chunk_size - 8;

    std::array<char, 8> w0{}, w1{}, w2{};
    memcpy(w0.data(), pattern.data(), w0.size());
    memcpy(w1.data(), pattern.data() + w0.size(), w1.size());
    memcpy(w2.data(), pattern.data() + w0.size() + w1.size(), w2.size());
    iovec wiov[3] = {
        {w0.data(), w0.size()},
        {w1.data(), w1.size()},
        {w2.data(), w2.size()},
    };
    size_t written = run(
        *queue,
        object->pwritev(wiov, 3, pattern.size(), straddle_offset, /*sync=*/true)
    );
    EXPECT_EQ(written, pattern.size());

    // Read back into a different iovec shape (two 12-byte buffers, not
    // three 8-byte ones) to prove the bytes landed correctly on disk,
    // not just that identically-shaped iovecs round-trip.
    std::array<char, 12> r0{}, r1{};
    iovec riov[2] = {
        {r0.data(), r0.size()},
        {r1.data(), r1.size()},
    };
    size_t read =
        run(*queue, object->preadv(riov, 2, pattern.size(), straddle_offset));
    EXPECT_EQ(read, pattern.size());
    std::string readback(r0.data(), r0.size());
    readback.append(r1.data(), r1.size());
    EXPECT_EQ(readback, pattern);

    run(*queue, object->close());
    run(*queue, target.remove(*queue));
}

// meta()/set_member_sync_state() address the chunk named by their own
// offset: a nonzero one reaches the second chunk only, and an offset with
// no chunk behind it is ENOENT.
TEST(MultiChunkTest, meta_and_set_member_sync_state_at_nonzero_offset) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    const uint64_t chunk_size = 64 * 1024;
    rawstor::Target target(two_chunk_target(location, uuid_string, chunk_size));

    RawstorObjectSpec spec{
        .size = 2 * chunk_size,
        .width = 1,
        .chunk_size = chunk_size,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    std::vector<RawstorObjectMeta> metas =
        run(*queue, run(*queue, target.chunks(*queue)).at(1).meta(*queue));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_EQ(metas[0].spec.size, chunk_size);
    EXPECT_EQ(metas[0].spec.chunk_size, chunk_size);

    RawstorObjectConfig config = metas[0].config;
    config.epoch += 1;
    config.sync_history[0] = 0x1234;
    run(*queue, rawstor::tests::force_config(
                    *queue, run(*queue, target.chunks(*queue)).at(1), 0, config
                ));

    metas = run(*queue, run(*queue, target.chunks(*queue)).at(1).meta(*queue));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_EQ(metas[0].config.sync_history[0], 0x1234u);
    EXPECT_EQ(metas[0].config.epoch, config.epoch);

    // Chunk 0 keeps its own state.
    metas =
        run(*queue, run(*queue, target.chunks(*queue)).front().meta(*queue));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_NE(metas[0].config.sync_history[0], 0x1234u);

    rawstor::Target missing({rawstd::URI(
        location, std::string(uuid_string) + "/" + hex_offset(3 * chunk_size)
    )});
    auto absent = run(*queue, missing.meta(*queue));
    ASSERT_EQ(absent.size(), 1u);
    EXPECT_EQ(absent.front().state, RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE);
    try {
        run(*queue, rawstor::tests::force_config(*queue, missing, 0, config));
        ADD_FAILURE() << "configuration update of an absent chunk succeeded";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), ENOENT);
    }

    run(*queue, target.remove(*queue));
}

// open() checks every chunk of a multi-chunk target sits at its expected
// position, the last one included: chunks at 0 and 2 * chunk_size would
// otherwise route logical chunk 1 to the physical chunk at 2 * chunk_size.
TEST(MultiChunkTest, open_rejects_misplaced_last_chunk) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    const uint64_t chunk_size = 64 * 1024;
    rawstd::URI id_uri(location, uuid_string);
    rawstor::Target target(
        std::vector<rawstd::URI>{
            rawstd::URI(id_uri, "0"),
            rawstd::URI(id_uri, hex_offset(2 * chunk_size))
        }
    );

    RawstorObjectSpec spec{
        .size = 3 * chunk_size,
        .width = 1,
        .chunk_size = chunk_size,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    try {
        run(*queue, target.open(*queue, 0));
        ADD_FAILURE() << "open() accepted a misplaced last chunk";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }

    run(*queue, target.remove(*queue));
}

// A single-URI target is one chunk whatever its chunk_size policy: its
// size is that chunk's own size, not chunk_size times one.
TEST(MultiChunkTest, single_uri_target_with_chunk_size_below_size) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    const uint64_t chunk_size = 64 * 1024;
    const uint64_t total_size = 4 * chunk_size;
    rawstor::Target target(
        std::vector<rawstd::URI>{rawstd::URI(location, uuid_string)}
    );

    RawstorObjectSpec spec{
        .size = total_size,
        .width = 1,
        .chunk_size = chunk_size,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue, target.create(*queue, spec));

    RawstorObjectSpec got = run(*queue, target.spec(*queue));
    EXPECT_EQ(got.size, total_size);

    std::unique_ptr<rawstor::Object> object =
        run(*queue, target.open(*queue, 0));
    std::vector<char> pattern(16, 'x');
    size_t written =
        run(*queue,
            object->pwrite(
                pattern.data(), pattern.size(), 2 * chunk_size, /*sync=*/true
            ));
    EXPECT_EQ(written, pattern.size());
    run(*queue, object->close());

    run(*queue, target.remove(*queue));
}

// Target::create() width rules: never 0, never above what the wire can
// carry, and not tied to the URI count -- every copy's own META reports
// the width it was created with.
TEST(TargetCreateTest, width_rules) {
    rawstor::tests::TmpDir dir1;
    rawstor::tests::TmpDir dir2;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    rawstor::Target single(
        std::vector<rawstd::URI>{
            rawstd::URI(rawstd::URI(dir1.uri()), uuid_string)
        }
    );
    rawstor::Target mirrored(
        std::vector<rawstd::URI>{
            rawstd::URI(rawstd::URI(dir1.uri()), uuid_string),
            rawstd::URI(rawstd::URI(dir2.uri()), uuid_string)
        }
    );

    RawstorObjectSpec spec{
        .size = 64 * 1024,
        .width = 0,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };

    auto expect_einval = [&](const rawstor::Target& target, unsigned width) {
        spec.width = width;
        try {
            run(*queue, target.create(*queue, spec));
            ADD_FAILURE() << "create() accepted width " << width;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EINVAL);
        }
    };
    expect_einval(single, 0);
    expect_einval(single, 256);
    expect_einval(mirrored, 0);
    expect_einval(mirrored, 1);

    spec.width = 1;
    spec.failure_domain = 256;
    try {
        run(*queue, single.create(*queue, spec));
        ADD_FAILURE() << "create() accepted failure_domain 256";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
    spec.failure_domain = 0;

    // Individual Slots preserve the object's policy width independently
    // of how many physical members are inspected together.
    spec.width = 1;
    for (const auto& location : {dir1.uri(), dir2.uri()}) {
        auto slot =
            run(*queue, rawstor::Slot::create(*queue, rawstd::URI(location)));
        run(*queue, slot->create(
                        id, 0, spec, RAWSTOR_MEMBER_DATA,
                        rawstor::tests::default_owner()
                    ));
        run(*queue, slot->close());
    }
    std::vector<RawstorObjectMeta> metas =
        run(*queue, run(*queue, mirrored.chunks(*queue)).front().meta(*queue));
    ASSERT_EQ(metas.size(), 2u);
    EXPECT_EQ(metas[0].spec.width, 1u);
    EXPECT_EQ(metas[1].spec.width, 1u);

    run(*queue, mirrored.remove(*queue));
}
