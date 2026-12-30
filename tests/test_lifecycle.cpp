#include "ost_server.hpp"
#include "server.hpp"
#include "session.hpp"
#include "slot.hpp"
#include "tmp_dir.hpp"

#include "opts.h"
#include "ports.hpp"
#include "rawio_sync.hpp"

#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/list.h>
#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <sys/uio.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

namespace {

ssize_t target_create(
    rawio::Queue& queue, const std::string& target,
    const RawstorObjectSpec& spec
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_create(&queue, target.c_str(), &spec, cb, data);
    });
}

ssize_t target_spec(
    rawio::Queue& queue, const std::string& target, RawstorObjectSpec* spec
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_spec(&queue, target.c_str(), spec, cb, data);
    });
}

ssize_t target_remove(rawio::Queue& queue, const std::string& target) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_remove(&queue, target.c_str(), cb, data);
    });
}

// rawstor_target_meta() now takes an array (one entry per URI of the
// chunk at `offset`) instead of a single out-parameter -- every call
// site here queries a single-URI, single-chunk target at offset 0, so
// this keeps their own signature (one RawstorObjectMeta* out-parameter)
// by unwrapping that one entry.
ssize_t target_meta(
    rawio::Queue& queue, const std::string& target, RawstorObjectMeta* meta
) {
    ssize_t res = rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_meta(&queue, target.c_str(), meta, 1, cb, data);
    });
    if (res < 0) {
        return res;
    }
    return meta->state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE ? -ENOTCONN : 0;
}

// Every call site here targets a single-URI, single-chunk target at
// offset 0, so its one member is index 0.
ssize_t target_set_config(
    rawio::Queue& queue, const std::string& target,
    const RawstorObjectConfig& sync_state
) {
    static uint64_t counter = 1000;
    RawstorObjectBallot ballot{++counter, 7};
    RawstorObjectBallot next{0, 0};
    RawstorObjectMeta meta{};
    ssize_t res = rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_sync_accept(
            &queue, target.c_str(), 0, &ballot, &next, &sync_state, &meta, cb,
            data
        );
    });
    return res < 0 ? res : (res == 1 ? 0 : -EAGAIN);
}

ssize_t target_open(
    rawio::Queue& queue, const std::string& target, int flags,
    RawstorObject** object
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_target_open(
            &queue, target.c_str(), flags, object, cb, data
        );
    });
}

ssize_t object_close(rawio::Queue& queue, RawstorObject* object) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_object_close(object, cb, data);
    });
}

// rawstor_object_pread()'s own callback shape (size_t result, int error)
// doesn't fit rawstor::tests::sync_run()'s (ssize_t result) convention --
// shared by every other rawstor_target_*()/rawstor_object_close() call
// above -- so this pumps `queue` itself instead, the same way
// tests/test_chunk.cpp's own ChunkTest cases do.
ssize_t object_io(
    rawio::Queue& queue, RawstorObject* object, void* buf, size_t size,
    uint64_t offset, bool write = false
) {
    struct Result {
        size_t result = 0;
        int error = 0;
        bool done = false;
    };
    Result r;

    int (*cb)(size_t, int, void*) = [](size_t result, int error,
                                       void* data) -> int {
        Result* r = static_cast<Result*>(data);
        r->result = result;
        r->error = error;
        r->done = true;
        return 0;
    };

    int res =
        write ? rawstor_object_pwrite(object, buf, size, offset, true, cb, &r)
              : rawstor_object_pread(object, buf, size, offset, cb, &r);
    if (res < 0) {
        return res;
    }

    while (!r.done) {
        queue.wait_timeout(rawstor_opts_tcp_user_timeout());
    }

    return r.error != 0 ? -r.error : static_cast<ssize_t>(r.result);
}

ssize_t location_list(
    rawio::Queue& queue, const std::string& location, unsigned int limit,
    RawstorStringList** targets, RawstorPaginationToken* token
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_location_list(
            &queue, location.c_str(), limit, targets, token, cb, data
        );
    });
}

ssize_t location_create(
    rawio::Queue& queue, const std::string& location, const char* uuid,
    const RawstorObjectSpec& spec, char* target, size_t size
) {
    return rawstor::tests::sync_run(&queue, [&](auto cb, void* data) {
        return rawstor_location_create(
            &queue, location.c_str(), uuid, &spec, target, size, cb, data
        );
    });
}

TEST(FileLifecycleTest, create_spec_list_remove) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string location = location_uri.str();
    std::string uuid = "00000000-0000-7000-8000-000000000001";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = target_create(*queue, target, spec);
    EXPECT_EQ(res, 0);

    RawstorObjectSpec read_spec;
    res = target_spec(*queue, target, &read_spec);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));

    RawstorStringList* targets;
    RawstorPaginationToken token = {};
    res = location_list(*queue, location, 0, &targets, &token);
    EXPECT_EQ(res, 0);
    if (res == 0) {
        EXPECT_EQ(rawstor_string_list_size(targets), static_cast<size_t>(1));

        const char** it = rawstor_string_list_iter(targets);
        EXPECT_NE(it, nullptr);
        if (it != nullptr) {
            // Location::list() always stamps an explicit offset segment,
            // even "0" -- unlike target's own bare, offset-less form here.
            EXPECT_EQ(target + "/0", *it);

            it = rawstor_string_list_next(it);
            EXPECT_EQ(it, nullptr);
        }

        rawstor_string_list_delete(targets);
    }
    EXPECT_EQ(rawstor_pagination_token_empty(&token), 1);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

// remove() is retried by its Slot after a transient failure (e.g. ENOBUFS
// from a saturated queue), possibly after the failed attempt already
// unlinked the chunk's data file but not its meta file: the retry must
// finish the removal rather than report ENOENT. Only a chunk with nothing
// left of it is missing.
TEST(FileLifecycleTest, remove_finishes_interrupted_remove) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-00000000000c";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(*queue, target, spec), 0);

    std::filesystem::path chunk_dir = dir.path() / uuid / "0";
    ASSERT_TRUE(std::filesystem::remove(chunk_dir / "data"));
    ASSERT_TRUE(std::filesystem::exists(chunk_dir / "meta"));

    EXPECT_EQ(target_remove(*queue, target), 0);
    EXPECT_FALSE(std::filesystem::exists(dir.path() / uuid));

    EXPECT_EQ(target_remove(*queue, target), -ENOENT);
}

// A failed create() must only roll back what THIS call itself created --
// a second create() on an already-existing target fails with EEXIST, and
// must not remove() the target the first call created.
TEST(FileLifecycleTest, create_twice_preserves_existing) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-000000000001";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = target_create(*queue, target, spec);
    EXPECT_EQ(res, 0);

    res = target_create(*queue, target, spec);
    EXPECT_EQ(res, -EEXIST);

    RawstorObjectSpec read_spec;
    res = target_spec(*queue, target, &read_spec);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

// remove() on an already-removed target must fail with ENOENT, same as on
// a target that was never created at all (see file::Backend::remove()'s
// own doc comment) -- matches pyrawstor/tests/test_target.py's own
// test_remove_not_found expectation (FileNotFoundError), which this
// mirrors at the C++ level for the "removed, then removed again" shape
// specifically.
TEST(FileLifecycleTest, remove_already_removed_target_fails_with_enoent) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-000000000005";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = target_create(*queue, target, spec);
    ASSERT_EQ(res, 0);

    res = target_remove(*queue, target);
    ASSERT_EQ(res, 0);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, -ENOENT);
}

// A target naming a bound version can only be opened
// RAWSTOR_READONLY -- refused before any I/O otherwise.
TEST(FileLifecycleTest, open_version_without_readonly_is_einval) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-000000000008";
    std::string version_id = "00000000-0000-7000-8000-000000000009";
    std::string target =
        rawstd::URI(rawstd::URI(location_uri, uuid), version_id).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(*queue, target, 0, &object), -EINVAL);
}

// A file:// version is a fake snapshot: a copy of the chunk's `data` taken
// when the version is created, which later writes to the live chunk do not
// reach, and which is gone once removed. The object is bigger than the
// copy's block, with data on both sides of a block boundary and at the very
// end, so every block of the copy is exercised, zero ones included.
TEST(FileLifecycleTest, create_version_copies_data) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-00000000000c";
    std::string version_id = "00000000-0000-7000-8000-00000000000d";
    std::string live = rawstd::URI(location_uri, uuid).str();
    std::string version_target =
        rawstd::URI(rawstd::URI(live), version_id).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{};
    spec.size = (3ull << 20) + 12345;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, live, spec), 0);

    std::filesystem::path chunk_dir = dir.path() / uuid / "0";
    auto put = [&](uint64_t pos, const std::string& bytes) {
        std::fstream data(
            chunk_dir / "data", std::ios::binary | std::ios::in | std::ios::out
        );
        data.seekp(static_cast<std::streamoff>(pos));
        data.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    };
    put(0, "before");
    put((1ull << 20) - 3, "straddle");
    put(spec.size - 3, "end");

    std::string created(65536, '\0');
    ssize_t res = rawstor::tests::sync_run(&*queue, [&](auto cb, void* data) {
        return rawstor_target_create_version(
            queue.get(), live.c_str(), version_id.c_str(), created.data(),
            created.size(), cb, data
        );
    });
    ASSERT_GT(res, 0);

    std::string snapshot_bytes;
    {
        std::ifstream in(chunk_dir / "data", std::ios::binary);
        snapshot_bytes.assign(
            std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()
        );
    }
    put(0, "after!");

    auto read_head = [](const std::filesystem::path& path) {
        std::ifstream in(path, std::ios::binary);
        std::string head(6, '\0');
        in.read(head.data(), head.size());
        return head;
    };
    EXPECT_EQ(read_head(chunk_dir / version_id / "data"), "before");
    EXPECT_EQ(read_head(chunk_dir / "data"), "after!");
    {
        std::ifstream in(chunk_dir / version_id / "data", std::ios::binary);
        std::string copy(
            (std::istreambuf_iterator<char>(in)),
            std::istreambuf_iterator<char>()
        );
        EXPECT_EQ(copy.size(), spec.size);
        EXPECT_TRUE(copy == snapshot_bytes);
    }
    // No staging is left behind.
    for (const auto& entry : std::filesystem::directory_iterator(chunk_dir)) {
        EXPECT_NE(entry.path().filename().string().rfind(".partial.", 0), 0u)
            << entry.path();
    }
    for (const auto& entry :
         std::filesystem::directory_iterator(chunk_dir / version_id)) {
        EXPECT_TRUE(
            entry.path().filename() == "data" ||
            entry.path().filename() == "meta"
        ) << entry.path();
    }

    // The version has its own meta: the shape of the chunk as of the version.
    RawstorObjectMeta version_meta{};
    ASSERT_EQ(target_meta(*queue, version_target, &version_meta), 0);
    EXPECT_EQ(version_meta.spec.size, spec.size);
    EXPECT_EQ(version_meta.spec.width, spec.width);
    EXPECT_TRUE(std::filesystem::exists(chunk_dir / version_id / "meta"));

    // The copies are as private as the live files.
    for (const char* name : {"data", "meta"}) {
        EXPECT_EQ(
            std::filesystem::status(chunk_dir / version_id / name)
                .permissions(),
            std::filesystem::status(chunk_dir / name).permissions()
        ) << name;
    }

    // What an interrupted copy left behind goes with the version.
    const std::filesystem::path staging =
        chunk_dir / (".partial." + version_id + ".1.1");
    std::filesystem::create_directories(staging);
    std::ofstream((staging / "data").string()) << "x";

    // Something else in the version's directory fails the removal instead of
    // reporting a version that is still on disk as removed.
    std::filesystem::create_directories(chunk_dir / version_id / "stuck");
    EXPECT_LT(target_remove(*queue, version_target), 0);
    EXPECT_TRUE(std::filesystem::exists(chunk_dir / version_id));
    std::filesystem::remove_all(chunk_dir / version_id / "stuck");

    EXPECT_EQ(target_remove(*queue, version_target), 0);
    EXPECT_FALSE(std::filesystem::exists(chunk_dir / version_id));
    EXPECT_FALSE(std::filesystem::exists(staging));
    EXPECT_TRUE(std::filesystem::exists(chunk_dir / "data"));

    EXPECT_EQ(target_remove(*queue, live), 0);
}

// Partial files and a meta without data are no version: one is created over
// them, and removed with them.
TEST(FileLifecycleTest, version_is_created_over_partial_files) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-0000000000e2";
    std::string version_id = "00000000-0000-7000-8000-0000000000e3";
    std::string live = rawstd::URI(location_uri, uuid).str();
    std::string version_target =
        rawstd::URI(rawstd::URI(live), version_id).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, live, spec), 0);

    const std::filesystem::path version_dir =
        dir.path() / uuid / "0" / version_id;
    auto leave = [&] {
        std::filesystem::create_directories(version_dir);
        for (const char* name :
             {"meta", "data.partial.1.1", "meta.partial.1.1"}) {
            std::ofstream((version_dir / name).string()) << "x";
        }
    };

    leave();
    std::string created(65536, '\0');
    ssize_t res = rawstor::tests::sync_run(&*queue, [&](auto cb, void* data) {
        return rawstor_target_create_version(
            queue.get(), live.c_str(), version_id.c_str(), created.data(),
            created.size(), cb, data
        );
    });
    ASSERT_GT(res, 0);
    EXPECT_TRUE(std::filesystem::exists(version_dir / "data"));
    EXPECT_FALSE(std::filesystem::exists(version_dir / "data.partial.1.1"));
    EXPECT_EQ(target_remove(*queue, version_target), 0);

    leave();
    EXPECT_EQ(target_remove(*queue, version_target), 0);
    EXPECT_FALSE(std::filesystem::exists(version_dir));
    EXPECT_EQ(target_remove(*queue, live), 0);
}

// A repeat that cannot tell the current copies of a later chunk creates
// nothing, so that its rollback takes none of the versions already there.
TEST(FileLifecycleTest, repeated_version_keeps_copies_if_a_chunk_is_lost) {
    rawstor::tests::TmpDir first;
    rawstor::tests::TmpDir second;
    std::string location = rawstd::URI::uris(
        {rawstd::URI(first.uri()), rawstd::URI(second.uri())}
    );
    std::string uuid = "00000000-0000-7000-8000-0000000000e4";
    std::string version_id = "00000000-0000-7000-8000-0000000000e5";
    std::string target(65536, '\0');

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(8);

    RawstorObjectSpec spec{
        .size = 2ull << 20,
        .width = 2,
        .chunk_size = 1ull << 20,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = location_create(
        *queue, location, uuid.c_str(), spec, target.data(), target.size()
    );
    ASSERT_GT(res, 0);
    target.resize(res);

    std::string created(65536, '\0');
    auto create_version = [&] {
        return rawstor::tests::sync_run(&*queue, [&](auto cb, void* data) {
            return rawstor_target_create_version(
                queue.get(), target.c_str(), version_id.c_str(), created.data(),
                created.size(), cb, data
            );
        });
    };
    ASSERT_GT(create_version(), 0);

    // The copies of the second chunk no longer agree on its shape, so none of
    // them can be told current.
    std::filesystem::remove_all(second.path() / uuid / "100000");
    RawstorObjectSpec other{};
    other.size = 4096;
    other.width = 1;
    ASSERT_EQ(
        target_create(
            *queue,
            rawstd::URI(rawstd::URI(rawstd::URI(second.uri()), uuid), "100000")
                .str(),
            other
        ),
        0
    );
    EXPECT_EQ(create_version(), -ENOTRECOVERABLE);
    for (const auto* dir : {&first, &second}) {
        EXPECT_TRUE(
            std::filesystem::exists(
                dir->path() / uuid / "0" / version_id / "data"
            )
        ) << dir->path();
    }
}

// Removing the live chunk removes its versions with it, like the other
// backends with native versions do.
TEST(FileLifecycleTest, remove_removes_versions) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-0000000000e1";
    std::string live = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, live, spec), 0);

    std::string created(65536, '\0');
    for (const char* version_id :
         {"00000000-0000-7000-8000-0000000000e2",
          "00000000-0000-7000-8000-0000000000e3"}) {
        ssize_t res =
            rawstor::tests::sync_run(&*queue, [&](auto cb, void* data) {
                return rawstor_target_create_version(
                    queue.get(), live.c_str(), version_id, created.data(),
                    created.size(), cb, data
                );
            });
        ASSERT_GT(res, 0);
    }

    EXPECT_EQ(target_remove(*queue, live), 0);
    EXPECT_FALSE(std::filesystem::exists(dir.path() / uuid));
}

// With RAWSTOR_READONLY a version opens for reading, and reads back the
// data as of its creation. A version that does not exist has no meta
// (ENOENT).
TEST(FileLifecycleTest, open_version_readonly_reaches_backend) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-00000000000a";
    std::string version_id = "00000000-0000-7000-8000-00000000000b";
    std::string live = rawstd::URI(location_uri, uuid).str();
    std::string target = rawstd::URI(rawstd::URI(live), version_id).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, live, spec), 0);

    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(*queue, target, RAWSTOR_READONLY, &object), -ENOENT);

    std::string created(65536, '\0');
    std::filesystem::path data_path = dir.path() / uuid / "0" / "data";
    {
        std::ofstream data(data_path, std::ios::binary | std::ios::in);
        data.write("before", 6);
    }
    // Created after the write above, so the version holds "before".
    ASSERT_GT(
        rawstor::tests::sync_run(
            queue.get(),
            [&](auto cb, void* data) {
                return rawstor_target_create_version(
                    queue.get(), live.c_str(), version_id.c_str(),
                    created.data(), created.size(), cb, data
                );
            }
        ),
        0
    );
    EXPECT_EQ(target_open(*queue, target, RAWSTOR_READONLY, &object), 0);
    char head[6] = {};
    EXPECT_EQ(object_io(*queue, object, head, sizeof(head), 0), 6);
    EXPECT_EQ(std::string(head, 6), "before");
    EXPECT_EQ(object_close(*queue, object), 0);

    EXPECT_EQ(target_remove(*queue, target), 0);
    EXPECT_EQ(target_remove(*queue, live), 0);
}

// A freshly created object must read back as all zeros, even though
// nothing has ever been written to it -- file::Backend relies on a sparse
// regular file's own guarantee that an unwritten byte range always reads
// as zero, regardless of whether fallocate() actually ran (see create()'s
// own doc comment on why it preallocates at all -- performance, not
// zero-fill correctness). Poisons the buffer with a non-zero byte first so
// a bug that left it untouched can't accidentally read back as "already
// zero".
TEST(FileLifecycleTest, create_is_zero_filled) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-000000000006";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    constexpr size_t size = 1u << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = target_create(*queue, target, spec);
    ASSERT_EQ(res, 0);

    RawstorObject* object = nullptr;
    res = target_open(*queue, target, 0, &object);
    ASSERT_EQ(res, 0);

    std::vector<unsigned char> buf(size, 0xff);
    ssize_t rres = object_io(*queue, object, buf.data(), buf.size(), 0);
    EXPECT_EQ(rres, static_cast<ssize_t>(size));
    EXPECT_TRUE(std::all_of(buf.begin(), buf.end(), [](unsigned char c) {
        return c == 0;
    }));

    res = object_close(*queue, object);
    EXPECT_EQ(res, 0);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

TEST(FileLifecycleTest, create_at_default_spec_list_remove) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string location = location_uri.str();
    std::string target(65536, '\0');

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = location_create(
        *queue, location, nullptr, spec, target.data(), target.size()
    );
    ASSERT_GT(res, 0);
    ASSERT_LT((size_t)res, target.size());
    target.resize(res);

    RawstorObjectSpec read_spec = {};
    res = target_spec(*queue, target, &read_spec);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));

    RawstorStringList* targets;
    RawstorPaginationToken token = {};
    res = location_list(*queue, location, 0, &targets, &token);
    EXPECT_EQ(res, 0);
    if (res == 0) {
        EXPECT_EQ(rawstor_string_list_size(targets), static_cast<size_t>(1));

        const char** it = rawstor_string_list_iter(targets);
        EXPECT_NE(it, nullptr);
        if (it != nullptr) {
            // Location::create()/list() both always stamp an explicit
            // offset segment, even "0" -- the two agree without any
            // adjustment here.
            EXPECT_EQ(target, *it);

            it = rawstor_string_list_next(it);
            EXPECT_EQ(it, nullptr);
        }

        rawstor_string_list_delete(targets);
    }
    EXPECT_EQ(rawstor_pagination_token_empty(&token), 1);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

// rawstor_location_create() splits size into ceil(size / chunk_size)
// chunks itself when chunk_size is set -- the same (offset, mirror) shape
// a hand-built multi-offset -t/--target TARGET already names, without
// needing mds:// or any other placement orchestration.
TEST(FileLifecycleTest, create_at_chunk_size_splits_into_multiple_chunks) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string location = location_uri.str();
    std::string uuid = "00000000-0000-7000-8000-000000000003";
    std::string target(65536, '\0');

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 2ull << 20,
        .width = 1,
        .chunk_size = 1ull << 20,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = location_create(
        *queue, location, uuid.c_str(), spec, target.data(), target.size()
    );
    ASSERT_GT(res, 0);
    ASSERT_LT((size_t)res, target.size());
    target.resize(res);

    // A genuine multi-chunk target names every one of its own chunks'
    // offsets explicitly, even "0" -- 1ull << 20 is "100000" in hex.
    rawstd::URI id_uri(location_uri, uuid);
    EXPECT_EQ(
        target, rawstd::URI::uris(
                    {rawstd::URI(id_uri, "0"), rawstd::URI(id_uri, "100000")}
                )
    );

    RawstorObjectSpec read_spec = {};
    res = target_spec(*queue, target, &read_spec);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(read_spec.size, (size_t)(2ull << 20));

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

TEST(FileLifecycleTest, create_at_spec_list_remove) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string location = location_uri.str();
    std::string uuid = "00000000-0000-7000-8000-000000000002";
    std::string target(65536, '\0');

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = location_create(
        *queue, location, uuid.c_str(), spec, target.data(), target.size()
    );
    ASSERT_GT(res, 0);
    ASSERT_LT((size_t)res, target.size());
    target.resize(res);
    // Location::create() always stamps an explicit offset segment, even
    // "0" -- matching Location::list()'s own returned target strings, so
    // a caller comparing the two (pyrawstor's own Target.__eq__) sees
    // them agree.
    EXPECT_EQ(target, rawstd::URI(rawstd::URI(location_uri, uuid), "0").str());

    RawstorObjectSpec read_spec = {};
    res = target_spec(*queue, target, &read_spec);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));

    RawstorStringList* targets;
    RawstorPaginationToken token = {};
    res = location_list(*queue, location, 0, &targets, &token);
    EXPECT_EQ(res, 0);
    if (res == 0) {
        EXPECT_EQ(rawstor_string_list_size(targets), static_cast<size_t>(1));

        const char** it = rawstor_string_list_iter(targets);
        EXPECT_NE(it, nullptr);
        if (it != nullptr) {
            // Location::create()/list() both always stamp an explicit
            // offset segment, even "0" -- the two agree without any
            // adjustment here.
            EXPECT_EQ(target, *it);

            it = rawstor_string_list_next(it);
            EXPECT_EQ(it, nullptr);
        }

        rawstor_string_list_delete(targets);
    }
    EXPECT_EQ(rawstor_pagination_token_empty(&token), 1);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

TEST(FileLifecycleTest, meta_accepted_config) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location_uri(dir.uri());
    std::string uuid = "00000000-0000-7000-8000-000000000001";
    std::string target = rawstd::URI(location_uri, uuid).str();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ssize_t res = target_create(*queue, target, spec);
    EXPECT_EQ(res, 0);

    RawstorObjectMeta meta{};
    res = target_meta(*queue, target, &meta);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(meta.spec.size, 1ull << 20);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    // A one-member target has a register like any other.
    EXPECT_EQ(meta.config.epoch, 1u);
    EXPECT_NE(meta.config.sync_history[0], 0u);

    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    for (size_t i = 1; i < RAWSTOR_OBJECT_SYNC_HISTORY; ++i) {
        EXPECT_EQ(meta.config.sync_history[i], 0u);
    }

    RawstorObjectConfig next{};
    next.epoch = 3;
    next.sync_history[0] = 0x1122334455667788ull;
    next.sync_history[1] = 0xaabbccddeeff0011ull;
    res = target_set_config(*queue, target, next);
    EXPECT_EQ(res, 0);

    res = target_meta(*queue, target, &meta);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(meta.spec.size, 1ull << 20);
    // The copy keeps its own state: accepting a configuration leaves it.
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(meta.config.epoch, 3u);
    EXPECT_EQ(meta.config.sync_history[0], 0x1122334455667788ull);
    EXPECT_EQ(meta.config.sync_history[1], 0xaabbccddeeff0011ull);
    EXPECT_EQ(meta.config.sync_history[2], 0u);

    res = target_remove(*queue, target);
    EXPECT_EQ(res, 0);
}

TEST(OstLifecycleTest, create_spec_remove) {
    rawstor::tests::Server server(8753, 256);

    rawstd::URI location_uri((rawstor::tests::loc("ost", 8753)));
    std::string uuid = "00000000-0000-7000-8000-000000000003";
    std::string target = rawstd::URI(location_uri, uuid).str();

    RawstorFrameMetaPayload meta_body = {
        .account_id = {},
        .size = 1ull << 20,
        .state = RAWSTOR_OBJECT_SYNC_STATE_DIRTY,
        .chunk_shift = 20,
        .width = 1,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 7,
                .sync_history =
                    {0x1122334455667788ull, 0xaabbccddeeff0011ull, 0, 0, 0},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .revision = {},
                .plan_id = {},
                .plan_gen = 0,
                .source = {},
                .target = {},
            },
        .promised = {},
        .accepted = {},
        .stripe_width = 0,
        .failure_domain = 0,
        .version_size = 0,
    };

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    {
        RawstorObjectSpec spec{
            .size = 1ull << 20,
            .width = 1,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };

        ssize_t res = target_create(*queue, target, spec);
        EXPECT_EQ(res, 0);
    }

    {
        RawstorObjectSpec read_spec;
        ssize_t res = target_spec(*queue, target, &read_spec);
        EXPECT_EQ(res, 0);
        EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));
    }

    {
        RawstorObjectMeta meta{};
        ssize_t res = target_meta(*queue, target, &meta);
        EXPECT_EQ(res, 0);
        EXPECT_EQ(meta.spec.size, 1ull << 20);
        EXPECT_EQ(meta.spec.chunk_size, 1ull << 20);
        EXPECT_EQ(meta.config.epoch, 7u);
        EXPECT_EQ(meta.config.sync_history[0], 0x1122334455667788ull);
        EXPECT_EQ(meta.config.sync_history[1], 0xaabbccddeeff0011ull);
        EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    }

    {
        RawstorObjectConfig sync_state{};
        sync_state.epoch = 8;
        sync_state.sync_history[0] = 0x99ull;
        ssize_t res = target_set_config(*queue, target, sync_state);
        EXPECT_EQ(res, 0);
    }

    {
        ssize_t res = target_remove(*queue, target);
        EXPECT_EQ(res, 0);
    }
}

TEST(OstLifecycleTest, release_reconnects_after_a_lost_response) {
    rawstor::tests::Server server(8755, 256);
    {
        rawstor::tests::Session session(server);
        session.cmd_release_request();
    }
    {
        rawstor::tests::Session session(server);
        session.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }
    auto queue = rawio::Queue::create(16);
    auto finish = [&]<typename T>(rawstd::Task<T> task) -> T {
        while (!task.done()) {
            queue->wait();
        }
        return task.get();
    };
    auto slot = finish(
        rawstor::Slot::create(
            *queue, rawstd::URI(rawstor::tests::loc("ost", 8755))
        )
    );
    EXPECT_NO_THROW(finish(slot->release({}, 0, {})));
    finish(slot->close());
}

// A bound version's META asks the far end about that version: the
// version_id rides the request's own RawstorFrameBasicPayload.
TEST(OstLifecycleTest, meta_of_bound_version_carries_version_id) {
    rawstor::tests::Server server(8755, 256);

    rawstd::URI location_uri((rawstor::tests::loc("ost", 8755)));
    std::string uuid = "00000000-0000-7000-8000-000000000004";
    std::string version_str = "00000000-0000-7000-8000-000000000005";
    std::string target =
        rawstd::URI(rawstd::URI(location_uri, uuid), version_str).str();

    RawstorFrameMetaPayload meta_body = {
        .account_id = {},
        .size = 1ull << 20,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 1,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 7,
                .sync_history = {0x11ull},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .revision = {},
                .plan_id = {},
                .plan_gen = 0,
                .source = {},
                .target = {},
            },
        .promised = {},
        .accepted = {},
        .stripe_width = 0,
        .failure_domain = 0,
        .version_size = 0,
    };

    auto requested = std::make_shared<RawstdUUID>();
    {
        rawstor::tests::Session s(server);
        server.read(
            "RAWSTOR_CMD_META <<<", sizeof(RawstorFrameBasic),
            [requested](const void* buf) {
                const RawstorFrameBasic* frame =
                    static_cast<const RawstorFrameBasic*>(buf);
                memcpy(
                    requested->bytes, frame->payload.version_id,
                    sizeof(requested->bytes)
                );
            }
        );
        s.cmd_meta_response(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorObjectMeta meta{};
    ssize_t res = target_meta(*queue, target, &meta);
    EXPECT_EQ(res, 0);
    EXPECT_EQ(meta.spec.size, 1ull << 20);

    RawstdUUID expected;
    ASSERT_EQ(rawstd_uuid_from_string(&expected, version_str.c_str()), 0);
    EXPECT_EQ(rawstd_uuid_cmp(requested.get(), &expected), 0);
}

// LIST_VERSIONS asks the far end about the object's own chunk, and every
// returned id becomes that version's own target string.
TEST(OstLifecycleTest, versions_over_wire) {
    rawstor::tests::Server server(8756, 256);

    rawstd::URI location_uri((rawstor::tests::loc("ost", 8756)));
    std::string uuid = "00000000-0000-7000-8000-000000000006";
    std::string target = rawstd::URI(location_uri, uuid).str();
    std::string versions[2] = {
        "00000000-0000-7000-8000-000000000007",
        "00000000-0000-7000-8000-000000000008",
    };

    RawstorFrameVersionEntry entries[2];
    for (size_t i = 0; i < 2; ++i) {
        RawstdUUID version_id;
        ASSERT_EQ(rawstd_uuid_from_string(&version_id, versions[i].c_str()), 0);
        memcpy(
            entries[i].version_id, version_id.bytes,
            sizeof(entries[i].version_id)
        );
    }

    auto requested = std::make_shared<RawstdUUID>();
    {
        rawstor::tests::Session s(server);
        server.read(
            "RAWSTOR_CMD_LIST_VERSIONS <<<", sizeof(RawstorFrameBasic),
            [requested](const void* buf) {
                const RawstorFrameBasic* frame =
                    static_cast<const RawstorFrameBasic*>(buf);
                memcpy(
                    requested->bytes, frame->payload.object_id,
                    sizeof(requested->bytes)
                );
            }
        );
        RawstorFrameResponse response = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_LIST_VERSIONS,
                .cid = 0,
            },
            .body = {
                .hash = rawstd_hash_scalar(entries, sizeof(entries)),
                .res = static_cast<int32_t>(sizeof(entries)),
            },
        };
        iovec iov[2] = {
            {.iov_base = &response, .iov_len = sizeof(response)},
            {.iov_base = entries, .iov_len = sizeof(entries)},
        };
        server.writev("RAWSTOR_CMD_LIST_VERSIONS >>>", iov, 2);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    RawstorStringList* list = nullptr;
    ssize_t res =
        rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
            return rawstor_target_versions(
                queue.get(), target.c_str(), &list, cb, data
            );
        });
    ASSERT_EQ(res, 2);

    std::vector<std::string> got;
    for (const char** it = rawstor_string_list_iter(list); it != nullptr;
         it = rawstor_string_list_next(it)) {
        got.push_back(*it);
    }
    rawstor_string_list_delete(list);
    ASSERT_EQ(got.size(), 2u);
    EXPECT_EQ(
        got[0], rawstd::URI(rawstd::URI(location_uri, uuid), versions[0]).str()
    );
    EXPECT_EQ(
        got[1], rawstd::URI(rawstd::URI(location_uri, uuid), versions[1]).str()
    );

    RawstdUUID expected;
    ASSERT_EQ(rawstd_uuid_from_string(&expected, uuid.c_str()), 0);
    EXPECT_EQ(rawstd_uuid_cmp(requested.get(), &expected), 0);
}

TEST(OstLifecycleTest, create_at_default_spec_remove) {
    rawstor::tests::Server server(8753, 256);

    rawstd::URI location_uri((rawstor::tests::loc("ost", 8753)));
    std::string location = location_uri.str();
    std::string target(65536, '\0');

    RawstorFrameMetaPayload meta_body = {
        .account_id = {},
        .size = 1ull << 20,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 1,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 0,
                .sync_history = {0},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .revision = {},
                .plan_id = {},
                .plan_gen = 0,
                .source = {},
                .target = {},
            },
        .promised = {},
        .accepted = {},
        .stripe_width = 0,
        .failure_domain = 0,
        .version_size = 0,
    };

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    {
        RawstorObjectSpec spec{
            .size = 1ull << 20,
            .width = 1,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };

        ssize_t res = location_create(
            *queue, location, nullptr, spec, target.data(), target.size()
        );
        ASSERT_GT(res, 0);
        ASSERT_LT((size_t)res, target.size());
        target.resize(res);
    }

    {
        RawstorObjectSpec read_spec = {};
        ssize_t res = target_spec(*queue, target, &read_spec);
        EXPECT_EQ(res, 0);
        EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));
    }

    {
        ssize_t res = target_remove(*queue, target);
        EXPECT_EQ(res, 0);
    }
}

TEST(OstLifecycleTest, create_at_spec_remove) {
    rawstor::tests::Server server(8753, 256);

    rawstd::URI location_uri((rawstor::tests::loc("ost", 8753)));
    std::string location = location_uri.str();
    std::string uuid = "00000000-0000-7000-8000-000000000004";
    std::string target(65536, '\0');

    RawstorFrameMetaPayload meta_body = {
        .account_id = {},
        .size = 1ull << 20,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 1,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 0,
                .sync_history = {0},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .revision = {},
                .plan_id = {},
                .plan_gen = 0,
                .source = {},
                .target = {},
            },
        .promised = {},
        .accepted = {},
        .stripe_width = 0,
        .failure_domain = 0,
        .version_size = 0,
    };

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta_body);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(2);

    {
        RawstorObjectSpec spec{
            .size = 1ull << 20,
            .width = 1,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };

        ssize_t res = location_create(
            *queue, location, uuid.c_str(), spec, target.data(), target.size()
        );
        ASSERT_GT(res, 0);
        ASSERT_LT((size_t)res, target.size());
        target.resize(res);
        // Location::create() always stamps an explicit offset segment,
        // even "0" -- Location::list()'s own doc comment.
        EXPECT_EQ(
            target, rawstd::URI(rawstd::URI(location_uri, uuid), "0").str()
        );
    }

    {
        RawstorObjectSpec read_spec = {};
        ssize_t res = target_spec(*queue, target, &read_spec);
        EXPECT_EQ(res, 0);
        EXPECT_EQ(read_spec.size, (size_t)(1ull << 20));
    }

    {
        ssize_t res = target_remove(*queue, target);
        EXPECT_EQ(res, 0);
    }
}

} // unnamed namespace

TEST(ExclusiveWriterTest, ost_serializes_writers_but_allows_readers) {
    rawstor::tests::OstServer server(19872);
    auto queue = rawio::Queue::create(16);
    auto target = server.location() + "/00000000-0000-7000-8000-000000000006";
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    RawstorObject *writer = nullptr, *other = nullptr;
    constexpr int exclusive = RAWSTOR_EXCLUSIVE_WRITER;
    EXPECT_EQ(
        target_open(*queue, target, exclusive | RAWSTOR_READONLY, &other),
        -EINVAL
    );
    ASSERT_EQ(target_open(*queue, target, exclusive, &writer), 0);
    EXPECT_EQ(target_open(*queue, target, exclusive, &other), -EBUSY);
    EXPECT_EQ(target_open(*queue, target, 0, &other), -EBUSY);
    ASSERT_EQ(target_open(*queue, target, RAWSTOR_READONLY, &other), 0);
    std::vector<char> buf(4096, 'x');
    ASSERT_EQ(object_io(*queue, writer, buf.data(), buf.size(), 0, true), 4096);
    std::vector<char> readback(buf.size());
    EXPECT_EQ(
        object_io(*queue, other, readback.data(), readback.size(), 0), 4096
    );
    EXPECT_EQ(readback, buf);
    EXPECT_EQ(object_close(*queue, other), 0);
    EXPECT_EQ(object_close(*queue, writer), 0);
    ASSERT_EQ(target_open(*queue, target, 0, &writer), 0);
    EXPECT_EQ(target_open(*queue, target, exclusive, &other), -EBUSY);
    ASSERT_EQ(target_open(*queue, target, 0, &other), 0);
    EXPECT_EQ(object_close(*queue, other), 0);
    EXPECT_EQ(object_close(*queue, writer), 0);
    // Submit both before pumping either completion.
    struct Open {
        RawstorObject* object = nullptr;
        ssize_t status = -EINPROGRESS;
    } a, b;
    for (auto* attempt : {&a, &b}) {
        ASSERT_EQ(
            rawstor_target_open(
                queue.get(), target.c_str(), exclusive, &attempt->object,
                [](ssize_t status, void* data) {
                    static_cast<Open*>(data)->status = status;
                    return 0;
                },
                attempt
            ),
            0
        );
    }
    while (a.status == -EINPROGRESS || b.status == -EINPROGRESS) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    if (a.status != 0) {
        std::swap(a, b);
    }
    ASSERT_EQ(a.status, 0);
    EXPECT_EQ(b.status, -EBUSY);
    EXPECT_EQ(b.object, nullptr);
    EXPECT_EQ(object_close(*queue, a.object), 0);
}

TEST(ExclusiveWriterTest, rejects_unsupported_placement_before_connecting) {
    auto queue = rawio::Queue::create(2);
    RawstorObject* object = nullptr;
    const std::string path = "/00000000-0000-7000-8000-000000000006";
    for (const auto& target : {
             "file:///dev/shm" + path,
             "file:///dev/shm/a" + path + ",ost://127.0.0.1:9011" + path,
         }) {
        EXPECT_EQ(
            target_open(*queue, target, RAWSTOR_EXCLUSIVE_WRITER, &object),
            -EOPNOTSUPP
        );
        EXPECT_EQ(object, nullptr);
    }
}

TEST(ExclusiveWriterTest, disconnected_handle_cannot_acquire_a_new_grant) {
    auto queue = rawio::Queue::create(16);
    const std::string path = "/00000000-0000-7000-8000-000000000007";
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 1;
    RawstorObject* writer = nullptr;
    {
        rawstor::tests::OstServer server(19873);
        auto target = server.location() + path;
        ASSERT_EQ(target_create(*queue, target, spec), 0);
        ASSERT_EQ(
            target_open(*queue, target, RAWSTOR_EXCLUSIVE_WRITER, &writer), 0
        );
    }
    // The same endpoint and UUID accept new opens again.
    rawstor::tests::OstServer replacement(19873);
    auto target = replacement.location() + path;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    std::vector<char> buf(4096, 'x');
    EXPECT_LT(object_io(*queue, writer, buf.data(), buf.size(), 0, true), 0);
    object_close(*queue, writer);
    ASSERT_EQ(
        target_open(*queue, target, RAWSTOR_EXCLUSIVE_WRITER, &writer), 0
    );
    ASSERT_EQ(object_io(*queue, writer, buf.data(), buf.size(), 0), 4096);
    EXPECT_EQ(buf, std::vector<char>(4096, 0));
    EXPECT_EQ(object_close(*queue, writer), 0);
}

TEST(ExclusiveWriterTest, mirrors_and_releases_every_data_copy) {
    rawstor::tests::OstServer a(19874), b(19875);
    auto queue = rawio::Queue::create(32);
    const std::string path = "/00000000-0000-7000-8000-000000000008";
    const auto first = a.location() + path, second = b.location() + path;
    const auto target = first + "," + second;
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    constexpr int exclusive = RAWSTOR_EXCLUSIVE_WRITER;
    RawstorObject *writer = nullptr, *other = nullptr;
    ASSERT_EQ(target_open(*queue, target, exclusive, &writer), 0);
    EXPECT_EQ(target_open(*queue, target, 0, &other), -EBUSY);
    EXPECT_EQ(
        target_open(*queue, second + "," + first, exclusive, &other), -EBUSY
    );
    std::vector<char> buf(4096, 'm');
    ASSERT_EQ(object_io(*queue, writer, buf.data(), buf.size(), 0, true), 4096);
    for (const auto& copy : {first, second}) {
        EXPECT_EQ(target_open(*queue, copy, 0, &other), -EBUSY);
        ASSERT_EQ(
            target_open(*queue, copy, RAWSTOR_READONLY | RAWSTOR_FORCE, &other),
            0
        );
        std::vector<char> result(buf.size());
        ASSERT_EQ(
            object_io(*queue, other, result.data(), result.size(), 0), 4096
        );
        EXPECT_EQ(result, buf);
        EXPECT_EQ(object_close(*queue, other), 0);
    }
    ASSERT_EQ(object_close(*queue, writer), 0);
    EXPECT_EQ(target_open(*queue, first, exclusive, &other), -EOPNOTSUPP);
    ASSERT_EQ(target_open(*queue, target, 0, &writer), 0);
    EXPECT_EQ(target_open(*queue, target, exclusive, &other), -EBUSY);
    EXPECT_EQ(object_close(*queue, writer), 0);
}

TEST(ExclusiveWriterTest, opens_degraded_three_way_mirror_only_with_majority) {
    auto queue = rawio::Queue::create(32);
    rawstor::tests::OstServer a(19876);
    auto b = std::make_unique<rawstor::tests::OstServer>(19877);
    auto c = std::make_unique<rawstor::tests::OstServer>(19878);
    const std::string path = "/00000000-0000-7000-8000-000000000009";
    auto target = a.location() + path + "," + b->location() + path + "," +
                  c->location() + path;
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 3;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    RawstorObject *writer = nullptr, *other = nullptr;
    constexpr int exclusive = RAWSTOR_EXCLUSIVE_WRITER;
    // Two free replicas cannot turn a known conflict into a degraded open.
    ASSERT_EQ(target_open(*queue, c->location() + path, 0, &other), 0);
    EXPECT_EQ(target_open(*queue, target, exclusive, &writer), -EBUSY);
    ASSERT_EQ(object_close(*queue, other), 0);
    c.reset();
    ASSERT_EQ(target_open(*queue, target, exclusive, &writer), 0);
    EXPECT_EQ(target_open(*queue, target, exclusive, &other), -EBUSY);
    std::vector<char> buf(4096, 'q');
    EXPECT_EQ(object_io(*queue, writer, buf.data(), buf.size(), 0, true), 4096);
    EXPECT_EQ(object_close(*queue, writer), 0);
    b.reset();
    EXPECT_EQ(target_open(*queue, target, exclusive, &writer), -ENOTCONN);
    // Failed acquisition releases the surviving grant without waiting
    // for the disconnect grace to expire.
    RawstorObject* local = nullptr;
    ASSERT_EQ(target_open(*queue, a.location() + path, 0, &local), 0);
    EXPECT_EQ(object_close(*queue, local), 0);
}

TEST(ExclusiveWriterTest, witness_cannot_replace_a_data_grant) {
    auto queue = rawio::Queue::create(32);
    rawstor::tests::OstServer a(19879), witness(19880);
    auto b = std::make_unique<rawstor::tests::OstServer>(19881);
    const std::string path = "/00000000-0000-7000-8000-000000000010";
    auto target = a.location() + path + "," + b->location() + path + "," +
                  witness.location() + path;
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    RawstorObject* writer = nullptr;
    constexpr int exclusive = RAWSTOR_EXCLUSIVE_WRITER;
    ASSERT_EQ(target_open(*queue, target, exclusive, &writer), 0);
    ASSERT_EQ(object_close(*queue, writer), 0);
    b.reset();
    EXPECT_EQ(target_open(*queue, target, exclusive, &writer), -ENOTCONN);
    // Failed acquisition releases the surviving grant without waiting
    // for the disconnect grace to expire.
    RawstorObject* local = nullptr;
    ASSERT_EQ(target_open(*queue, a.location() + path, 0, &local), 0);
    EXPECT_EQ(object_close(*queue, local), 0);
}

TEST(ExclusiveWriterTest, reader_acquires_releases_and_survives_contention) {
    auto queue = rawio::Queue::create(32);
    rawstor::tests::OstServer a(19882), b(19883);
    const std::string path = "/00000000-0000-7000-8000-000000000011";
    auto target = a.location() + path + "," + b.location() + path;
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    RawstorObject *first = nullptr, *second = nullptr;
    ASSERT_EQ(target_open(*queue, target, RAWSTOR_READONLY, &first), 0);
    ASSERT_EQ(target_open(*queue, target, RAWSTOR_READONLY, &second), 0);
    auto change = [&](RawstorObject* object, auto fn) {
        return rawstor::tests::sync_run(queue.get(), [&](auto cb, void* data) {
            return fn(object, cb, data);
        });
    };
    std::vector<char> buf(4096, 'w'), readback(4096);
    ASSERT_EQ(change(first, rawstor_object_acquire_writer), 0);
    EXPECT_EQ(change(first, rawstor_object_acquire_writer), -EALREADY);
    EXPECT_EQ(change(second, rawstor_object_acquire_writer), -EBUSY);
    ASSERT_EQ(object_io(*queue, first, buf.data(), buf.size(), 0, true), 4096);
    ASSERT_EQ(
        object_io(*queue, second, readback.data(), readback.size(), 0), 4096
    );
    EXPECT_EQ(buf, readback);
    // Submit the downgrade before pumping the asynchronous write.
    bool done = false;
    ASSERT_EQ(
        rawstor_object_pwrite(
            first, buf.data(), buf.size(), 4096, false,
            [](size_t n, int error, void* data) {
                EXPECT_EQ(error, 0);
                EXPECT_EQ(n, 4096u);
                *static_cast<bool*>(data) = true;
                return 0;
            },
            &done
        ),
        0
    );
    ASSERT_EQ(change(first, rawstor_object_release_writer), 0);
    EXPECT_TRUE(done);
    readback.assign(buf.size(), 0);
    ASSERT_EQ(
        object_io(*queue, first, readback.data(), readback.size(), 4096), 4096
    );
    EXPECT_EQ(buf, readback);
    EXPECT_EQ(
        object_io(*queue, first, buf.data(), buf.size(), 0, true), -EROFS
    );
    ASSERT_EQ(change(second, rawstor_object_acquire_writer), 0);
    EXPECT_EQ(change(first, rawstor_object_acquire_writer), -EBUSY);
    EXPECT_EQ(object_close(*queue, first), 0);
    EXPECT_EQ(object_close(*queue, second), 0);
}

TEST(ExclusiveWriterTest, close_drains_a_pending_writer_transition) {
    auto queue = rawio::Queue::create(16);
    rawstor::tests::OstServer server(19886);
    const auto target =
        server.location() + "/00000000-0000-7000-8000-000000000014";
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 1;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(*queue, target, RAWSTOR_READONLY, &object), 0);
    ssize_t acquired = -EINPROGRESS;
    ASSERT_EQ(
        rawstor_object_acquire_writer(
            object,
            [](ssize_t result, void* data) {
                *static_cast<ssize_t*>(data) = result;
                return 0;
            },
            &acquired
        ),
        0
    );
    for (auto fn :
         {rawstor_object_acquire_writer, rawstor_object_release_writer,
          rawstor_object_flush}) {
        EXPECT_EQ(
            rawstor::tests::sync_run(
                queue.get(),
                [&](auto cb, void* data) { return fn(object, cb, data); }
            ),
            -EBUSY
        );
    }
    std::vector<char> buf(4096);
    EXPECT_EQ(object_io(*queue, object, buf.data(), buf.size(), 0), -EBUSY);
    EXPECT_EQ(object_close(*queue, object), 0);
    EXPECT_EQ(acquired, 0);
    ASSERT_EQ(
        target_open(*queue, target, RAWSTOR_EXCLUSIVE_WRITER, &object), 0
    );
    EXPECT_EQ(object_close(*queue, object), 0);
}

TEST(ExclusiveWriterTest, explicit_queue_join_shares_the_grant) {
    auto first = rawio::Queue::create(32);
    auto second = rawio::Queue::create(32);
    rawstor::tests::OstServer a(19894), b(19895);
    const std::string path = "/00000000-0000-7000-8000-000000000017";
    const auto target = a.location() + path + "," + b.location() + path;
    RawstorObjectSpec spec{};
    spec.size = 1u << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(*first, target, spec), 0);
    constexpr int exclusive = RAWSTOR_EXCLUSIVE_WRITER;
    RawstorObject *owner = nullptr, *peer = nullptr, *other = nullptr;
    ASSERT_EQ(target_open(*first, target, exclusive, &owner), 0);
    auto join = [&]() {
        return rawstor::tests::sync_run(second.get(), [&](auto cb, void* data) {
            return rawstor_object_open_writer_queue(
                second.get(), owner, &peer, cb, data
            );
        });
    };
    ASSERT_EQ(join(), 0);
    std::vector<char> data(4096, 'a'), actual(data.size());
    ASSERT_EQ(
        object_io(*first, owner, data.data(), data.size(), 0, true), 4096
    );
    ASSERT_EQ(object_io(*second, peer, actual.data(), actual.size(), 0), 4096);
    EXPECT_EQ(actual, data);
    EXPECT_EQ(target_open(*second, target, exclusive, &other), -EBUSY);
    ASSERT_EQ(
        rawstor::tests::sync_run(
            first.get(),
            [&](auto cb, void* ctx) {
                return rawstor_object_release_writer(owner, cb, ctx);
            }
        ),
        0
    );
    EXPECT_EQ(target_open(*first, target, 0, &other), -EBUSY);
    ASSERT_EQ(
        object_io(*second, peer, data.data(), data.size(), 4096, true), 4096
    );
    EXPECT_EQ(object_close(*second, peer), 0);
    EXPECT_EQ(join(), -EOPNOTSUPP);
    EXPECT_EQ(peer, nullptr);
    ASSERT_EQ(target_open(*second, target, exclusive, &other), 0);
    EXPECT_EQ(object_close(*second, other), 0);
    EXPECT_EQ(object_close(*first, owner), 0);
}

TEST(ExclusiveWriterTest, concurrent_queues_write_disjoint_ranges) {
    rawstor::tests::OstServer a(19910), b(19911), c(19912);
    const std::string path = "/00000000-0000-7000-8000-000000000021";
    const auto target = a.location() + path + "," + b.location() + path + "," +
                        c.location() + path;
    auto queue = rawio::Queue::create(32);
    RawstorObjectSpec spec{};
    spec.width = 3;
    spec.size = 1u << 20;
    ASSERT_EQ(target_create(*queue, target, spec), 0);
    RawstorObject* writer = nullptr;
    ASSERT_EQ(
        target_open(*queue, target, RAWSTOR_EXCLUSIVE_WRITER, &writer), 0
    );

    // The source queue stays idle while the other threads join and write.
    constexpr size_t queues = 4, blocks = 8, size = 4096;
    std::vector<std::future<void>> workers;
    for (size_t i = 0; i < queues; ++i) {
        workers.push_back(std::async(std::launch::async, [writer, i]() {
            auto local = rawio::Queue::create(32);
            RawstorObject* peer = nullptr;
            ASSERT_EQ(
                rawstor::tests::sync_run(
                    local.get(),
                    [&](auto cb, void* ctx) {
                        return rawstor_object_open_writer_queue(
                            local.get(), writer, &peer, cb, ctx
                        );
                    }
                ),
                0
            );
            std::vector<char> data(size, 'a' + i);
            for (size_t j = 0; j < blocks; ++j) {
                EXPECT_EQ(
                    object_io(
                        *local, peer, data.data(), size,
                        size * (blocks * i + j), true
                    ),
                    static_cast<ssize_t>(size)
                );
            }
            EXPECT_EQ(object_close(*local, peer), 0);
        }));
    }
    for (auto& worker : workers) {
        worker.get();
    }
    std::vector<char> result(size);
    for (size_t i = 0; i < queues * blocks; ++i) {
        EXPECT_EQ(
            object_io(*queue, writer, result.data(), size, size * i),
            static_cast<ssize_t>(size)
        );
        EXPECT_EQ(result, std::vector<char>(size, 'a' + i / blocks));
    }
    EXPECT_EQ(object_close(*queue, writer), 0);
}
