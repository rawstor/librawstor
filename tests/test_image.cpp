// Images (src/image.cpp): export to a file, create from a file and create
// from another object, over a real MDS + OST pair so the multi-chunk
// object path is the one exercised.
#include "object_env.hpp"
#include "opts.h"
#include "rawio_sync.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>

#include <rawstor/location.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include <cerrno>
#include <cstdlib>

namespace {

const size_t chunk_size = 512ull << 10;

// Drives one image call to its last callback, collecting every call, and
// checks what the progress contract promises: percentages strictly increase
// (so none repeats), nothing but the last call is 100 or negative, and
// nothing follows the last call. Returns 0 when the last call is 100, else
// its negative errno. `on_call` sees every call as it arrives.
template <typename F>
ssize_t image_run(
    rawio::Queue& queue, F&& submit, std::vector<ssize_t>* calls_out = nullptr,
    std::function<void(ssize_t)> on_call = nullptr
) {
    struct Op {
        std::vector<ssize_t> calls;
        std::function<void(ssize_t)> on_call;
        bool done = false;
    } op;
    op.on_call = std::move(on_call);

    int (*cb)(ssize_t, void*) = [](ssize_t result, void* data) -> int {
        Op* op = static_cast<Op*>(data);
        EXPECT_FALSE(op->done) << "a call after the last one: " << result;
        op->calls.push_back(result);
        op->done = result < 0 || result == 100;
        if (op->on_call) {
            op->on_call(result);
        }
        return 0;
    };

    int res = submit(cb, static_cast<void*>(&op));
    if (res < 0) {
        return res;
    }
    int wait_failures = 0;
    while (!op.done) {
        int wait_res = rawio_wait(&queue);
        EXPECT_GE(wait_res, 0);
        // A queue that keeps failing never completes the call, and the call
        // still points at `op` on this stack: stop here, loudly, rather than
        // wait for ever.
        if (wait_res >= 0) {
            wait_failures = 0;
        } else if (++wait_failures >= 100) {
            ADD_FAILURE() << "rawio_wait() keeps failing: " << wait_res;
            std::abort();
        }
    }
    // Let anything that would wrongly follow the last call arrive.
    for (int i = 0; i < 4; ++i) {
        rawio_wait_timeout(&queue, 1);
    }

    EXPECT_FALSE(op.calls.empty());
    for (size_t i = 0; i + 1 < op.calls.size(); ++i) {
        EXPECT_GE(op.calls[i], 0);
        EXPECT_LT(op.calls[i], 100);
        if (op.calls[i + 1] >= 0) {
            EXPECT_LT(op.calls[i], op.calls[i + 1]);
        }
    }
    if (calls_out != nullptr) {
        *calls_out = op.calls;
    }
    return op.calls.back() == 100 ? 0 : op.calls.back();
}

ssize_t target_create_from_file(
    rawio::Queue& queue, const std::string& target, const std::string& path,
    const RawstorObjectSpec& spec, std::vector<ssize_t>* calls = nullptr
) {
    return image_run(
        queue,
        [&](auto cb, void* data) {
            return rawstor_target_create_from_file(
                &queue, target.c_str(), path.c_str(), &spec, nullptr, cb, data
            );
        },
        calls
    );
}

ssize_t target_create_from_target(
    rawio::Queue& queue, const std::string& target, const std::string& source,
    const RawstorObjectSpec& spec, std::vector<ssize_t>* calls = nullptr
) {
    return image_run(
        queue,
        [&](auto cb, void* data) {
            return rawstor_target_create_from_target(
                &queue, target.c_str(), source.c_str(), &spec, nullptr, cb, data
            );
        },
        calls
    );
}

ssize_t target_export(
    rawio::Queue& queue, const std::string& target, const std::string& path,
    std::vector<ssize_t>* calls = nullptr, int flags = 0
) {
    return image_run(
        queue,
        [&](auto cb, void* data) {
            return rawstor_target_export(
                &queue, target.c_str(), path.c_str(), flags, nullptr, cb, data
            );
        },
        calls
    );
}

// A flag the call under test is cancelled with, set by the call that reports
// `percent` or more.
struct CancelAt {
    volatile int cancel = 0;
    ssize_t percent;

    explicit CancelAt(ssize_t at) : percent(at) {}

    std::function<void(ssize_t)> hook() {
        return [this](ssize_t result) {
            if (result >= percent) {
                cancel = 1;
            }
        };
    }
};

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

std::string
object_target(const rawstor::tests::ObjectEnv& env, const char* uuid) {
    rawstd::URI location_uri(env.location());
    return rawstd::URI(location_uri, uuid).str();
}

std::string pattern(size_t size) {
    std::string ret(size, '\0');
    for (size_t i = 0; i < size; ++i) {
        // Distinct per byte position within and across chunks; a zero
        // stretch in the middle is a hole in a sparse export.
        ret[i] = (i >= size / 3 && i < size / 2)
                     ? '\0'
                     : static_cast<char>(1 + (i * 131 + i / chunk_size) % 251);
    }
    return ret;
}

void write_file(const std::filesystem::path& path, const std::string& data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(data.data(), static_cast<std::streamsize>(data.size()));
}

std::string read_file(const std::filesystem::path& path) {
    std::ifstream f(path, std::ios::binary);
    return std::string(
        std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()
    );
}

RawstorObjectSpec mds_spec(uint64_t size) {
    RawstorObjectSpec spec{};
    spec.size = size;
    spec.width = 1;
    spec.chunk_size = chunk_size;
    return spec;
}

} // namespace

// A file becomes a four-chunk object and comes back out byte for byte,
// then the object is copied to a second one, which exports the same bytes.
TEST(ImageTest, file_to_object_to_object_to_file) {
    rawstor::tests::ObjectEnv env(8920, 8921);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    std::string data = pattern(4 * chunk_size);
    write_file(dir.path() / "in.img", data);
    std::string first =
        object_target(env, "018f4e2a-4000-7000-8000-000000000001");
    std::string second =
        object_target(env, "018f4e2a-4000-7000-8000-000000000002");

    std::vector<ssize_t> calls;
    ASSERT_EQ(
        target_create_from_file(
            *queue, first, (dir.path() / "in.img").string(), mds_spec(0), &calls
        ),
        0
    );
    // 2 MiB in 1 MiB blocks: at least the start, the half and the end.
    EXPECT_GE(calls.size(), 3u);
    EXPECT_EQ(calls.front(), 0);
    EXPECT_EQ(calls.back(), 100);
    RawstorObjectSpec spec{};
    ASSERT_EQ(target_spec(*queue, first, &spec), 0);
    EXPECT_EQ(spec.size, data.size());

    ASSERT_EQ(
        target_export(*queue, first, (dir.path() / "first.img").string()), 0
    );
    EXPECT_EQ(read_file(dir.path() / "first.img"), data);

    ASSERT_EQ(target_create_from_target(*queue, second, first, mds_spec(0)), 0);
    ASSERT_EQ(
        target_export(*queue, second, (dir.path() / "second.img").string()), 0
    );
    EXPECT_EQ(read_file(dir.path() / "second.img"), data);

    EXPECT_EQ(target_remove(*queue, first), 0);
    EXPECT_EQ(target_remove(*queue, second), 0);
}

// With a rate set, an export takes at least what its bytes take at that rate,
// and the file is still the object byte for byte.
TEST(ImageTest, an_export_reads_no_faster_than_its_rate) {
    rawstor::tests::ObjectEnv env(8922, 8923);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(128);

    // Four 1 MiB blocks.
    std::string data = pattern(8 * chunk_size);
    write_file(dir.path() / "in.img", data);
    std::string target =
        object_target(env, "018f4e2a-4000-7000-8000-000000000011");
    ASSERT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(), mds_spec(0)
        ),
        0
    );

    // 4 MiB/s: a block a quarter of a second, three waits between four.
    RawstorOpts opts{};
    opts.export_rate = 4u << 20;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    auto begin = std::chrono::steady_clock::now();
    ssize_t res =
        target_export(*queue, target, (dir.path() / "out.img").string());
    auto elapsed = std::chrono::steady_clock::now() - begin;
    rawstor_opts_initialize(nullptr);

    ASSERT_EQ(res, 0);
    EXPECT_GE(elapsed, std::chrono::milliseconds(700));
    EXPECT_EQ(read_file(dir.path() / "out.img"), data);
}

// A mirror short of its quorum is not exported, unless the export is forced:
// then the reachable member is read as it is.
TEST(ImageTest, a_forced_export_reads_a_mirror_below_quorum) {
    rawstor::tests::TmpDir dir, first, second;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    std::string data = pattern(chunk_size / 4);
    write_file(dir.path() / "in.img", data);
    std::string uuid = "018f4e2a-4000-7000-8000-000000000003";
    std::string target =
        first.uri() + "/" + uuid + "," + second.uri() + "/" + uuid;
    RawstorObjectSpec spec{};
    spec.width = 2;
    ASSERT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(), spec
        ),
        0
    );

    std::filesystem::path offline = second.path().string() + "-offline";
    std::filesystem::rename(second.path(), offline);
    std::string out = (dir.path() / "out.img").string();
    EXPECT_EQ(target_export(*queue, target, out), -ENOTCONN);
    EXPECT_EQ(target_export(*queue, target, out, nullptr, RAWSTOR_FORCE), 0);
    EXPECT_EQ(read_file(out), data);
    EXPECT_EQ(
        target_export(*queue, target, out, nullptr, RAWSTOR_READONLY), -EINVAL
    );
    std::filesystem::rename(offline, second.path());
}

// The object may be larger than the file; the tail reads back as zero.
TEST(ImageTest, larger_size_pads_with_zeros) {
    rawstor::tests::ObjectEnv env(8922, 8923);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    std::string data = pattern(chunk_size);
    write_file(dir.path() / "in.img", data);
    std::string target =
        object_target(env, "018f4e2a-4000-7000-8000-000000000003");

    ASSERT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(),
            mds_spec(2 * chunk_size)
        ),
        0
    );
    ASSERT_EQ(
        target_export(*queue, target, (dir.path() / "out.img").string()), 0
    );
    EXPECT_EQ(
        read_file(dir.path() / "out.img"), data + std::string(chunk_size, '\0')
    );

    EXPECT_EQ(target_remove(*queue, target), 0);
}

TEST(ImageTest, smaller_size_is_einval_and_creates_nothing) {
    rawstor::tests::ObjectEnv env(8924, 8925);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    write_file(dir.path() / "in.img", pattern(2 * chunk_size));
    std::string target =
        object_target(env, "018f4e2a-4000-7000-8000-000000000004");

    EXPECT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(),
            mds_spec(chunk_size)
        ),
        -EINVAL
    );
    RawstorObjectSpec spec{};
    EXPECT_EQ(target_spec(*queue, target, &spec), -ENOENT);
}

TEST(ImageTest, missing_sources_fail_and_create_nothing) {
    rawstor::tests::ObjectEnv env(8926, 8927);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    std::string absent =
        object_target(env, "018f4e2a-4000-7000-8000-000000000005");
    std::string target =
        object_target(env, "018f4e2a-4000-7000-8000-000000000006");
    RawstorObjectSpec spec{};

    EXPECT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "absent.img").string(), mds_spec(0)
        ),
        -ENOENT
    );
    EXPECT_EQ(
        target_create_from_target(*queue, target, absent, mds_spec(0)), -ENOENT
    );
    EXPECT_EQ(target_spec(*queue, target, &spec), -ENOENT);
    EXPECT_EQ(
        target_export(*queue, absent, (dir.path() / "out.img").string()),
        -ENOENT
    );
}

// A copy that fails once the new object exists removes it again: the source
// reports more data than its file holds, so reading the second block fails
// after the destination was created and half filled.
TEST(ImageTest, a_failed_copy_removes_the_new_object) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    write_file(dir.path() / "in.img", pattern(3 << 20));
    std::string source_id = "018f4e2a-4000-7000-8000-000000000007";
    std::string target_id = "018f4e2a-4000-7000-8000-000000000008";
    std::string source = "file://" + dir.path().string() + "/" + source_id;
    std::string target = "file://" + dir.path().string() + "/" + target_id;
    RawstorObjectSpec spec{};
    spec.width = 1;
    ASSERT_EQ(
        target_create_from_file(
            *queue, source, (dir.path() / "in.img").string(), spec
        ),
        0
    );
    std::filesystem::resize_file(
        dir.path() / source_id / "0" / "data", 1 << 20
    );

    std::vector<ssize_t> calls;
    EXPECT_LT(
        target_create_from_target(*queue, target, source, spec, &calls), 0
    );
    EXPECT_LT(calls.back(), 0);
    EXPECT_FALSE(std::filesystem::exists(dir.path() / target_id));

    EXPECT_EQ(target_remove(*queue, source), 0);
}

// A size left to the source is rounded up to the chunk size: an mds:// object
// is whole chunks, and a file rarely is.
TEST(ImageTest, a_size_left_to_the_source_is_rounded_up_to_the_chunk_size) {
    rawstor::tests::ObjectEnv env(8928, 8929);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    std::string data = pattern(chunk_size + chunk_size / 2);
    write_file(dir.path() / "in.img", data);
    std::string target =
        object_target(env, "018f4e2a-4000-7000-8000-000000000009");

    ASSERT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(), mds_spec(0)
        ),
        0
    );
    RawstorObjectSpec spec{};
    ASSERT_EQ(target_spec(*queue, target, &spec), 0);
    EXPECT_EQ(spec.size, 2 * chunk_size);

    ASSERT_EQ(
        target_export(*queue, target, (dir.path() / "out.img").string()), 0
    );
    EXPECT_EQ(
        read_file(dir.path() / "out.img"),
        data + std::string(chunk_size / 2, '\0')
    );

    EXPECT_EQ(target_remove(*queue, target), 0);
}

namespace {

ssize_t location_create_from_file(
    rawio::Queue& queue, const std::string& location, const char* uuid,
    const std::string& path, const RawstorObjectSpec& spec, char* target,
    size_t size, std::vector<ssize_t>* calls = nullptr
) {
    return image_run(
        queue,
        [&](auto cb, void* data) {
            return rawstor_location_create_from_file(
                &queue, location.c_str(), uuid, path.c_str(), &spec, target,
                size, nullptr, cb, data
            );
        },
        calls
    );
}

ssize_t location_create_from_target(
    rawio::Queue& queue, const std::string& location, const char* uuid,
    const std::string& source, const RawstorObjectSpec& spec, char* target,
    size_t size, std::vector<ssize_t>* calls = nullptr
) {
    return image_run(
        queue,
        [&](auto cb, void* data) {
            return rawstor_location_create_from_target(
                &queue, location.c_str(), uuid, source.c_str(), &spec, target,
                size, nullptr, cb, data
            );
        },
        calls
    );
}

} // namespace

// The target string comes back before anything is done, the id generated or
// the one asked for, and the object it names holds the file.
TEST(ImageTest, a_location_creates_an_object_from_a_file) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string location = "file://" + dir.path().string();

    std::string data = pattern(3 << 19);
    write_file(dir.path() / "in.img", data);
    RawstorObjectSpec spec{};
    spec.width = 1;

    char generated[4096];
    std::vector<ssize_t> calls;
    ASSERT_EQ(
        location_create_from_file(
            *queue, location, nullptr, (dir.path() / "in.img").string(), spec,
            generated, sizeof(generated), &calls
        ),
        0
    );
    EXPECT_EQ(calls.back(), 100);
    ASSERT_EQ(
        target_export(*queue, generated, (dir.path() / "out.img").string()), 0
    );
    EXPECT_EQ(read_file(dir.path() / "out.img"), data);

    const char* uuid = "018f4e2a-4000-7000-8000-00000000000a";
    char named[4096];
    ASSERT_EQ(
        location_create_from_file(
            *queue, location, uuid, (dir.path() / "in.img").string(), spec,
            named, sizeof(named)
        ),
        0
    );
    EXPECT_NE(std::string(named).find(uuid), std::string::npos);
    EXPECT_NE(std::string(generated), std::string(named));

    EXPECT_EQ(target_remove(*queue, generated), 0);
    EXPECT_EQ(target_remove(*queue, named), 0);
}

TEST(ImageTest, a_location_creates_an_object_from_an_object) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string location = "file://" + dir.path().string();

    std::string data = pattern(3 << 19);
    write_file(dir.path() / "in.img", data);
    RawstorObjectSpec spec{};
    spec.width = 1;

    char origin[4096];
    ASSERT_EQ(
        location_create_from_file(
            *queue, location, nullptr, (dir.path() / "in.img").string(), spec,
            origin, sizeof(origin)
        ),
        0
    );

    char copy[4096];
    ASSERT_EQ(
        location_create_from_target(
            *queue, location, nullptr, origin, spec, copy, sizeof(copy)
        ),
        0
    );
    ASSERT_EQ(
        target_export(*queue, copy, (dir.path() / "copy.img").string()), 0
    );
    EXPECT_EQ(read_file(dir.path() / "copy.img"), data);

    EXPECT_EQ(target_remove(*queue, copy), 0);
    EXPECT_EQ(target_remove(*queue, origin), 0);
}

// A target string that does not fit is refused before anything is created.
TEST(ImageTest, a_location_target_that_does_not_fit_creates_nothing) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);
    std::string location = "file://" + dir.path().string();

    write_file(dir.path() / "in.img", pattern(4096));
    RawstorObjectSpec spec{};
    spec.width = 1;
    const char* uuid = "018f4e2a-4000-7000-8000-00000000000b";

    char small[16];
    EXPECT_EQ(
        location_create_from_file(
            *queue, location, uuid, (dir.path() / "in.img").string(), spec,
            small, sizeof(small)
        ),
        -ENAMETOOLONG
    );
    EXPECT_EQ(
        location_create_from_file(
            *queue, location, uuid, (dir.path() / "in.img").string(), spec,
            nullptr, 0
        ),
        -ENAMETOOLONG
    );
    EXPECT_FALSE(std::filesystem::exists(dir.path() / uuid));
}

TEST(ImageTest, a_location_of_an_mds_rounds_a_size_left_to_the_file_up) {
    rawstor::tests::ObjectEnv env(8930, 8931);
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    std::string data = pattern(chunk_size + chunk_size / 2);
    write_file(dir.path() / "in.img", data);

    char target[4096];
    ASSERT_EQ(
        location_create_from_file(
            *queue, env.location(), nullptr, (dir.path() / "in.img").string(),
            mds_spec(0), target, sizeof(target)
        ),
        0
    );
    RawstorObjectSpec spec{};
    ASSERT_EQ(target_spec(*queue, target, &spec), 0);
    EXPECT_EQ(spec.size, 2 * chunk_size);

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A cancelled export stops between blocks, and the callback ends with
// -ECANCELED rather than 100; the file written so far stays.
TEST(ImageTest, a_cancelled_export_ends_with_ecanceled) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    write_file(dir.path() / "in.img", pattern(4 << 20));
    std::string target = "file://" + dir.path().string() +
                         "/018f4e2a-4000-7000-8000-00000000000a";
    RawstorObjectSpec spec{};
    spec.width = 1;
    ASSERT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(), spec
        ),
        0
    );

    CancelAt at(25);
    std::string out = (dir.path() / "out.img").string();
    std::vector<ssize_t> calls;
    EXPECT_EQ(
        image_run(
            *queue,
            [&](auto cb, void* data) {
                return rawstor_target_export(
                    queue.get(), target.c_str(), out.c_str(), 0, &at.cancel, cb,
                    data
                );
            },
            &calls, at.hook()
        ),
        -ECANCELED
    );
    EXPECT_EQ(calls.back(), -ECANCELED);
    EXPECT_TRUE(std::filesystem::exists(out));

    EXPECT_EQ(target_remove(*queue, target), 0);
}

// A cancelled import removes the object it had made, whether it was filled
// from a file or from another object.
TEST(ImageTest, a_cancelled_import_removes_the_new_object) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    write_file(dir.path() / "in.img", pattern(4 << 20));
    std::string base = "file://" + dir.path().string() + "/";
    std::string source = base + "018f4e2a-4000-7000-8000-00000000000b";
    RawstorObjectSpec spec{};
    spec.width = 1;
    ASSERT_EQ(
        target_create_from_file(
            *queue, source, (dir.path() / "in.img").string(), spec
        ),
        0
    );

    for (bool from_file : {true, false}) {
        std::string id = from_file ? "018f4e2a-4000-7000-8000-00000000000c"
                                   : "018f4e2a-4000-7000-8000-00000000000d";
        std::string target = base + id;
        std::string path = (dir.path() / "in.img").string();
        CancelAt at(25);
        std::vector<ssize_t> calls;
        EXPECT_EQ(
            image_run(
                *queue,
                [&](auto cb, void* data) {
                    return from_file
                               ? rawstor_target_create_from_file(
                                     queue.get(), target.c_str(), path.c_str(),
                                     &spec, &at.cancel, cb, data
                                 )
                               : rawstor_target_create_from_target(
                                     queue.get(), target.c_str(),
                                     source.c_str(), &spec, &at.cancel, cb, data
                                 );
                },
                &calls, at.hook()
            ),
            -ECANCELED
        ) << from_file;
        EXPECT_EQ(calls.back(), -ECANCELED);
        EXPECT_FALSE(std::filesystem::exists(dir.path() / id)) << from_file;
    }

    EXPECT_EQ(target_remove(*queue, source), 0);
}

// A flag that is set before the call starts stops it before anything is made.
TEST(ImageTest, a_call_cancelled_before_it_starts_creates_nothing) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    write_file(dir.path() / "in.img", pattern(2 << 20));
    std::string id = "018f4e2a-4000-7000-8000-00000000000e";
    std::string target = "file://" + dir.path().string() + "/" + id;
    std::string path = (dir.path() / "in.img").string();
    RawstorObjectSpec spec{};
    spec.width = 1;
    volatile int cancel = 1;
    EXPECT_EQ(
        image_run(
            *queue,
            [&](auto cb, void* data) {
                return rawstor_target_create_from_file(
                    queue.get(), target.c_str(), path.c_str(), &spec, &cancel,
                    cb, data
                );
            }
        ),
        -ECANCELED
    );
    EXPECT_FALSE(std::filesystem::exists(dir.path() / id));
}

// An export cancelled before it starts leaves the file it would have written
// as it was: opening it truncates it.
TEST(ImageTest, an_export_cancelled_before_it_starts_keeps_the_file) {
    rawstor::tests::TmpDir dir;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    write_file(dir.path() / "in.img", pattern(2 << 20));
    std::string target = "file://" + dir.path().string() +
                         "/018f4e2a-4000-7000-8000-00000000000f";
    RawstorObjectSpec spec{};
    spec.width = 1;
    ASSERT_EQ(
        target_create_from_file(
            *queue, target, (dir.path() / "in.img").string(), spec
        ),
        0
    );

    std::string out = (dir.path() / "out.img").string();
    write_file(out, "what was there");
    volatile int cancel = 1;
    EXPECT_EQ(
        image_run(
            *queue,
            [&](auto cb, void* data) {
                return rawstor_target_export(
                    queue.get(), target.c_str(), out.c_str(), 0, &cancel, cb,
                    data
                );
            }
        ),
        -ECANCELED
    );
    EXPECT_EQ(read_file(out), "what was there");

    EXPECT_EQ(target_remove(*queue, target), 0);
}
