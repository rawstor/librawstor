#include "backend.hpp"
#include "raw_backend.hpp"
#include "tmp_dir.hpp"

#include <ost/server.hpp>

#include <rawio/queue.hpp>

#include <rawlogstore/store.hpp>

#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/rawio.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <cstring>
#include <filesystem>
#include <future>
#include <netinet/in.h>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

template <typename T>
T run_task(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        try {
            q.wait_timeout(1000);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME)
                throw;
        }
    }
    return t.get();
}

RawstdUUID make_uuid(uint8_t tag) {
    RawstdUUID u{};
    for (size_t i = 0; i < sizeof(u.bytes); ++i) {
        u.bytes[i] = static_cast<uint8_t>(tag + i);
    }
    return u;
}

TEST(RawBackendTest, LifecycleReadWriteSnapshotsAndReopen) {
    rawstor::tests::TmpDir dir;
    std::string store_path = (dir.path() / "raw_store.img").string();
    rawstd::URI uri("raw://" + store_path + "?size=33554432"); // 32 MiB

    auto q = rawio::Queue::create(64);
    RawstdUUID id = make_uuid(1);
    RawstdUUID owner = make_uuid(2);
    RawstdUUID owner2 = make_uuid(3);
    RawstdUUID ver_id = make_uuid(4);
    RawstdUUID sess_id = make_uuid(5);
    RawstdUUID idem = make_uuid(6);

    RawstorObjectSpec spec{};
    spec.size = 4ULL << 20; // 4 MiB
    spec.width = 1;
    spec.chunk_size = 4ULL << 20;

    std::vector<uint8_t> v1(4096, 0xAA);
    std::vector<uint8_t> v2(4096, 0xBB);
    std::vector<uint8_t> rbuf(4096, 0);

    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
        run_task(*q, b->set_object(sess_id, id, 0, 0));

        // Write v1 + flush
        EXPECT_EQ(
            run_task(*q, b->pwrite(v1.data(), v1.size(), 0, true, 0)), v1.size()
        );
        EXPECT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0, 0)), rbuf.size()
        );
        EXPECT_EQ(rbuf, v1);

        // Native O(1) CoW snapshot via create_version
        run_task(*q, b->create_version(idem, id, 0, ver_id));
        auto vers = run_task(*q, b->list_versions(id, 0));
        ASSERT_EQ(vers.size(), 1u);
        EXPECT_EQ(rawstd_uuid_cmp(&vers[0], &ver_id), 0);

        // Overwrite live with v2
        EXPECT_EQ(
            run_task(*q, b->pwrite(v2.data(), v2.size(), 0, true, 0)), v2.size()
        );
        EXPECT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0, 0)), rbuf.size()
        );
        EXPECT_EQ(rbuf, v2);

        // Read snapshot ver_id -> must still see v1!
        auto b_snap = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b_snap->set_version(sess_id, id, 0, ver_id));
        EXPECT_EQ(
            run_task(*q, b_snap->pread(rbuf.data(), rbuf.size(), 0, 0)),
            rbuf.size()
        );
        EXPECT_EQ(rbuf, v1);
        run_task(*q, b_snap->close());

        // Meta / set_state / set_owner / list_chunks / info
        run_task(
            *q, b->set_state(
                    id, 0, RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
                    RAWSTOR_OBJECT_SYNC_STATE_DIRTY
                )
        );
        run_task(*q, b->set_owner(idem, id, 0, owner2));
        auto metas = run_task(*q, b->meta(id, 0));
        ASSERT_EQ(metas.size(), 1u);
        EXPECT_EQ(metas[0].state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
        EXPECT_EQ(
            std::memcmp(
                metas[0].account_id, owner2.bytes, sizeof(owner2.bytes)
            ),
            0
        );

        std::vector<rawstor::ChunkGroup> groups;
        RawstdUUID token{};
        run_task(*q, b->list_chunks(RawstdUUID{}, 10, groups, token));
        ASSERT_EQ(groups.size(), 1u);
        EXPECT_EQ(rawstd_uuid_cmp(&groups[0].id, &id), 0);

        auto li = run_task(*q, b->info());
        // 32 MiB store with 4 MiB segments: 7 pool segments - 1 META - 2
        // reserved META = 4 usable segments (16 MiB); 1 live AU + 1 snapshot
        // AU = 8 KiB used.
        EXPECT_EQ(li.total, 16ULL << 20);
        EXPECT_EQ(li.used, 8192u);
        EXPECT_LT(li.used, li.total);

        run_task(*q, b->close());
    }

    // The registry holds weak handles, so the last close makes the next open
    // recover from disk.

    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->set_object(sess_id, id, 0, 0));
        EXPECT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0, 0)), rbuf.size()
        );
        EXPECT_EQ(rbuf, v2);

        auto b_snap = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b_snap->set_version(sess_id, id, 0, ver_id));
        EXPECT_EQ(
            run_task(*q, b_snap->pread(rbuf.data(), rbuf.size(), 0, 0)),
            rbuf.size()
        );
        EXPECT_EQ(rbuf, v1);
        run_task(*q, b_snap->close());

        // write_zeroes on live -> live reads zeros, snapshot still sees v1
        EXPECT_EQ(run_task(*q, b->write_zeroes(4096, 0, true, true, 0)), 4096u);
        EXPECT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0, 0)), rbuf.size()
        );
        EXPECT_EQ(rbuf, std::vector<uint8_t>(4096, 0));

        // Remove snapshot & remove chunk
        run_task(*q, b->remove_version(idem, id, 0, ver_id));
        EXPECT_TRUE(run_task(*q, b->list_versions(id, 0)).empty());
        run_task(*q, b->remove(idem, id, 0));
        run_task(*q, b->close());
    }
}

TEST(RawBackendTest, IdempotencyPaginationAndReadOnlyErrors) {
    rawstor::tests::TmpDir dir;
    std::string store_path = (dir.path() / "raw_idem.img").string();
    rawstd::URI uri("raw://" + store_path + "?size=33554432");

    auto q = rawio::Queue::create(64);
    RawstdUUID owner1 = make_uuid(10);
    RawstdUUID owner2 = make_uuid(20);
    RawstdUUID sess_id = make_uuid(30);
    RawstdUUID idem1 = make_uuid(40);
    RawstdUUID idem2 = make_uuid(50);

    RawstorObjectSpec spec{};
    spec.size = 1ULL << 20;
    spec.width = 1;
    spec.chunk_size = 1ULL << 20;

    auto b = run_task(*q, rawstor::Backend::create(*q, uri));

    // Create 5 chunks across 2 owners
    for (int i = 0; i < 5; ++i) {
        RawstdUUID id = make_uuid(static_cast<uint8_t>(100 + i * 5));
        run_task(
            *q, b->create(
                    idem1, id, 0, spec, RAWSTOR_MEMBER_DATA,
                    (i < 3) ? owner1 : owner2
                )
        );
    }

    // Idempotent retry with SAME idempotency_key succeeds!
    RawstdUUID id0 = make_uuid(100);
    EXPECT_NO_THROW(run_task(
        *q, b->create(idem1, id0, 0, spec, RAWSTOR_MEMBER_DATA, owner1)
    ));

    // Duplicate create with DIFFERENT idempotency_key fails with EEXIST!
    try {
        run_task(
            *q, b->create(idem2, id0, 0, spec, RAWSTOR_MEMBER_DATA, owner1)
        );
        FAIL() << "Expected EEXIST";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EEXIST);
    }

    // Paginate list_chunks with limit=2
    std::vector<rawstor::ChunkGroup> page;
    RawstdUUID token{};
    size_t total_listed = 0;
    do {
        run_task(*q, b->list_chunks(RawstdUUID{}, 2, page, token));
        total_listed += page.size();
    } while (!rawstd_uuid_is_nil(&token));
    EXPECT_EQ(total_listed, 5u);

    // Filter by owner2 -> must return exactly 2 chunks
    token = RawstdUUID{};
    run_task(*q, b->list_chunks(RawstdUUID{}, 10, page, token, owner2));
    EXPECT_EQ(page.size(), 2u);

    // A nil account selects its own objects, while nullopt lists all owners.
    token = {};
    run_task(*q, b->list_chunks(RawstdUUID{}, 10, page, token, RawstdUUID{}));
    EXPECT_TRUE(page.empty());
    auto nil_owned = make_uuid(125);
    run_task(
        *q,
        b->create(idem1, nil_owned, 0, spec, RAWSTOR_MEMBER_DATA, RawstdUUID{})
    );
    token = {};
    run_task(*q, b->list_chunks(RawstdUUID{}, 10, page, token, RawstdUUID{}));
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&page.front().id, &nil_owned), 0);
    EXPECT_TRUE(rawstd_uuid_is_nil(&page.front().account));
    token = {};
    run_task(*q, b->list_chunks(RawstdUUID{}, 10, page, token));
    EXPECT_EQ(page.size(), 6u);

    // Readonly bind rejects pwrite and discard with EBADF
    run_task(*q, b->set_object(sess_id, id0, 0, RAWSTOR_READONLY));
    std::vector<uint8_t> buf(4096, 1);
    try {
        run_task(*q, b->pwrite(buf.data(), buf.size(), 0, false, 0));
        FAIL() << "Expected EBADF on readonly write";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EBADF);
    }
    run_task(*q, b->close());
}

struct PublicSyncRes {
    bool done = false;
    int error = 0;
    size_t n = 0;
};

int pub_status_cb(ssize_t res, void* data) {
    auto* r = static_cast<PublicSyncRes*>(data);
    r->error = (res < 0) ? static_cast<int>(-res) : 0;
    r->done = true;
    return 0;
}

int pub_io_cb(size_t n, int err, void* data) {
    auto* r = static_cast<PublicSyncRes*>(data);
    r->n = n;
    r->error = err;
    r->done = true;
    return 0;
}

void wait_pub(RawIOQueue* q, PublicSyncRes& r) {
    while (!r.done) {
        ASSERT_EQ(rawio_wait(q), 0);
    }
    ASSERT_EQ(r.error, 0);
}

TEST(RawBackendTest, TwoWayMirrorOverRaw) {
    rawstor::tests::TmpDir dir;
    std::string left_path = (dir.path() / "mirror_left.img").string();
    std::string right_path = (dir.path() / "mirror_right.img").string();
    const std::string uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    std::string target =
        "raw://" + left_path + "/" + uuid + ",raw://" + right_path + "/" + uuid;

    RawIOQueue* q = nullptr;
    ASSERT_EQ(rawio_queue_create(128, &q), 0);

    RawstorObjectSpec spec{};
    spec.size = 4ULL << 20;
    spec.width = 2;
    spec.chunk_size = 4ULL << 20;

    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_target_create(q, target.c_str(), &spec, pub_status_cb, &r),
            0
        );
        wait_pub(q, r);
    }

    RawstorObject* obj = nullptr;
    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_target_open(q, target.c_str(), 0, &obj, pub_status_cb, &r),
            0
        );
        wait_pub(q, r);
        ASSERT_NE(obj, nullptr);
    }

    std::vector<uint8_t> wbuf(4096, 0x7E), rbuf(4096, 0);
    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_object_pwrite(
                obj, wbuf.data(), wbuf.size(), 8192, true, pub_io_cb, &r
            ),
            0
        );
        wait_pub(q, r);
        EXPECT_EQ(r.n, wbuf.size());
    }
    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_object_pread(
                obj, rbuf.data(), rbuf.size(), 8192, pub_io_cb, &r
            ),
            0
        );
        wait_pub(q, r);
        EXPECT_EQ(rbuf, wbuf);
    }
    {
        PublicSyncRes r;
        ASSERT_EQ(rawstor_object_close(obj, pub_status_cb, &r), 0);
        wait_pub(q, r);
    }

    // Verify BOTH mirror legs independently have the exact data!
    for (const auto& leg : {left_path, right_path}) {
        std::string single = "raw://" + leg + "/" + uuid;
        RawstorObject* lo = nullptr;
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_target_open(
                q, single.c_str(), RAWSTOR_READONLY, &lo, pub_status_cb, &r
            ),
            0
        );
        wait_pub(q, r);
        std::fill(rbuf.begin(), rbuf.end(), 0);
        PublicSyncRes rr;
        ASSERT_EQ(
            rawstor_object_pread(
                lo, rbuf.data(), rbuf.size(), 8192, pub_io_cb, &rr
            ),
            0
        );
        wait_pub(q, rr);
        EXPECT_EQ(rbuf, wbuf);
        PublicSyncRes cr;
        ASSERT_EQ(rawstor_object_close(lo, pub_status_cb, &cr), 0);
        wait_pub(q, cr);
    }

    rawio_queue_delete(q);
}

TEST(RawBackendTest, OstServerOverRawBackend) {
    rawstor::tests::TmpDir dir;
    std::string raw_path = (dir.path() / "ost_raw.img").string();
    std::string ost_loc = "raw://" + raw_path;

    // Bind ephemeral localhost port for rawstor-ost server
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    sockaddr_in sin{};
    socklen_t slen = sizeof(sin);
    ASSERT_EQ(
        ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&sin), &slen), 0
    );
    uint16_t port = ntohs(sin.sin_port);

    rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
    int wake_w = wake.release_write();
    int wake_r = wake.release_read();

    auto ready = std::make_shared<std::promise<void>>();
    auto ready_fut = ready->get_future();

    std::thread server_th([listen_fd, ost_loc, wake_r, ready]() {
        try {
            rawstor::ostserver::Server s(
                256, listen_fd, ost_loc.c_str(), wake_r
            );
            ready->set_value();
            s.loop();
        } catch (...) {
            try {
                ready->set_exception(std::current_exception());
            } catch (...) {
            }
        }
    });
    struct ServerCleanup {
        std::thread& thread;
        int wake_w;
        int wake_r;
        int listen_fd;
        bool active = true;

        ~ServerCleanup() {
            if (!active)
                return;
            char byte = 1;
            while (::write(wake_w, &byte, 1) < 0 && errno == EINTR) {
            }
            if (thread.joinable())
                thread.join();
            ::close(wake_w);
            ::close(wake_r);
            ::close(listen_fd);
        }
    } server_cleanup{server_th, wake_w, wake_r, listen_fd};
    ready_fut.get();

    const std::string uuid = "12345678-1234-1234-1234-123456789abc";
    std::string target = "ost://127.0.0.1:" + std::to_string(port) + "/" + uuid;

    RawIOQueue* q = nullptr;
    ASSERT_EQ(rawio_queue_create(128, &q), 0);

    RawstorObjectSpec spec{};
    spec.size = 4ULL << 20;
    spec.width = 1;
    spec.chunk_size = 4ULL << 20;

    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_target_create(q, target.c_str(), &spec, pub_status_cb, &r),
            0
        );
        wait_pub(q, r);
    }

    RawstorObject* obj = nullptr;
    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_target_open(q, target.c_str(), 0, &obj, pub_status_cb, &r),
            0
        );
        wait_pub(q, r);
        ASSERT_NE(obj, nullptr);
    }

    std::vector<uint8_t> wbuf(4096, 0xC3), rbuf(4096, 0);
    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_object_pwrite(
                obj, wbuf.data(), wbuf.size(), 4096, true, pub_io_cb, &r
            ),
            0
        );
        wait_pub(q, r);
    }
    {
        PublicSyncRes r;
        ASSERT_EQ(
            rawstor_object_pread(
                obj, rbuf.data(), rbuf.size(), 4096, pub_io_cb, &r
            ),
            0
        );
        wait_pub(q, r);
        EXPECT_EQ(rbuf, wbuf);
    }
    {
        PublicSyncRes r;
        ASSERT_EQ(rawstor_object_close(obj, pub_status_cb, &r), 0);
        wait_pub(q, r);
    }

    rawio_queue_delete(q);

    // Gracefully stop OST server
    char byte = 1;
    EXPECT_EQ(::write(wake_w, &byte, 1), 1);
    server_th.join();
    ::close(wake_w);
    ::close(wake_r);
    ::close(listen_fd);
    server_cleanup.active = false;
}

TEST(RawBackendTest, FormatGeometryAndRetry) {
    rawstor::tests::TmpDir dir;
    auto q = rawio::Queue::create(64);
    auto open = [&](const std::string& path, const std::string& opts) {
        return run_task(
            *q, rawstor::Backend::create(
                    *q, rawstd::URI("raw://" + path + "?" + opts)
                )
        );
    };
    auto path = dir.path() / "retry.img";
    EXPECT_THROW(open(path, "size=16M"), std::system_error);
    if (std::filesystem::exists(path)) {
        EXPECT_EQ(std::filesystem::file_size(path), 0u);
    }
    // Non-empty unformatted image must not be auto-formatted without format=1.
    {
        rawlog::RawDevice blank(path, 16ULL << 20);
    }
    try {
        (void)open(path, "size=32M&au_size=64k");
        FAIL() << "auto-formatted a non-empty unformatted image";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }
    auto b = open(path, "size=32M&au_size=64k&format=1");
    // 7 pool segments (4 MiB each) - 1 META - 2 reserved META = 16 MiB usable.
    EXPECT_EQ(run_task(*q, b->info()).total, 16ULL << 20);
    run_task(*q, b->close());
    {
        rawlog::RawDevice dev(path, 32ULL << 20);
        auto s = run_task(*q, rawlog::Store::open(*q, dev));
        ASSERT_TRUE(s);
        EXPECT_EQ(s->config().au_size, 65536u);
        EXPECT_EQ(s->config().seg_aus, 64u);
    }
    auto small = dir.path() / "small.img";
    auto tiny = open(small, "size=8M&seg_aus=64");
    run_task(*q, tiny->close());
    auto reopened = open(small, "size=64M");
    // 31 pool segments (256 KiB each) - 1 META - 2 reserved META = 7 MiB.
    EXPECT_EQ(run_task(*q, reopened->info()).total, 7ULL << 20);
    EXPECT_EQ(std::filesystem::file_size(small), 8ULL << 20);
    run_task(*q, reopened->close());
}

TEST(RawBackendTest, UriParams64kAuAndReopen) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "hdd64k.img").string();
    std::string uri_str =
        "raw://" + img_path + "?size=64M&au_size=64k&seg_aus=64";

    auto q = rawio::Queue::create(64);
    RawstdUUID owner = make_uuid(61);
    RawstdUUID obj_id = make_uuid(62);
    RawstdUUID idem = make_uuid(63);

    RawstorObjectSpec sp{};
    sp.size = 256 * 1024;
    sp.chunk_size = 256 * 1024;
    sp.width = 1;

    std::vector<uint8_t> wbuf(4096, 0x5C);
    std::vector<uint8_t> rbuf(4096, 0);

    {
        auto b =
            run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        run_task(
            *q, b->create(idem, obj_id, 0, sp, RAWSTOR_MEMBER_DATA, owner)
        );
        run_task(*q, b->set_object(RawstdUUID{}, obj_id, 0, 0));

        // Write a 4 KiB slice inside a 64 KiB AU (offset 64K + 8K) and flush
        ASSERT_EQ(
            run_task(
                *q, b->pwrite(wbuf.data(), wbuf.size(), 65536 + 8192, true, 0)
            ),
            4096u
        );
        ASSERT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 65536 + 8192, 0)),
            4096u
        );
        EXPECT_EQ(rbuf, wbuf);
        run_task(*q, b->close());
    }

    {
        // Reopen without query params: reads 64 KiB AU format from superblock!
        auto b = run_task(
            *q, rawstor::Backend::create(*q, rawstd::URI("raw://" + img_path))
        );
        run_task(*q, b->set_object(RawstdUUID{}, obj_id, 0, RAWSTOR_READONLY));
        std::fill(rbuf.begin(), rbuf.end(), 0);
        ASSERT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 65536 + 8192, 0)),
            4096u
        );
        EXPECT_EQ(rbuf, wbuf);
        run_task(*q, b->close());
    }
}

TEST(RawBackendTest, RemovedVersionDoesNotAliasHolesOrRecreatedVersion) {
    for (auto au : {"4k", "64k"}) {
        rawstor::tests::TmpDir dir;
        auto path = (dir.path() / "versions.img").string();
        rawstd::URI uri("raw://" + path + "?size=32M&seg_aus=64&au_size=" + au);
        auto q = rawio::Queue::create(64);
        auto id = make_uuid(1), key = make_uuid(2), version = make_uuid(3);
        auto live = run_task(*q, rawstor::Backend::create(*q, uri));
        auto snap = run_task(*q, rawstor::Backend::create(*q, uri));
        RawstorObjectSpec spec{};
        spec.size = spec.chunk_size = 1ULL << 20;
        spec.width = 1;
        run_task(
            *q,
            live->create(key, id, 0, spec, RAWSTOR_MEMBER_DATA, make_uuid(4))
        );
        run_task(*q, live->set_object(key, id, 0, 0));
        std::vector<uint8_t> buf(4096, 42);
        run_task(*q, live->pwrite(buf.data(), buf.size(), 0, true, 0));
        run_task(*q, live->create_version(key, id, 0, version));
        run_task(*q, snap->set_version(key, id, 0, version));
        run_task(*q, live->write_zeroes(65536, 0, true, true, 0));
        run_task(*q, live->remove_version(key, id, 0, version));
        for (bool recreate : {false, true}) {
            if (recreate)
                run_task(
                    *q, live->create_version(make_uuid(5), id, 0, version)
                );
            try {
                run_task(*q, snap->pread(buf.data(), buf.size(), 0, 0));
                ADD_FAILURE()
                    << "read from a deleted generation with AU " << au;
            } catch (const std::system_error& e) {
                EXPECT_EQ(e.code().value(), ENOENT);
            }
        }
        run_task(*q, snap->close());
        run_task(*q, live->close());
    }
}

TEST(RawBackendTest, ZeroesRespectAllocationHintAfterReopen) {
    for (bool unmap : {false, true}) {
        rawstor::tests::TmpDir dir;
        auto path = (dir.path() / "zeroes.img").string();
        rawstd::URI uri("raw://" + path + "?size=32M&au_size=64k&seg_aus=64");
        auto q = rawio::Queue::create(64);
        auto id = make_uuid(1), key = make_uuid(2);
        constexpr size_t au = 65536;
        RawstorObjectSpec spec{};
        spec.size = spec.chunk_size = 3 * au;
        spec.width = 1;
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(
            *q, b->create(key, id, 0, spec, RAWSTOR_MEMBER_DATA, make_uuid(3))
        );
        run_task(*q, b->set_object(key, id, 0, 0));
        std::vector<uint8_t> data(3 * au, 42), got(data.size());
        run_task(*q, b->pwrite(data.data(), data.size(), 0, true, 0));
        run_task(*q, b->create_version(key, id, 0, make_uuid(4)));
        run_task(*q, b->write_zeroes(3 * au - 8192, 4096, unmap, true, 0));
        run_task(*q, b->close());
        rawlog::RawDevice dev(path, 32ULL << 20);
        auto s = run_task(*q, rawlog::Store::open(*q, dev));
        ASSERT_TRUE(s);
        ASSERT_TRUE(run_task(*q, s->read(*q, 1, 0, got.data(), 3, 0)));
        EXPECT_EQ(data, got);
        ASSERT_TRUE(run_task(*q, s->read(*q, 1, 0, got.data(), 3)));
        std::fill(data.begin() + 4096, data.end() - 4096, 0);
        EXPECT_EQ(data, got);
        auto st = s->stats();
        EXPECT_EQ(st.live_aus - st.meta_segments * 64, unmap ? 5u : 6u);
    }
}

TEST(RawBackendTest, SplitVectorCoversOneBlockWithoutReadingOldData) {
    rawstor::tests::TmpDir dir;
    auto path = (dir.path() / "iov.img").string();
    auto q = rawio::Queue::create(64);
    auto b = run_task(
        *q,
        rawstor::Backend::create(*q, rawstd::URI("raw://" + path + "?size=32M"))
    );
    auto id = make_uuid(1), key = make_uuid(2);
    RawstorObjectSpec spec{};
    spec.size = spec.chunk_size = 4096;
    spec.width = 1;
    run_task(
        *q, b->create(key, id, 0, spec, RAWSTOR_MEMBER_DATA, make_uuid(3))
    );
    run_task(*q, b->set_object(key, id, 0, 0));
    std::vector<uint8_t> data(4096, 1), got(4096);
    run_task(*q, b->pwrite(data.data(), data.size(), 0, true, 0));
    // A read of the previous mapping would now return a short count.
    ASSERT_EQ(::truncate(path.c_str(), 0), 0);
    for (size_t split : {1023u, 2048u}) {
        std::fill(data.begin(), data.begin() + split, 2);
        iovec vec[] = {
            {data.data(), split},
            {nullptr, 0},
            {data.data() + split, data.size() - split}
        };
        EXPECT_EQ(
            run_task(*q, b->pwritev(vec, 3, data.size(), 0, false, 0)),
            data.size()
        );
        EXPECT_EQ(
            run_task(*q, b->pread(got.data(), got.size(), 0, 0)), got.size()
        );
        EXPECT_EQ(got, data);
    }
    run_task(*q, b->close());
}

TEST(RawBackendTest, WriteDistinguishesReadFailureFromFullStore) {
    rawstor::tests::TmpDir dir;
    std::string path = (dir.path() / "errors.img").string();
    auto q = rawio::Queue::create(64);
    auto b = run_task(
        *q, rawstor::Backend::create(
                *q, rawstd::URI("raw://" + path + "?size=16M&seg_aus=64")
            )
    );
    auto id = make_uuid(72);
    RawstorObjectSpec sp{};
    sp.size = sp.chunk_size = 32ULL << 20;
    sp.width = 1;
    run_task(
        *q,
        b->create(make_uuid(73), id, 0, sp, RAWSTOR_MEMBER_DATA, make_uuid(74))
    );
    run_task(*q, b->set_object(RawstdUUID{}, id, 0, 0));
    std::vector<uint8_t> data(1 << 20, 0x51);
    ASSERT_EQ(
        run_task(*q, b->pwrite(data.data(), data.size(), 0, true, 0)),
        data.size()
    );
    try {
        for (size_t pos = data.size(); pos < sp.size; pos += data.size())
            run_task(*q, b->pwrite(data.data(), data.size(), pos, true, 0));
        FAIL() << "Expected ENOSPC";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOSPC);
    }
    // Force a short read in the unaligned RMW on a durable, mapped AU.
    ASSERT_EQ(::truncate(path.c_str(), 0), 0);
    try {
        run_task(*q, b->pwrite(data.data(), 1, 1, false, 0));
        FAIL() << "Expected EIO";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }
    run_task(*q, b->close());
}

TEST(RawBackendTest, CorruptStoreNotWipedOnOpen) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "corrupt_protect.img").string();
    std::string uri_str = "raw://" + img_path;

    auto q = rawio::Queue::create(64);
    RawstdUUID owner = make_uuid(71);
    RawstdUUID obj_id = make_uuid(72);
    RawstdUUID idem = make_uuid(73);

    RawstorObjectSpec sp{};
    sp.size = 64 * 1024;
    sp.chunk_size = 64 * 1024;
    sp.width = 1;

    std::vector<uint8_t> wbuf(4096, 0xAB);
    std::vector<uint8_t> rbuf(4096, 0);

    {
        auto b =
            run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        run_task(
            *q, b->create(idem, obj_id, 0, sp, RAWSTOR_MEMBER_DATA, owner)
        );
        run_task(*q, b->set_object(RawstdUUID{}, obj_id, 0, 0));
        ASSERT_EQ(
            run_task(*q, b->pwrite(wbuf.data(), wbuf.size(), 0, true, 0)), 4096u
        );
        run_task(*q, b->close());
    }

    // Corrupt both ping-pong superblocks so neither can be selected on open.
    int fd = ::open(img_path.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    uint8_t orig_bytes[2] = {};
    for (size_t slot = 0; slot < 2; ++slot) {
        off_t off = static_cast<off_t>(slot * 4096 + 16);
        ASSERT_EQ(::pread(fd, &orig_bytes[slot], 1, off), 1);
        uint8_t bad_byte = orig_bytes[slot] ^ 0xFF;
        ASSERT_EQ(::pwrite(fd, &bad_byte, 1, off), 1);
    }
    ::fsync(fd);

    // Opening the corrupted store MUST fail with EIO and MUST NOT wipe/reformat
    // it!
    try {
        (void)run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        FAIL() << "opened a corrupt store";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }

    // Restore the corrupted bytes: original data MUST still be intact!
    for (size_t slot = 0; slot < 2; ++slot) {
        off_t off = static_cast<off_t>(slot * 4096 + 16);
        ASSERT_EQ(::pwrite(fd, &orig_bytes[slot], 1, off), 1);
    }
    ::fsync(fd);
    ::close(fd);

    {
        auto b =
            run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        run_task(*q, b->set_object(RawstdUUID{}, obj_id, 0, RAWSTOR_READONLY));
        ASSERT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0, 0)), 4096u
        );
        EXPECT_EQ(rbuf, wbuf);
        run_task(*q, b->close());
    }
}

TEST(RawBackendTest, RejectsObjectSizeBeyondPbaAddressSpace) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "oversized_object.img").string();
    auto q = rawio::Queue::create(64);
    RawstdUUID owner = make_uuid(91);
    RawstdUUID obj_id = make_uuid(92);
    RawstdUUID idem = make_uuid(93);

    auto backend = run_task(
        *q, rawstor::Backend::create(*q, rawstd::URI("raw://" + img_path))
    );
    RawstorObjectSpec spec{};
    spec.size = (static_cast<uint64_t>(UINT32_MAX) + 2) * 4096;
    spec.chunk_size = spec.size;
    spec.width = 1;

    try {
        run_task(
            *q,
            backend->create(idem, obj_id, 0, spec, RAWSTOR_MEMBER_DATA, owner)
        );
        FAIL() << "oversized create succeeded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EFBIG);
    }

    spec.size = 64 * 1024;
    spec.chunk_size = spec.size;
    run_task(
        *q, backend->create(idem, obj_id, 0, spec, RAWSTOR_MEMBER_DATA, owner)
    );
    run_task(*q, backend->close());
}

TEST(RawBackendTest, WitnessIsMetadataOnly) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "witness.img").string();
    auto q = rawio::Queue::create(64);
    RawstdUUID owner = make_uuid(81);
    RawstdUUID obj_id = make_uuid(82);
    RawstdUUID idem = make_uuid(83);

    RawstorObjectSpec spec{};
    spec.size = 4ULL << 20;
    spec.chunk_size = spec.size;
    spec.width = 2;

    auto backend = run_task(
        *q, rawstor::Backend::create(*q, rawstd::URI("raw://" + img_path))
    );
    run_task(
        *q,
        backend->create(idem, obj_id, 0, spec, RAWSTOR_MEMBER_WITNESS, owner)
    );
    const auto meta = run_task(*q, backend->meta(obj_id, 0));
    ASSERT_EQ(meta.size(), 1u);
    EXPECT_EQ(meta.front().member_role, RAWSTOR_MEMBER_WITNESS);
    EXPECT_EQ(meta.front().spec.size, spec.size);

    try {
        run_task(*q, backend->set_object(RawstdUUID{}, obj_id, 0, 0));
        FAIL() << "witness data binding succeeded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOTSUP);
    }
    run_task(*q, backend->close());
}

} // namespace

TEST(RawBackendTest, PendingCreateIsNotVisibleToOtherOperations) {
    rawstor::tests::TmpDir dir;
    std::string path = (dir.path() / "pending_create.img").string();
    rawstd::URI uri("raw://" + path + "?size=32M");
    auto q1 = rawio::Queue::create(64);
    auto q2 = rawio::Queue::create(64);
    RawstdUUID id = make_uuid(101);
    RawstdUUID owner = make_uuid(102);
    RawstdUUID idem = make_uuid(103);
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.chunk_size = 4096;
    spec.width = 1;

    auto first = run_task(*q1, rawstor::Backend::create(*q1, uri));
    auto pending = first->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner);
    ASSERT_FALSE(pending.done());
    auto second = run_task(*q2, rawstor::Backend::create(*q2, uri));
    EXPECT_THROW(
        run_task(*q2, second->set_object(RawstdUUID{}, id, 0, 0)),
        std::system_error
    );

    run_task(*q1, std::move(pending));
    run_task(*q2, second->set_object(RawstdUUID{}, id, 0, 0));
    run_task(*q2, second->close());
    run_task(*q1, first->close());
}

TEST(RawBackendTest, DuplicateVersionWaitsForPendingFlush) {
    rawstor::tests::TmpDir dir;
    std::string path = (dir.path() / "pending_version.img").string();
    rawstd::URI uri("raw://" + path + "?size=32M");
    auto q1 = rawio::Queue::create(64);
    auto q2 = rawio::Queue::create(64);
    RawstdUUID id = make_uuid(111);
    RawstdUUID owner = make_uuid(112);
    RawstdUUID idem = make_uuid(113);
    RawstdUUID version = make_uuid(114);
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.chunk_size = 4096;
    spec.width = 1;

    auto first = run_task(*q1, rawstor::Backend::create(*q1, uri));
    run_task(*q1, first->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
    auto second = run_task(*q2, rawstor::Backend::create(*q2, uri));

    auto first_version = first->create_version(idem, id, 0, version);
    ASSERT_FALSE(first_version.done());
    auto second_version = second->create_version(idem, id, 0, version);
    EXPECT_FALSE(second_version.done());

    auto remove = second->remove(idem, id, 0);
    EXPECT_FALSE(remove.done());
    run_task(*q1, std::move(first_version));
    run_task(*q2, std::move(second_version));
    // Removing a chunk also removes its versions once serialized behind
    // version creation.
    run_task(*q2, std::move(remove));
    try {
        (void)run_task(*q2, second->list_versions(id, 0));
        FAIL() << "chunk remained present after remove";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOENT);
    }
    run_task(*q2, second->close());
    run_task(*q1, first->close());
}

TEST(RawBackendTest, RetryOnlyThePendingVote) {
    rawstor::tests::TmpDir dir;
    rawstd::URI uri(
        "raw://" + (dir.path() / "vote.img").string() + "?size=32M"
    );
    auto q = rawio::Queue::create(64);
    auto other_q = rawio::Queue::create(64);
    auto id = make_uuid(20);
    RawstorObjectSpec spec{};
    spec.size = spec.chunk_size = 4096;
    spec.width = 1;
    auto b = run_task(*q, rawstor::Backend::create(*q, uri));
    run_task(
        *q, b->create(
                make_uuid(21), id, 0, spec, RAWSTOR_MEMBER_DATA, make_uuid(22)
            )
    );
    run_task(*q, b->set_object({}, id, 0, 0));
    std::vector<uint8_t> block(4096, 7);
    RawstorObjectBallot ballot{2, 1}, next{3, 1};
    for (bool accept : {false, true}) {
        auto other =
            run_task(*other_q, rawstor::Backend::create(*other_q, uri));
        auto m = run_task(*other_q, other->meta(id, 0, {})).front();
        m.promised = accept ? next : ballot;
        if (accept) {
            m.accepted = ballot;
            m.config.epoch = 1;
        }
        auto vote = [&](bool proposed) {
            return accept ? other->sync_accept(
                                id, 0, 0, ballot, next, m.config, proposed, m
                            )
                          : other->sync_prepare(id, 0, ballot, proposed, m);
        };
        // Hold the flush lane on *q with an in-flight flush so a cross-queue
        // vote(true) on *other_q must allocate a rawthread::Wake pipe and fail
        // with EMFILE without faulting the store.
        run_task(*q, b->pwrite(block.data(), block.size(), 0, false, 0));
        auto blocker = b->flush(0);
        rlimit limit{};
        ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &limit), 0);
        rlimit none{0, limit.rlim_max};
        ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &none), 0);
        auto failed = [&] {
            struct RestoreLimit {
                rlimit saved;
                ~RestoreLimit() {
                    EXPECT_EQ(setrlimit(RLIMIT_NOFILE, &saved), 0);
                }
            } restore{limit};
            return vote(true);
        }();
        EXPECT_THROW(run_task(*other_q, std::move(failed)), std::system_error);
        run_task(*q, std::move(blocker));
        m = run_task(*other_q, other->meta(id, 0, {})).front();
        if (accept) {
            auto different = m.config;
            ++different.epoch;
            EXPECT_FALSE(run_task(
                *other_q,
                other->sync_accept(id, 0, 0, ballot, next, different, false, m)
            ));
        } else {
            EXPECT_FALSE(
                run_task(*other_q, other->sync_prepare(id, 0, next, false, m))
            );
        }
        EXPECT_TRUE(run_task(*other_q, vote(false)));
        EXPECT_FALSE(run_task(*other_q, vote(false)));
        run_task(*other_q, other->close());
    }
    run_task(*q, b->close());
    b.reset();
    b = run_task(*q, rawstor::Backend::create(*q, uri));
    auto m = run_task(*q, b->meta(id, 0, {})).front();
    EXPECT_EQ(m.accepted.counter, ballot.counter);
    EXPECT_EQ(m.promised.counter, next.counter);
    EXPECT_EQ(m.config.epoch, 1u);
    run_task(*q, b->close());
}

TEST(RawBackendTest, RecoverInterruptedCatalogUpdates) {
    rawstor::tests::TmpDir dir;
    auto path = (dir.path() / "catalog.img").string();
    rawstd::URI uri("raw://" + path + "?size=16M&seg_aus=64");
    auto q = rawio::Queue::create(64);
    auto id = make_uuid(1), key = make_uuid(2), version = make_uuid(3);
    RawstorObjectSpec spec{};
    spec.size = spec.chunk_size = 4096;
    spec.width = 1;
    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(
            *q, b->create(key, id, 0, spec, RAWSTOR_MEMBER_DATA, make_uuid(4))
        );
        run_task(*q, b->create_version(key, id, 0, version));
    }
    // Model durable lifecycle records whose following OBJ_META was lost.
    {
        rawlog::RawDevice dev(path, 16ULL << 20);
        auto s = run_task(*q, rawlog::Store::open(*q, dev));
        ASSERT_TRUE(s);
        ASSERT_TRUE(run_task(*q, s->delete_snapshot(*q, 1, 0)));
        uint64_t gen;
        ASSERT_TRUE(run_task(*q, s->create_snapshot(*q, 1, gen)));
        ASSERT_EQ(gen, 1u);
        ASSERT_TRUE(run_task(*q, s->create_object(*q, 2, 1)));
        ASSERT_TRUE(run_task(*q, s->flush(*q)));
    }
    for (int pass = 0; pass < 2; ++pass) {
        {
            auto b = run_task(*q, rawstor::Backend::create(*q, uri));
            EXPECT_TRUE(run_task(*q, b->list_versions(id, 0)).empty());
        }
        rawlog::RawDevice dev(path, 16ULL << 20);
        auto s = run_task(*q, rawlog::Store::open(*q, dev));
        ASSERT_TRUE(s);
        std::vector<uint32_t> objs;
        ASSERT_TRUE(s->list_objects(objs));
        EXPECT_EQ(objs, std::vector<uint32_t>{1});
        EXPECT_TRUE(s->list_snapshots(1).empty());
        std::vector<uint8_t> blob;
        ASSERT_TRUE(s->get_object_meta(1, blob));
        EXPECT_EQ(
            std::string(blob.begin(), blob.end()).find("\"versions\""),
            std::string::npos
        );
    }
}

TEST(RawBackendTest, MissingCatalogDoesNotDiscardData) {
    rawstor::tests::TmpDir dir;
    auto path = (dir.path() / "data.img").string();
    constexpr uint64_t size = 16ULL << 20;
    std::vector<uint8_t> data(4096, 42);
    auto q = rawio::Queue::create(64);
    {
        rawlog::RawDevice dev(path, size);
        auto s = run_task(*q, rawlog::Store::format(*q, dev, {4096, 64, size}));
        ASSERT_TRUE(s && run_task(*q, s->create_object(*q, 1, 1)));
        ASSERT_TRUE(
            run_task(*q, s->write_bytes(*q, 1, 0, data.data(), data.size())) &&
            run_task(*q, s->flush(*q))
        );
    }
    rawstd::URI uri("raw://" + path);
    EXPECT_THROW(
        (void)run_task(*q, rawstor::Backend::create(*q, uri)), std::system_error
    );
    rawlog::RawDevice dev(path, size);
    auto s = run_task(*q, rawlog::Store::open(*q, dev));
    std::vector<uint8_t> got(4096);
    ASSERT_TRUE(s && run_task(*q, s->read(*q, 1, 0, got.data(), 1)));
    EXPECT_EQ(got, data);
}

TEST(RawBackendTest, VersionCatalogOverflowCannotAcknowledgeRetry) {
    rawstor::tests::TmpDir dir;
    rawstd::URI uri(
        "raw://" + (dir.path() / "catalog.img").string() +
        "?size=512M&seg_aus=64&direct=0"
    );
    auto q = rawio::Queue::create(64);
    auto id = make_uuid(111), idem = make_uuid(113);
    RawstorObjectSpec spec{};
    spec.size = spec.chunk_size = 4096;
    spec.width = 1;
    auto b = run_task(*q, rawstor::Backend::create(*q, uri));
    run_task(
        *q, b->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, make_uuid(112))
    );

    // Fill a single OBJ_META batch without depending on the JSON encoding size.
    for (unsigned i = 1; i <= 1024; ++i) {
        auto version = make_uuid(114);
        std::memcpy(version.bytes, &i, sizeof(i));
        try {
            run_task(*q, b->create_version(idem, id, 0, version));
        } catch (const std::system_error& e) {
            ASSERT_EQ(e.code().value(), EIO);
            ASSERT_GT(i, 1u);
            EXPECT_EQ(run_task(*q, b->list_versions(id, 0)).size(), i - 1);
            EXPECT_THROW(
                run_task(*q, b->create_version(idem, id, 0, version)),
                std::system_error
            );
            run_task(*q, b->close());
            b.reset();
            b = run_task(*q, rawstor::Backend::create(*q, uri));
            EXPECT_EQ(run_task(*q, b->list_versions(id, 0)).size(), i - 1);
            run_task(*q, b->close());
            return;
        }
    }
    FAIL() << "version catalog did not reach the segment limit";
}

TEST(RawBackendTest, ZeroedSuperblocksDoNotAutoReformatExistingStore) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "zeroed_sb.img").string();
    std::string uri_str = "raw://" + img_path + "?size=32M";

    auto q = rawio::Queue::create(64);
    RawstdUUID obj_id = make_uuid(120);
    RawstdUUID owner = make_uuid(121);
    RawstdUUID idem = make_uuid(122);
    RawstorObjectSpec sp{};
    sp.size = 65536;
    sp.width = 1;
    sp.chunk_size = 65536;
    std::vector<uint8_t> wbuf(4096, 0x5A);

    {
        auto b =
            run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        run_task(
            *q, b->create(idem, obj_id, 0, sp, RAWSTOR_MEMBER_DATA, owner)
        );
        run_task(*q, b->set_object(RawstdUUID{}, obj_id, 0, 0));
        ASSERT_EQ(
            run_task(*q, b->pwrite(wbuf.data(), wbuf.size(), 0, true, 0)), 4096u
        );
        run_task(*q, b->close());
    }

    int fd = ::open(img_path.c_str(), O_RDWR);
    ASSERT_GE(fd, 0);
    std::vector<uint8_t> saved_sb(8192);
    ASSERT_EQ(::pread(fd, saved_sb.data(), saved_sb.size(), 0), 8192);
    std::vector<uint8_t> zeros(8192, 0);
    ASSERT_EQ(::pwrite(fd, zeros.data(), zeros.size(), 0), 8192);
    ::fsync(fd);

    try {
        (void)run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        FAIL() << "auto-formatted an existing store with zeroed superblocks";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }

    ASSERT_EQ(::pwrite(fd, saved_sb.data(), saved_sb.size(), 0), 8192);
    ::fsync(fd);
    ::close(fd);

    {
        auto b =
            run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str)));
        run_task(*q, b->set_object(RawstdUUID{}, obj_id, 0, 0));
        std::vector<uint8_t> rbuf(4096, 0);
        ASSERT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0, 0)), 4096u
        );
        EXPECT_EQ(rbuf, wbuf);
        run_task(*q, b->close());
    }
}

TEST(RawBackendTest, AccountQualifiedUriAndClosedBackendAndInvalidQuery) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "account_uri.img").string();
    auto q = rawio::Queue::create(64);

    // Account UUID in userinfo must be accepted.
    rawstd::URI acct_uri(
        "raw://11111111-2222-3333-4444-555555555555@" + img_path + "?size=32M"
    );
    auto b = run_task(*q, rawstor::Backend::create(*q, acct_uri));
    auto li = run_task(*q, b->info());
    EXPECT_EQ(li.used, 0u);
    EXPECT_EQ(li.total, 16ULL << 20);

    // Methods on a closed backend must throw EBADF, not crash.
    run_task(*q, b->close());
    try {
        (void)run_task(*q, b->info());
        FAIL() << "info() succeeded after close()";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EBADF);
    }

    // Negative / invalid query parameters must throw system_error(EINVAL).
    for (const char* bad_query :
         {"?size=-4096", "?size=abc", "?seg_aus=abc", "?format=maybe"}) {
        try {
            (void)run_task(
                *q, rawstor::Backend::create(
                        *q, rawstd::URI("raw://" + img_path + bad_query)
                    )
            );
            FAIL() << "accepted invalid query: " << bad_query;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EINVAL);
        }
    }

    // Existing regular image with group/world permissions must be rejected.
    ASSERT_EQ(::chmod(img_path.c_str(), 0644), 0);
    try {
        (void)run_task(
            *q, rawstor::Backend::create(*q, rawstd::URI("raw://" + img_path))
        );
        FAIL() << "opened regular image with unsafe permissions";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EACCES);
    }
    ASSERT_EQ(::chmod(img_path.c_str(), 0600), 0);
}

TEST(RawBackendTest, CachedStoreRejectsSymlinkAndDetectsReplacedPath) {
    rawstor::tests::TmpDir dir;
    std::string img_path = (dir.path() / "orig.img").string();
    std::string old_path = (dir.path() / "moved.img").string();
    std::string alt_path = (dir.path() / "alt.img").string();
    std::string sym_file = (dir.path() / "sym.img").string();
    std::string sym_dir = (dir.path() / "symdir").string();
    auto q = rawio::Queue::create(64);

    RawstorObjectSpec sp{};
    sp.size = 4ULL << 20;
    sp.width = 1;
    sp.chunk_size = 4ULL << 20;
    auto id_a = make_uuid(201);
    auto id_b = make_uuid(202);
    auto idem_a = make_uuid(203);
    auto idem_b = make_uuid(204);
    auto owner = make_uuid(205);

    // Pre-create a distinct second store with id_b so we can swap it in later.
    {
        auto b_alt = run_task(
            *q, rawstor::Backend::create(
                    *q, rawstd::URI("raw://" + alt_path + "?size=32M")
                )
        );
        run_task(
            *q, b_alt->create(idem_b, id_b, 0, sp, RAWSTOR_MEMBER_DATA, owner)
        );
        run_task(*q, b_alt->close());
    }

    auto b1 = run_task(
        *q, rawstor::Backend::create(
                *q, rawstd::URI("raw://" + img_path + "?size=32M")
            )
    );
    run_task(*q, b1->create(idem_a, id_a, 0, sp, RAWSTOR_MEMBER_DATA, owner));
    run_task(*q, b1->set_object(RawstdUUID{}, id_a, 0, 0));
    std::vector<uint8_t> wbuf(4096, 0x5A);
    ASSERT_EQ(
        run_task(*q, b1->pwrite(wbuf.data(), wbuf.size(), 0, true, 0)), 4096u
    );

    // Symlink to an already-open cached store (leaf or parent) must fail ELOOP.
    ASSERT_EQ(::symlink(img_path.c_str(), sym_file.c_str()), 0);
    ASSERT_EQ(::symlink(dir.path().c_str(), sym_dir.c_str()), 0);
    for (const std::string& p : {sym_file, sym_dir + "/orig.img"}) {
        try {
            (void)run_task(
                *q, rawstor::Backend::create(*q, rawstd::URI("raw://" + p))
            );
            FAIL() << "opened cached store through symlink: " << p;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), ELOOP);
        }
    }

    // Rename the open image away; reopening img_path must create a fresh store
    // instead of returning the cached handle for moved.img.
    ASSERT_EQ(::rename(img_path.c_str(), old_path.c_str()), 0);
    auto b2 = run_task(
        *q, rawstor::Backend::create(
                *q, rawstd::URI("raw://" + img_path + "?size=32M")
            )
    );
    std::vector<rawstor::ChunkGroup> page;
    RawstdUUID token{};
    run_task(*q, b2->list_chunks(RawstdUUID{}, 10, page, token));
    EXPECT_TRUE(page.empty());

    // Original handle b1 must still read its data intact.
    std::vector<uint8_t> rbuf(4096, 0);
    ASSERT_EQ(run_task(*q, b1->pread(rbuf.data(), rbuf.size(), 0, 0)), 4096u);
    EXPECT_EQ(rbuf, wbuf);

    // Replace img_path atomically with alt_path while b2 is still open;
    // opening img_path must open alt_path (containing id_b), not b2.
    ASSERT_EQ(::rename(alt_path.c_str(), img_path.c_str()), 0);
    auto b3 = run_task(
        *q, rawstor::Backend::create(*q, rawstd::URI("raw://" + img_path))
    );
    page.clear();
    token = {};
    run_task(*q, b3->list_chunks(RawstdUUID{}, 10, page, token));
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(rawstd_uuid_cmp(&page.front().id, &id_b), 0);

    run_task(*q, b3->close());
    run_task(*q, b2->close());
    run_task(*q, b1->close());
}

TEST(RawBackendTest, InfoReflectsUsableCapacitySubAuAndEnospc) {
    rawstor::tests::TmpDir dir;
    auto q = rawio::Queue::create(64);
    RawstdUUID id = make_uuid(211);
    RawstdUUID owner = make_uuid(212);
    RawstdUUID ver_id = make_uuid(213);
    RawstdUUID sess_id = make_uuid(214);
    RawstdUUID idem = make_uuid(215);

    // 1. Empty 64 KiB AU store reports used == 0 and excludes META + META
    //    reserve from total; dirty sub-AU overlay counts against used/free
    //    even before flush.
    {
        std::string img = (dir.path() / "subau_info.img").string();
        rawstd::URI uri("raw://" + img + "?size=32M&au_size=64k&seg_aus=64");
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));

        auto empty = run_task(*q, b->info());
        EXPECT_EQ(empty.used, 0u);
        EXPECT_EQ(empty.total, 16ULL << 20);

        RawstorObjectSpec spec{};
        spec.size = 4ULL << 20;
        spec.width = 1;
        spec.chunk_size = 4ULL << 20;
        run_task(*q, b->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
        run_task(*q, b->set_object(sess_id, id, 0, 0));

        // Unflushed 4 KiB write on 64 KiB AU reserves 1 AU immediately.
        std::vector<uint8_t> slice(4096, 0x33);
        EXPECT_EQ(
            run_task(*q, b->pwrite(slice.data(), slice.size(), 0, false, 0)),
            slice.size()
        );
        auto dirty = run_task(*q, b->info());
        EXPECT_EQ(dirty.used, 65536u);
        EXPECT_EQ(dirty.total, empty.total);

        run_task(*q, b->flush(0));
        auto flushed = run_task(*q, b->info());
        EXPECT_EQ(flushed.used, 65536u);
        EXPECT_EQ(flushed.total, empty.total);

        // Snapshot + overwrite doubles used to 2 AUs.
        run_task(*q, b->create_version(idem, id, 0, ver_id));
        std::vector<uint8_t> slice2(4096, 0x44);
        EXPECT_EQ(
            run_task(*q, b->pwrite(slice2.data(), slice2.size(), 0, true, 0)),
            slice2.size()
        );
        auto snap_info = run_task(*q, b->info());
        EXPECT_EQ(snap_info.used, 2u * 65536u);
        EXPECT_EQ(snap_info.total, empty.total);

        run_task(*q, b->close());
    }

    // 2. Filling a small store to ENOSPC reaches used == total (0 available).
    {
        std::string img = (dir.path() / "full_info.img").string();
        rawstd::URI uri("raw://" + img + "?size=2M&au_size=4k&seg_aus=64");
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));

        auto empty = run_task(*q, b->info());
        EXPECT_EQ(empty.used, 0u);
        EXPECT_GT(empty.total, 0u);

        RawstorObjectSpec spec{};
        spec.size = empty.total + (1ULL << 20);
        spec.width = 1;
        spec.chunk_size = spec.size;
        run_task(*q, b->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
        run_task(*q, b->set_object(sess_id, id, 0, 0));

        std::vector<uint8_t> blk(4096, 0x77);
        uint64_t off = 0;
        bool hit_enospc = false;
        while (off + blk.size() <= spec.size) {
            try {
                run_task(*q, b->pwrite(blk.data(), blk.size(), off, false, 0));
            } catch (const std::system_error& e) {
                EXPECT_EQ(e.code().value(), ENOSPC);
                hit_enospc = true;
                break;
            }
            off += blk.size();
        }
        ASSERT_TRUE(hit_enospc);
        auto full = run_task(*q, b->info());
        EXPECT_EQ(full.used, off);
        EXPECT_EQ(full.used, full.total);

        run_task(*q, b->close());
    }
}

TEST(RawBackendTest, PwritevPreservesMultiBlockAtomicity) {
    rawstor::tests::TmpDir dir;
    std::string img = (dir.path() / "pwritev_atomic.img").string();
    rawstd::URI uri("raw://" + img + "?size=32M");
    auto q = rawio::Queue::create(64);
    RawstdUUID id = make_uuid(221);
    RawstdUUID owner = make_uuid(222);
    RawstdUUID sess_id = make_uuid(223);
    RawstdUUID idem = make_uuid(224);

    RawstorObjectSpec spec{};
    spec.size = 1ULL << 20;
    spec.width = 1;
    spec.chunk_size = spec.size;

    std::vector<uint8_t> page8k_a(4096, 0x11);
    std::vector<uint8_t> page8k_b(4096, 0x22);
    std::vector<uint8_t> big128k_a(65536, 0x33);
    std::vector<uint8_t> big128k_b(65536, 0x44);

    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
        run_task(*q, b->set_object(sess_id, id, 0, 0));

        // Two 4 KiB scatter-gather buffers forming an 8 KiB PG page must be
        // staged as a single 2-AU PUT record rather than two separate 4 KiB
        // writes.
        iovec vec8k[] = {
            {page8k_a.data(), page8k_a.size()},
            {page8k_b.data(), page8k_b.size()}
        };
        EXPECT_EQ(run_task(*q, b->pwritev(vec8k, 2, 8192, 0, true, 0)), 8192u);

        // Two 64 KiB scatter-gather buffers forming a 128 KiB aligned write.
        iovec vec128k[] = {
            {big128k_a.data(), big128k_a.size()},
            {big128k_b.data(), big128k_b.size()}
        };
        EXPECT_EQ(
            run_task(*q, b->pwritev(vec128k, 2, 131072, 131072, true, 0)),
            131072u
        );
        run_task(*q, b->close());
    }

    // Inspect the on-disk META segment directly to verify the 8 KiB pwritev
    // emitted one single 2-AU PUT (lba=0, len=2), not two 1-AU PUTs.
    {
        rawlog::RawDevice dev(img, 0, /*direct_io=*/false);
        rawlog::Superblock sb{};
        ASSERT_TRUE(
            run_task(*q, rawlog::pread_exact(*q, dev.fd(), 0, &sb, sizeof(sb)))
        );
        ASSERT_EQ(sb.magic, rawlog::superblock_magic);
        const uint64_t seg_bytes =
            static_cast<uint64_t>(sb.seg_aus) * sb.au_size;
        std::vector<uint8_t> seg(seg_bytes);
        ASSERT_TRUE(run_task(
            *q, rawlog::pread_exact(
                    *q, dev.fd(),
                    sb.data_offset +
                        static_cast<uint64_t>(sb.meta_tail_seg) * seg_bytes,
                    seg.data(), seg.size()
                )
        ));
        bool saw_8k_put = false;
        bool saw_128k_put = false;
        for (uint32_t pos = 0; pos + rawlog::block_align <= seg_bytes;) {
            rawlog::MetaBatchHeader hdr{};
            std::memcpy(&hdr, seg.data() + pos, sizeof(hdr));
            if (hdr.magic != rawlog::meta_batch_magic || hdr.total_bytes == 0)
                break;
            if (hdr.flags == rawlog::batch_flag_normal) {
                for (uint32_t i = 0; i < hdr.record_count; ++i) {
                    rawlog::MetaRecord rec{};
                    std::memcpy(
                        &rec,
                        seg.data() + pos + sizeof(hdr) +
                            static_cast<size_t>(i) * sizeof(rawlog::MetaRecord),
                        sizeof(rec)
                    );
                    if (static_cast<rawlog::MetaOp>(rec.op) ==
                        rawlog::MetaOp::PUT) {
                        if (rec.lba_au == 0 && rec.len_aus == 2)
                            saw_8k_put = true;
                        if (rec.lba_au == 32 && rec.len_aus == 32)
                            saw_128k_put = true;
                    }
                }
            }
            pos += hdr.total_bytes;
        }
        EXPECT_TRUE(saw_8k_put);
        EXPECT_TRUE(saw_128k_put);
    }

    // Reopen through raw::Backend and verify data matches byte-for-byte.
    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->set_object(sess_id, id, 0, 0));
        std::vector<uint8_t> got8k(8192);
        EXPECT_EQ(
            run_task(*q, b->pread(got8k.data(), got8k.size(), 0, 0)), 8192u
        );
        EXPECT_EQ(std::memcmp(got8k.data(), page8k_a.data(), 4096), 0);
        EXPECT_EQ(std::memcmp(got8k.data() + 4096, page8k_b.data(), 4096), 0);

        std::vector<uint8_t> got128k(131072);
        EXPECT_EQ(
            run_task(*q, b->pread(got128k.data(), got128k.size(), 131072, 0)),
            131072u
        );
        EXPECT_EQ(std::memcmp(got128k.data(), big128k_a.data(), 65536), 0);
        EXPECT_EQ(
            std::memcmp(got128k.data() + 65536, big128k_b.data(), 65536), 0
        );
        run_task(*q, b->close());
    }
}
