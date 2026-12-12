#include "backend.hpp"
#include "raw_backend.hpp"
#include "tmp_dir.hpp"

#include <ost/server.hpp>

#include <rawio/queue.hpp>

#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/rawio.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <cstring>
#include <future>
#include <netinet/in.h>
#include <string>
#include <sys/resource.h>
#include <sys/socket.h>
#include <system_error>
#include <thread>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

template <typename T>
T run_task(rawio::Queue& q, rawstd::Task<T> t) {
    while (!t.done()) {
        q.wait_timeout(1000);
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
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size()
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
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size()
        );
        EXPECT_EQ(rbuf, v2);

        // Read snapshot ver_id -> must still see v1!
        auto b_snap = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b_snap->set_version(sess_id, id, 0, ver_id));
        EXPECT_EQ(
            run_task(*q, b_snap->pread(rbuf.data(), rbuf.size(), 0)),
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
        EXPECT_EQ(li.total, 32ULL << 20);
        EXPECT_GT(li.used, 0u);
        EXPECT_LT(li.used, li.total);

        run_task(*q, b->close());
    }

    // The registry holds weak handles, so the last close makes the next open
    // recover from disk.

    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->set_object(sess_id, id, 0, 0));
        EXPECT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size()
        );
        EXPECT_EQ(rbuf, v2);

        auto b_snap = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b_snap->set_version(sess_id, id, 0, ver_id));
        EXPECT_EQ(
            run_task(*q, b_snap->pread(rbuf.data(), rbuf.size(), 0)),
            rbuf.size()
        );
        EXPECT_EQ(rbuf, v1);
        run_task(*q, b_snap->close());

        // write_zeroes on live -> live reads zeros, snapshot still sees v1
        EXPECT_EQ(run_task(*q, b->write_zeroes(4096, 0, true, true, 0)), 4096u);
        EXPECT_EQ(
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size()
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
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 65536 + 8192)),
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
            run_task(*q, b->pread(rbuf.data(), rbuf.size(), 65536 + 8192)),
            4096u
        );
        EXPECT_EQ(rbuf, wbuf);
        run_task(*q, b->close());
    }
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
    EXPECT_THROW(
        (void)run_task(*q, rawstor::Backend::create(*q, rawstd::URI(uri_str))),
        std::system_error
    );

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
        ASSERT_EQ(run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), 4096u);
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
    try {
        run_task(*q2, std::move(remove));
        FAIL() << "removed a versioned chunk";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EBUSY);
    }
    EXPECT_EQ(run_task(*q2, second->list_versions(id, 0)).size(), 1u);
    run_task(*q2, second->close());
    run_task(*q1, first->close());
}

TEST(RawBackendTest, RetryOnlyThePendingVote) {
    rawstor::tests::TmpDir dir;
    rawstd::URI uri(
        "raw://" + (dir.path() / "vote.img").string() + "?size=32M"
    );
    auto q = rawio::Queue::create(64);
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
    RawstorObjectBallot ballot{2, 1}, next{3, 1};
    for (bool accept : {false, true}) {
        auto other = run_task(*q, rawstor::Backend::create(*q, uri));
        auto m = run_task(*q, other->meta(id, 0, {})).front();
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
        // A fresh adapter needs a pipe for its first flush completion.
        rlimit limit{};
        ASSERT_EQ(getrlimit(RLIMIT_NOFILE, &limit), 0);
        rlimit none{0, limit.rlim_max};
        ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &none), 0);
        auto failed = vote(true);
        ASSERT_EQ(setrlimit(RLIMIT_NOFILE, &limit), 0);
        EXPECT_THROW(run_task(*q, std::move(failed)), std::system_error);
        m = run_task(*q, other->meta(id, 0, {})).front();
        if (accept) {
            auto different = m.config;
            ++different.epoch;
            EXPECT_FALSE(run_task(
                *q,
                other->sync_accept(id, 0, 0, ballot, next, different, false, m)
            ));
        } else {
            EXPECT_FALSE(
                run_task(*q, other->sync_prepare(id, 0, next, false, m))
            );
        }
        EXPECT_TRUE(run_task(*q, vote(false)));
        EXPECT_FALSE(run_task(*q, vote(false)));
        run_task(*q, other->close());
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
