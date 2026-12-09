#include "backend.hpp"
#include "raw_backend.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <cstring>
#include <string>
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
    RawstdUUID id      = make_uuid(1);
    RawstdUUID owner   = make_uuid(2);
    RawstdUUID owner2  = make_uuid(3);
    RawstdUUID ver_id  = make_uuid(4);
    RawstdUUID sess_id = make_uuid(5);
    RawstdUUID idem    = make_uuid(6);

    RawstorObjectSpec spec{};
    spec.size       = 4ULL << 20; // 4 MiB
    spec.width      = 1;
    spec.chunk_size = 4ULL << 20;

    std::vector<uint8_t> v1(4096, 0xAA);
    std::vector<uint8_t> v2(4096, 0xBB);
    std::vector<uint8_t> rbuf(4096, 0);

    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->create(idem, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
        run_task(*q, b->set_object(sess_id, id, 0, 0));

        // Write v1 + flush
        EXPECT_EQ(run_task(*q, b->pwrite(v1.data(), v1.size(), 0, true, 0)), v1.size());
        EXPECT_EQ(run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size());
        EXPECT_EQ(rbuf, v1);

        // Native O(1) CoW snapshot via create_version
        run_task(*q, b->create_version(idem, id, 0, ver_id));
        auto vers = run_task(*q, b->list_versions(id, 0));
        ASSERT_EQ(vers.size(), 1u);
        EXPECT_EQ(rawstd_uuid_cmp(&vers[0], &ver_id), 0);

        // Overwrite live with v2
        EXPECT_EQ(run_task(*q, b->pwrite(v2.data(), v2.size(), 0, true, 0)), v2.size());
        EXPECT_EQ(run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size());
        EXPECT_EQ(rbuf, v2);

        // Read snapshot ver_id -> must still see v1!
        auto b_snap = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b_snap->set_version(sess_id, id, 0, ver_id));
        EXPECT_EQ(run_task(*q, b_snap->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size());
        EXPECT_EQ(rbuf, v1);
        run_task(*q, b_snap->close());

        // Meta / set_state / set_owner / list_chunks / info
        run_task(*q, b->set_state(id, 0, RAWSTOR_OBJECT_SYNC_STATE_CLEAN, RAWSTOR_OBJECT_SYNC_STATE_DIRTY));
        run_task(*q, b->set_owner(idem, id, 0, owner2));
        auto metas = run_task(*q, b->meta(id, 0));
        ASSERT_EQ(metas.size(), 1u);
        EXPECT_EQ(metas[0].state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
        EXPECT_EQ(std::memcmp(metas[0].account_id, owner2.bytes, sizeof(owner2.bytes)), 0);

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

    // Evict cached in-process handle to force real cold reopen from disk!
    rawstor::raw::Backend::evict_cached_store(store_path);

    {
        auto b = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b->set_object(sess_id, id, 0, 0));
        EXPECT_EQ(run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size());
        EXPECT_EQ(rbuf, v2);

        auto b_snap = run_task(*q, rawstor::Backend::create(*q, uri));
        run_task(*q, b_snap->set_version(sess_id, id, 0, ver_id));
        EXPECT_EQ(run_task(*q, b_snap->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size());
        EXPECT_EQ(rbuf, v1);
        run_task(*q, b_snap->close());

        // write_zeroes on live -> live reads zeros, snapshot still sees v1
        EXPECT_EQ(run_task(*q, b->write_zeroes(4096, 0, true, true, 0)), 4096u);
        EXPECT_EQ(run_task(*q, b->pread(rbuf.data(), rbuf.size(), 0)), rbuf.size());
        EXPECT_EQ(rbuf, std::vector<uint8_t>(4096, 0));

        // Remove snapshot & remove chunk
        run_task(*q, b->remove_version(idem, id, 0, ver_id));
        EXPECT_TRUE(run_task(*q, b->list_versions(id, 0)).empty());
        run_task(*q, b->remove(idem, id, 0));
        run_task(*q, b->close());
    }
}

} // namespace
