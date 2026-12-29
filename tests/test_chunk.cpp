#include "chunk.hpp"
#include "opts.h"
#include "ports.hpp"
#include "server.hpp"
#include "session.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/rawstor.h>

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string>
#include <thread>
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

// Waits for a value set on rawstor::tests::Server's own background thread
// (server.hpp) -- unlike write_task.done()/flush_task.done(), nothing
// about that thread's progress is itself a completion on `queue`. But
// `queue` still needs pumping here regardless: Queue::wait_timeout()'s own
// io_uring_submit_and_wait_timeout() call is what actually flushes a
// previously-queued op's SQE to the kernel (see uring_queue.cpp) -- without
// it, a write issued right before this call never leaves the socket for
// the Server thread to read in the first place. A short timeout, its
// (expected -- there's nothing of the client's own left to complete while
// only the Server thread is still working) ETIME swallowed, keeps this
// from blocking for `value`'s full budget on each spin.
void wait_for_nonzero(rawio::Queue& queue, const std::atomic<uint16_t>& value) {
    for (int i = 0; i < 5000 && value.load() == 0; ++i) {
        try {
            queue.wait_timeout(1);
        } catch (const std::exception&) {
        }
    }
    ASSERT_NE(value.load(), 0);
}

// Stands up a real file:// object for the test to drive Chunk::pwrite()/
// flush() directly -- and inspect writes_in_flight()/flush()'s wait for it.
std::unique_ptr<rawstor::Chunk>
open_object(rawio::Queue& queue, const rawstd::URI& location) {
    RawstdUUID id;
    if (rawstd_uuid7_init(&id) != 0) {
        throw std::runtime_error("rawstd_uuid7_init() failed");
    }
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    rawstd::URI uri(location, uuid_string);
    rawstor::Target target({uri});

    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(queue, target.create(queue, spec));

    return run(
        queue, rawstor::Chunk::create(queue, {location}, id, 0, 0, RawstdUUID{})
    );
}

} // namespace

// flush() must not report success while a write issued before it is still
// outstanding -- otherwise a caller relying on flush() for durability could
// observe success before that write's data is actually durable. See
// chunk.hpp's _writes_issued/_writes_completed/_flush_waiters.
TEST(ChunkTest, flush_waits_for_writes_issued_before_it) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object = open_object(*queue, location);

    std::string payload = "durable-me";
    rawstd::Task<size_t> write_task =
        object->pwrite(payload.data(), payload.size(), 0, false);

    // Task<T> starts eagerly -- pwrite() has already run up to its first
    // suspension point (a real io_uring op), so writes_in_flight() is
    // already 1 even though nothing has pumped the queue yet.
    ASSERT_EQ(object->writes_in_flight(), 1u);
    ASSERT_FALSE(write_task.done());

    rawstd::Task<void> flush_task = object->flush();

    while (!write_task.done()) {
        // The write issued before flush() hasn't completed yet -- flush()
        // must still be waiting for it, not racing ahead to report success.
        ASSERT_FALSE(flush_task.done());
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }

    while (!flush_task.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }

    EXPECT_EQ(write_task.get(), payload.size());
    flush_task.get();
}

// Multiple flush() calls in flight at once (e.g. two independent callers,
// or a caller that didn't wait for its own previous flush() before issuing
// another) must each resolve correctly, independent of one another --
// _flush_waiters holds one (target, handle) entry per call, so this isn't
// a single shared piece of state that a second flush() could stomp on.
TEST(ChunkTest, concurrent_flush_calls_all_resolve) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object = open_object(*queue, location);

    std::string payload = "durable-me";
    rawstd::Task<size_t> write1 =
        object->pwrite(payload.data(), payload.size(), 0, false);

    // Two flush() calls sharing the same target -- no write issued between
    // them -- both must resolve once write1 completes.
    rawstd::Task<void> flush1 = object->flush();
    rawstd::Task<void> flush2 = object->flush();

    // A write issued after both flush() calls -- neither should wait for
    // it (see flush_does_not_wait_for_writes_issued_after_it above).
    rawstd::Task<size_t> write2 =
        object->pwrite(payload.data(), payload.size(), payload.size(), false);

    while (!flush1.done() || !flush2.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    flush1.get();
    flush2.get();
    EXPECT_EQ(write1.get(), payload.size());

    while (!write2.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    EXPECT_EQ(write2.get(), payload.size());
}

// close() must not proceed to close a connection while a write issued
// before it is still outstanding -- otherwise that write's own I/O could
// race the connection/fd being torn down under it. See Chunk::close()'s
// own doc comment (it calls flush(), which already has this wait).
TEST(ChunkTest, close_waits_for_writes_issued_before_it) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object = open_object(*queue, location);

    std::string payload = "durable-me";
    rawstd::Task<size_t> write_task =
        object->pwrite(payload.data(), payload.size(), 0, false);
    ASSERT_FALSE(write_task.done());

    rawstd::Task<void> close_task = object->close();

    while (!write_task.done()) {
        // The write hasn't completed yet -- close() must still be
        // waiting for it, not racing ahead to tear down its connection.
        ASSERT_FALSE(close_task.done());
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }

    while (!close_task.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }

    EXPECT_EQ(write_task.get(), payload.size());
    close_task.get();
}

// The scripted server controls both write acknowledgements. Answering the
// later write first must not release flush; leaving it unanswered must not
// prevent flush from completing after the earlier write is acknowledged.
namespace {

void expect_flush_write_order(bool later_first) {
    rawstor::tests::Server server(8753, 256);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    rawstd::URI location((rawstor::tests::loc("ost", 8753)));

    RawstorFrameMetaPayload clean_meta = {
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

    // Left open for the whole test -- see server.hpp's Session::~Session()
    // doc comment; closing it early would drop the connection Chunk is
    // about to hold onto for its writes/flush below.
    rawstor::tests::Session s(server);
    s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
    s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta);

    std::unique_ptr<rawstor::Chunk> object =
        run(*queue,
            rawstor::Chunk::create(*queue, {location}, id, 0, 0, RawstdUUID{}));

    std::string payload_a = "write-a-";
    std::string payload_b = "write-b-";

    rawstd::Task<size_t> write_a =
        object->pwrite(payload_a.data(), payload_a.size(), 0, false);
    ASSERT_FALSE(write_a.done());

    rawstd::Task<void> flush_task = object->flush();

    rawstd::Task<size_t> write_b = object->pwrite(
        payload_b.data(), payload_b.size(), payload_a.size(), false
    );
    ASSERT_FALSE(write_b.done());

    // Read each WRITE request's own cid straight off the wire instead of
    // predicting it -- it's whatever Backend::_cid_counter happens to be
    // at that point (see ost_backend.hpp), not something this test needs
    // to (or should) hardcode. atomic because these are written on the
    // Server's own background thread (server.hpp) and polled from this
    // one below.
    std::atomic<uint16_t> cid_a{0};
    std::atomic<uint16_t> cid_b{0};
    server.read(
        "WRITE A head <<<", sizeof(RawstorFrameHead),
        [&cid_a](const void* buf) {
            cid_a = static_cast<const RawstorFrameHead*>(buf)->cid;
        }
    );
    server.read(
        "WRITE A rest <<<",
        sizeof(RawstorFrameIO) - sizeof(RawstorFrameHead) + payload_a.size(),
        [](const void*) {}
    );
    server.read(
        "WRITE B head <<<", sizeof(RawstorFrameHead),
        [&cid_b](const void* buf) {
            cid_b = static_cast<const RawstorFrameHead*>(buf)->cid;
        }
    );
    server.read(
        "WRITE B rest <<<",
        sizeof(RawstorFrameIO) - sizeof(RawstorFrameHead) + payload_b.size(),
        [](const void*) {}
    );

    wait_for_nonzero(*queue, cid_b);

    RawstorFrameResponse write_b_response = {
        .head{.magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_WRITE, .cid = cid_b},
        .body = {.hash = 0, .res = static_cast<int32_t>(payload_b.size())},
    };
    if (later_first) {
        server.write(
            "RAWSTOR_CMD_WRITE (B) >>>", &write_b_response,
            sizeof(write_b_response)
        );

        while (!write_b.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(write_b.get(), payload_b.size());

        EXPECT_FALSE(flush_task.done());
    }

    wait_for_nonzero(*queue, cid_a);
    RawstorFrameResponse write_a_response = {
        .head{.magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_WRITE, .cid = cid_a},
        .body = {.hash = 0, .res = static_cast<int32_t>(payload_a.size())},
    };
    server.write(
        "RAWSTOR_CMD_WRITE (A) >>>", &write_a_response, sizeof(write_a_response)
    );

    while (!write_a.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    EXPECT_EQ(write_a.get(), payload_a.size());

    // Only now should flush() have moved on to its own wire-level FLUSH
    // (see Chunk::flush()'s own comment: it waits for the barrier first).
    std::atomic<uint16_t> cid_flush{0};
    server.read(
        "FLUSH head <<<", sizeof(RawstorFrameHead),
        [&cid_flush](const void* buf) {
            cid_flush = static_cast<const RawstorFrameHead*>(buf)->cid;
        }
    );
    server.read(
        "FLUSH rest <<<", sizeof(RawstorFrameBasic) - sizeof(RawstorFrameHead),
        [](const void*) {}
    );

    wait_for_nonzero(*queue, cid_flush);

    RawstorFrameResponse flush_response = {
        .head{
            .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_FLUSH, .cid = cid_flush
        },
        .body = {.hash = 0, .res = 0},
    };
    server.write(
        "RAWSTOR_CMD_FLUSH >>>", &flush_response, sizeof(flush_response)
    );

    while (!flush_task.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    flush_task.get();
    if (!later_first) {
        EXPECT_FALSE(write_b.done());
        server.write(
            "RAWSTOR_CMD_WRITE (B) >>>", &write_b_response,
            sizeof(write_b_response)
        );

        while (!write_b.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(write_b.get(), payload_b.size());
    }
}

} // namespace

TEST(ChunkTest, flush_does_not_wait_for_writes_issued_after_it) {
    expect_flush_write_order(false);
}

TEST(ChunkTest, flush_does_not_resolve_on_write_completing_out_of_order) {
    expect_flush_write_order(true);
}

// flush() waiting for a write must still flush it once that write
// completes. The write's completion is what wakes flush(), right inside
// the write's own bookkeeping, so the write has to count as unflushed
// before it lets flush() go -- otherwise flush() finds nothing unflushed
// (nothing was ever written before this write) and reports success
// without sending FLUSH at all.
TEST(ChunkTest, flush_flushes_the_write_it_waited_for) {
    rawstor::tests::Server server(8753, 256);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    rawstd::URI location((rawstor::tests::loc("ost", 8753)));

    RawstorFrameMetaPayload clean_meta = {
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

    // Left open for the whole test, see
    // flush_does_not_resolve_on_write_completing_out_of_order.
    rawstor::tests::Session s(server);
    s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
    s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta);

    std::unique_ptr<rawstor::Chunk> object =
        run(*queue,
            rawstor::Chunk::create(*queue, {location}, id, 0, 0, RawstdUUID{}));

    std::string payload = "durable-me";
    rawstd::Task<size_t> write_task =
        object->pwrite(payload.data(), payload.size(), 0, false);
    ASSERT_FALSE(write_task.done());

    rawstd::Task<void> flush_task = object->flush();
    ASSERT_FALSE(flush_task.done());

    std::atomic<uint16_t> cid_write{0};
    server.read(
        "WRITE head <<<", sizeof(RawstorFrameHead),
        [&cid_write](const void* buf) {
            cid_write = static_cast<const RawstorFrameHead*>(buf)->cid;
        }
    );
    server.read(
        "WRITE rest <<<",
        sizeof(RawstorFrameIO) - sizeof(RawstorFrameHead) + payload.size(),
        [](const void*) {}
    );

    wait_for_nonzero(*queue, cid_write);
    RawstorFrameResponse write_response = {
        .head{
            .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_WRITE, .cid = cid_write
        },
        .body = {.hash = 0, .res = static_cast<int32_t>(payload.size())},
    };
    server.write(
        "RAWSTOR_CMD_WRITE >>>", &write_response, sizeof(write_response)
    );
    // The server runs its script in order: FLUSH is read only after the
    // write is answered, just as the client sends it.
    std::atomic<uint16_t> cid_flush{0};
    server.read(
        "FLUSH head <<<", sizeof(RawstorFrameHead),
        [&cid_flush](const void* buf) {
            cid_flush = static_cast<const RawstorFrameHead*>(buf)->cid;
        }
    );
    server.read(
        "FLUSH rest <<<", sizeof(RawstorFrameBasic) - sizeof(RawstorFrameHead),
        [](const void*) {}
    );

    while (!write_task.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    EXPECT_EQ(write_task.get(), payload.size());

    // The write is in; flush() must now be waiting for its own FLUSH, not
    // done already.
    EXPECT_FALSE(flush_task.done());

    wait_for_nonzero(*queue, cid_flush);
    RawstorFrameResponse flush_response = {
        .head{
            .magic = RAWSTOR_MAGIC, .cmd = RAWSTOR_CMD_FLUSH, .cid = cid_flush
        },
        .body = {.hash = 0, .res = 0},
    };
    server.write(
        "RAWSTOR_CMD_FLUSH >>>", &flush_response, sizeof(flush_response)
    );

    while (!flush_task.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    flush_task.get();
}

// A chunk has at most RAWSTOR_OBJECT_MAX_WIDTH members: one more is
// refused before any I/O, rather than leaving the extra ones without a
// role in the chunk's configuration.
TEST(ChunkTest, too_many_members_is_einval) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dir;
    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    std::vector<rawstd::URI> locations;
    for (int i = 0; i <= RAWSTOR_OBJECT_MAX_WIDTH; ++i) {
        locations.emplace_back(dir.uri() + "/" + std::to_string(i));
    }
    try {
        run(*queue,
            rawstor::Chunk::create(*queue, locations, id, 0, 0, RawstdUUID{}));
        FAIL() << "opened a chunk of " << locations.size() << " members";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
}

// Nor is an object created with that many copies of a chunk.
TEST(ChunkTest, too_many_copies_is_not_created) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dir;
    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString id_string;
    rawstd_uuid_to_string(&id, &id_string);

    std::vector<rawstd::URI> uris;
    for (int i = 0; i <= RAWSTOR_OBJECT_MAX_WIDTH; ++i) {
        uris.emplace_back(
            dir.uri() + "/" + std::to_string(i) + "/" + std::string(id_string)
        );
    }
    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    try {
        run(*queue, rawstor::Target(uris).create(*queue, spec));
        FAIL() << "created " << uris.size() << " copies";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EINVAL);
    }
}

TEST(ChunkTest, all_zero_aligned_pwrite_and_pwritev_use_write_zeroes) {
    rawstor::tests::Server server(8754, 8192);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    rawstd::URI location(rawstor::tests::loc("ost", 8754));

    RawstorFrameMetaPayload clean_meta = {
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

    rawstor::tests::Session s(server);
    s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
    s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta);

    std::unique_ptr<rawstor::Chunk> object =
        run(*queue,
            rawstor::Chunk::create(*queue, {location}, id, 0, 0, RawstdUUID{}));

    // 1. 4 KiB-aligned all-zero pwrite -> RAWSTOR_CMD_WRITE_ZEROES (no
    // payload).
    {
        std::vector<uint8_t> zeros(8192, 0);
        rawstd::Task<size_t> task =
            object->pwrite(zeros.data(), zeros.size(), 4096, true);
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        server.read(
            "WRITE_ZEROES (pwrite) <<<", sizeof(RawstorFrameIO),
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE_ZEROES);
        EXPECT_EQ(req.payload.len, 8192u);
        EXPECT_EQ(req.payload.offset, 4096u);
        EXPECT_EQ(req.payload.flags, RAWSTOR_FLAG_UNMAP | RAWSTOR_FLAG_SYNC);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE_ZEROES,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = 8192},
        };
        server.write("WRITE_ZEROES >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), 8192u);
    }

    // 2. 4 KiB-aligned all-zero pwritev -> RAWSTOR_CMD_WRITE_ZEROES (no
    // payload).
    {
        std::vector<uint8_t> z1(4096, 0);
        std::vector<uint8_t> z2(4096, 0);
        const iovec iov[] = {
            {.iov_base = z1.data(), .iov_len = z1.size()},
            {.iov_base = z2.data(), .iov_len = z2.size()},
        };
        rawstd::Task<size_t> task = object->pwritev(iov, 2, 8192, 16384, false);
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        server.read(
            "WRITE_ZEROES (pwritev) <<<", sizeof(RawstorFrameIO),
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE_ZEROES);
        EXPECT_EQ(req.payload.len, 8192u);
        EXPECT_EQ(req.payload.offset, 16384u);
        EXPECT_EQ(req.payload.flags, RAWSTOR_FLAG_UNMAP);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE_ZEROES,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = 8192},
        };
        server.write("WRITE_ZEROES >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), 8192u);
    }

    // 3. Sub-4K all-zero pwrite still uses RAWSTOR_CMD_WRITE.
    {
        std::vector<uint8_t> small_zeros(512, 0);
        rawstd::Task<size_t> task =
            object->pwrite(small_zeros.data(), small_zeros.size(), 0, false);
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        server.read(
            "WRITE (sub-4K) <<<", sizeof(RawstorFrameIO) + small_zeros.size(),
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE);
        EXPECT_EQ(req.payload.len, 512u);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = 512},
        };
        server.write("WRITE >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), 512u);
    }

    // 4. Non-zero 4 KiB pwrite still uses RAWSTOR_CMD_WRITE.
    {
        std::vector<uint8_t> nonzero(4096, 0);
        nonzero[4095] = 0x7f;
        rawstd::Task<size_t> task =
            object->pwrite(nonzero.data(), nonzero.size(), 0, false);
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        server.read(
            "WRITE (nonzero) <<<", sizeof(RawstorFrameIO) + nonzero.size(),
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE);
        EXPECT_EQ(req.payload.len, 4096u);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = 4096},
        };
        server.write("WRITE >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), 4096u);
    }
}

TEST(ChunkTest, pwritev_inline_and_heap_iov_wire_frames) {
    constexpr size_t kIovCount = 70; // exceeds BackendOpWriteV::kInlineIov (65)
    constexpr size_t kSegSize = 64;
    constexpr size_t kTotalSize = kIovCount * kSegSize;

    rawstor::tests::Server server(8755, sizeof(RawstorFrameIO) + kTotalSize);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    rawstd::URI location(rawstor::tests::loc("ost", 8755));

    RawstorFrameMetaPayload clean_meta = {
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

    rawstor::tests::Session s(server);
    s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
    s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta);

    std::unique_ptr<rawstor::Chunk> object =
        run(*queue,
            rawstor::Chunk::create(*queue, {location}, id, 0, 0, RawstdUUID{}));

    std::vector<uint8_t> expected(kTotalSize);
    for (size_t i = 0; i < kTotalSize; ++i) {
        expected[i] = static_cast<uint8_t>((i * 37u + 13u) & 0xffu);
    }

    // 1. Contiguous pwrite computes reference wire hash.
    uint64_t contiguous_hash = 0;
    {
        rawstd::Task<size_t> task =
            object->pwrite(expected.data(), expected.size(), 4096, false);
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        std::vector<uint8_t> wire_body(kTotalSize);
        server.read(
            "WRITE (contiguous) <<<", sizeof(RawstorFrameIO) + kTotalSize,
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                std::memcpy(
                    wire_body.data(),
                    static_cast<const uint8_t*>(buf) + sizeof(req), kTotalSize
                );
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE);
        EXPECT_EQ(req.payload.len, kTotalSize);
        EXPECT_EQ(wire_body, expected);
        contiguous_hash = req.payload.hash;
        EXPECT_NE(contiguous_hash, 0u);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = static_cast<int32_t>(kTotalSize)},
        };
        server.write("WRITE >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), kTotalSize);
    }

    // 2. Inline pwritev (4 iovecs <= kInlineIov) produces identical hash/body.
    {
        const iovec iov[] = {
            {.iov_base = expected.data(), .iov_len = 1000},
            {.iov_base = expected.data() + 1000, .iov_len = 1200},
            {.iov_base = expected.data() + 2200, .iov_len = 1100},
            {.iov_base = expected.data() + 3300, .iov_len = kTotalSize - 3300},
        };
        rawstd::Task<size_t> task =
            object->pwritev(iov, 4, kTotalSize, 8192, false);
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        std::vector<uint8_t> wire_body(kTotalSize);
        server.read(
            "WRITE (inline pwritev) <<<", sizeof(RawstorFrameIO) + kTotalSize,
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                std::memcpy(
                    wire_body.data(),
                    static_cast<const uint8_t*>(buf) + sizeof(req), kTotalSize
                );
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE);
        EXPECT_EQ(req.payload.hash, contiguous_hash);
        EXPECT_EQ(wire_body, expected);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = static_cast<int32_t>(kTotalSize)},
        };
        server.write("WRITE >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), kTotalSize);
    }

    // 3. Heap-fallback pwritev (70 iovecs > kInlineIov) produces identical
    // hash/body.
    {
        std::vector<iovec> iov(kIovCount);
        for (size_t i = 0; i < kIovCount; ++i) {
            iov[i] = {
                .iov_base = expected.data() + i * kSegSize,
                .iov_len = kSegSize,
            };
        }
        rawstd::Task<size_t> task = object->pwritev(
            iov.data(), static_cast<unsigned int>(iov.size()), kTotalSize,
            16384, false
        );
        ASSERT_FALSE(task.done());

        std::atomic<uint16_t> got_req{0};
        RawstorFrameIO req{};
        std::vector<uint8_t> wire_body(kTotalSize);
        server.read(
            "WRITE (heap pwritev) <<<", sizeof(RawstorFrameIO) + kTotalSize,
            [&](const void* buf) {
                std::memcpy(&req, buf, sizeof(req));
                std::memcpy(
                    wire_body.data(),
                    static_cast<const uint8_t*>(buf) + sizeof(req), kTotalSize
                );
                got_req.store(1, std::memory_order_release);
            }
        );
        wait_for_nonzero(*queue, got_req);
        EXPECT_EQ(req.head.cmd, RAWSTOR_CMD_WRITE);
        EXPECT_EQ(req.payload.hash, contiguous_hash);
        EXPECT_EQ(wire_body, expected);

        RawstorFrameResponse resp = {
            .head{
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_WRITE,
                .cid = req.head.cid,
            },
            .body = {.hash = 0, .res = static_cast<int32_t>(kTotalSize)},
        };
        server.write("WRITE >>>", &resp, sizeof(resp));
        while (!task.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        EXPECT_EQ(task.get(), kTotalSize);
    }
}
