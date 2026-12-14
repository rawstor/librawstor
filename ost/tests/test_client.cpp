#include "client.hpp"
#include "meta_cache.hpp"
#include "queue.hpp"
#include "tmp_dir.hpp"

#include <ost/client.hpp>
#include <ost/server.hpp>

#include <rawstor/protocol.h>
#include <rawstor/rawio.h>
#include <rawstor/target.h>

#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>
#include <rawstd/pipe.hpp>
#include <rawstd/socket.h>
#include <rawstd/uuid.h>

#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <gtest/gtest.h>

#include <cerrno>

#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <functional>
#include <future>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

// Pumps `queue` until `done()` returns true or `budget_ms` elapses,
// calling `done()` once more right before giving up. Mirrors the
// bounded, timeout-based pump loop tests/test_io.cpp's
// OstIOTest.write_disconnect_concurrent already uses for the same
// reason: an unexpectedly orphaned op must fail the test, not hang the
// whole binary forever.
bool pump_until(
    RawIOQueue* queue, const std::function<bool()>& done,
    unsigned int budget_ms = 5000
) {
    for (unsigned int elapsed_ms = 0; elapsed_ms < budget_ms;
         elapsed_ms += 20) {
        if (done()) {
            return true;
        }
        int res = rawio_wait_timeout(queue, 20);
        if (res < 0 && res != -ETIME) {
            return false;
        }
    }
    return done();
}

// A Client needs a real Server for locations(), but not its listening
// socket or accept loop -- port 0 leaves that socket bound but otherwise
// unused (the OS picks it, so there's no fixed-port collision risk
// either). The other half of the
// pair, wired directly into Client::create() below, stands in for what
// Server::_add_client() would otherwise do with a real accept()ed fd.
// The connection is handshaken, as every real client's first request does,
// unless `handshake` is false.
std::pair<std::shared_ptr<rawstor::ostserver::Client>, int> connect_client(
    rawstor::ostserver::Server& server, RawIOQueue* queue, bool handshake = true
) {
    int fds[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == -1) {
        RAWSTD_THROW_ERRNO();
    }

    int res = rawstd_socket_set_nosigpipe(fds[0]);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    // A real accept()ed fd gets this for free, set internally by
    // rawio_accept_multishot()'s own setup_fd() call (both backends --
    // see e.g. librawio/src/poll_event.cpp's EventSimplexAcceptMultishot);
    // fabricating a fake "accepted" fd via socketpair() instead, bypassing
    // rawio_accept_multishot() entirely, skips that. Needed regardless: the
    // poll backend's recv_multishot loops recv() until EAGAIN to know it
    // has drained everything currently available, which a still-blocking
    // fd never delivers -- that next recv() call blocks the whole event
    // loop solid instead. io_uring doesn't care either way.
    res = rawstd_socket_set_nonblock(fds[0]);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    std::shared_ptr<rawstor::ostserver::Client> client =
        rawstor::ostserver::Client::create(
            queue, server, fds[0],
            rawtls::Transport::plain(*static_cast<rawio::Queue*>(queue), fds[0])
        )
            .get();
    if (handshake) {
        RawstorFrameHandshake request = {
            .head =
                {
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_HANDSHAKE,
                    .cid = 0,
                },
            .payload = {.features = RAWSTOR_FEATURES_SUPPORTED},
        };
        if (::send(fds[1], &request, sizeof(request), 0) !=
            static_cast<ssize_t>(sizeof(request))) {
            RAWSTD_THROW_ERRNO();
        }
        const size_t reply_size =
            sizeof(RawstorFrameResponse) + sizeof(RawstorFrameHandshakePayload);
        if (!pump_until(queue, [&] {
                int n = 0;
                return ::ioctl(fds[1], FIONREAD, &n) == 0 &&
                       static_cast<size_t>(n) >= reply_size;
            })) {
            throw std::runtime_error("no handshake answer");
        }
        unsigned char reply[reply_size];
        if (::recv(fds[1], reply, reply_size, 0) !=
            static_cast<ssize_t>(reply_size)) {
            RAWSTD_THROW_ERRNO();
        }
    }
    return {client, fds[1]};
}

// RAII wrapper around the Client connect_client() returns: drops it and
// drains `queue` until idle before letting the destructor run, rather than
// just letting the shared_ptr go out of scope on its own. Client::_arm_recv()
// hands its multishot recv registration a heap-allocated weak_ptr<Client>
// as callback data, freed only once that registration's terminal completion
// (self-termination or the cancellation ~Client() triggers) is actually
// dispatched -- one still in flight when `queue` gets torn down right after
// is exactly what LeakSanitizer reports as a leak. Runs via RAII, not
// "cleanup code at the end of the test", so it still happens even if an
// ASSERT_* returns from the test body early.
class ClientCleanup final {
private:
    std::shared_ptr<rawstor::ostserver::Client> _client;
    RawIOQueue* _queue;

public:
    ClientCleanup(
        std::shared_ptr<rawstor::ostserver::Client> client, RawIOQueue* queue
    ) :
        _client(std::move(client)),
        _queue(queue) {}
    ClientCleanup(const ClientCleanup&) = delete;
    ClientCleanup(ClientCleanup&&) = delete;

    ~ClientCleanup() {
        _client.reset();
        // A session that wrote and dropped without a LEAVE waits for a
        // replacement of its writer before it ends, which takes the
        // server's whole departure grace.
        unsigned int idle = 0;
        for (unsigned int elapsed_ms = 0; elapsed_ms < 4000 && idle < 5;
             elapsed_ms += 20) {
            int res = rawio_wait_timeout(_queue, 20);
            if (res < 0 && res != -ETIME) {
                break;
            }
            idle = (res == -ETIME) ? idle + 1 : 0;
        }
    }

    ClientCleanup& operator=(const ClientCleanup&) = delete;
    ClientCleanup& operator=(ClientCleanup&&) = delete;

    rawstor::ostserver::Client* operator->() const noexcept {
        return _client.get();
    }
};

} // namespace

TEST(OstClientTest, simple_success) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    // ALLOCATE: creates the object file:// will open next.
    client.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    RawstorFrameResponse response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_ALLOCATE);
    EXPECT_EQ(response.body.res, 0);

    // SET_OBJECT: opens it for this client's subsequent READ/WRITE.
    client.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_SET_OBJECT);
    EXPECT_EQ(response.body.res, 0);

    // WRITE, then READ the same bytes back.
    std::string payload = "ping";
    client.send_write(0, payload.data(), payload.size(), false);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_WRITE);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size()));
    EXPECT_EQ(
        response.body.hash, rawstd_hash_scalar(payload.data(), payload.size())
    );

    client.send_read(0, static_cast<uint32_t>(payload.size()));
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + payload.size();
    }));
    std::string read_back(payload.size(), '\0');
    response = client.recv_response(read_back.data(), read_back.size());
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_READ);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size()));
    EXPECT_EQ(read_back, payload);
}

TEST(OstClientTest, discard_and_write_zeroes) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    // ALLOCATE: creates the object file:// will open next.
    client.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    RawstorFrameResponse response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_ALLOCATE);
    EXPECT_EQ(response.body.res, 0);

    // SET_OBJECT: opens it for this client's subsequent WRITE/DISCARD/
    // WRITE_ZEROES/READ.
    client.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_SET_OBJECT);
    EXPECT_EQ(response.body.res, 0);

    // WRITE some non-zero bytes...
    std::string payload(64, 'x');
    client.send_write(0, payload.data(), payload.size(), false);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_WRITE);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size()));

    // ...WRITE_ZEROES half of it, durably...
    client.send_write_zeroes(
        0, static_cast<uint32_t>(payload.size() / 2), /*unmap=*/false,
        /*sync=*/true
    );
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_WRITE_ZEROES);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size() / 2));

    // ...and READ it back to confirm the first half reads as zero while
    // the second half still holds the original payload.
    client.send_read(0, static_cast<uint32_t>(payload.size()));
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + payload.size();
    }));
    std::string read_back(payload.size(), '\xff');
    response = client.recv_response(read_back.data(), read_back.size());
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_READ);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size()));
    EXPECT_EQ(
        read_back.substr(0, payload.size() / 2),
        std::string(payload.size() / 2, '\0')
    );
    EXPECT_EQ(
        read_back.substr(payload.size() / 2), payload.substr(payload.size() / 2)
    );

    // DISCARD is purely advisory -- just confirm it completes successfully
    // and reports the requested size back.
    client.send_discard(0, static_cast<uint32_t>(payload.size()));
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_DISCARD);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size()));
}

TEST(OstClientTest, set_object_twice_does_not_crash) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    // ALLOCATE: creates the object file:// will open next.
    client.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    RawstorFrameResponse response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_ALLOCATE);
    EXPECT_EQ(response.body.res, 0);

    // First SET_OBJECT: the client's _slot starts null, so this only
    // exercises rawstor_target_open() (same as simple_success above).
    client.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_SET_OBJECT);
    EXPECT_EQ(response.body.res, 0);

    // Second SET_OBJECT on the same client: _slot is already set, so
    // the server's Client::_set_object() first closes it (via
    // Client::_close_current_object(), asynchronously -- rawstor_object_close()
    // queues the close and returns immediately, deferring the actual
    // open-a-new-object work to its own completion callback) before
    // opening again. This used to be where a nested run()-pumped
    // synchronous close from *inside* the server's own already-executing
    // Queue::_dispatch() call (the one dispatching this very SET_OBJECT
    // frame's completion) caused an ASan-confirmed heap-use-after-free (a
    // RecvMultishotCompletion the still-in-progress outer iteration needed
    // got freed by the reentrant inner one first); staying fully async
    // end-to-end here avoids ever reentering _dispatch() in the first
    // place, so this must still complete cleanly.
    client.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_SET_OBJECT);
    EXPECT_EQ(response.body.res, 0);
}

// A command code the server doesn't recognize is answered with -ENOSYS
// instead of a bare disconnect, so a client can tell "unsupported" apart
// from a transport failure -- but RawstorFrameHead carries no length
// field, so the server has no way to know how many payload bytes this
// unrecognized request's body holds, to skip past and resynchronize with
// whatever request might follow it on the wire. It closes the connection
// right after answering, so this checks both halves: the -ENOSYS response
// itself, and that the connection is then actually torn down rather than
// left open waiting for a request body that will never make sense.
TEST(OstClientTest, unknown_command_answers_enosys_then_closes) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [server_client, client_fd] = connect_client(server, queue);
    rawstor::ostserver::tests::Client client(client_fd);

    uint16_t cid = client.send_unknown_command();
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    RawstorFrameResponse response = client.recv_response();
    EXPECT_EQ(response.head.cid, cid);
    EXPECT_EQ(response.body.res, -ENOSYS);

    // Server::del_client() only closes the connection right away if the
    // handler's own reference was the last one outstanding (its own
    // use_count() == 1 check, server.cpp) -- true in production, where
    // nothing else keeps a Client alive, but not here as long as this
    // test also holds `server_client`. Dropping it plays the part the
    // accept loop's own shared_ptr going out of scope would otherwise
    // play, so what's left really does exercise the server's close path
    // rather than this test's own bookkeeping.
    server_client.reset();

    ASSERT_TRUE(pump_until(queue, [&] {
        char buf;
        ssize_t res = ::recv(client_fd, &buf, sizeof(buf), MSG_DONTWAIT);
        return res == 0 || (res == -1 && errno != EAGAIN);
    }));

    // Drain anything still in flight before `queue` itself is torn down at
    // end of scope -- same reason ClientCleanup's destructor does this
    // elsewhere in this file: an in-flight multishot recv registration
    // freed out from under a still-pending completion is exactly what
    // LeakSanitizer would otherwise catch.
    unsigned int idle = 0;
    for (unsigned int elapsed_ms = 0; elapsed_ms < 2000 && idle < 5;
         elapsed_ms += 20) {
        int res = rawio_wait_timeout(queue, 20);
        ASSERT_TRUE(res >= 0 || res == -ETIME);
        idle = (res == -ETIME) ? idle + 1 : 0;
    }
}

// Regression test for the heap-use-after-free ASan caught in CI (built off
// commit d023d65, ost/src/session.cpp:154, fixed by 1c260e1): a peer
// disconnect terminates the client's already-armed multishot recv with
// EPIPE (BufferRing::operator(), librawio/src/uring_buffer.cpp synthesizes
// it for a 0-byte/EOF recv) -- same as any other terminal error, not just
// ECANCELED. If that terminal completion is already sitting in the
// completion queue, unprocessed, by the time the Client is destroyed,
// ~Client()'s rawio_cancel() has nothing left to cancel (-ENOENT) and the
// completion still fires later, into what used to be a raw `this` pointer.
//
// Whether the kernel has actually posted that completion by the time
// server_client.reset() below runs is real scheduling timing, not something
// this test controls directly -- the short sleep after disconnect just
// biases the odds toward "already posted", and looping raises the odds of
// hitting that window at least once per run; neither guarantees it (600
// ASan repeats of the pre-fix suite never reproduced this locally either,
// per 1c260e1's commit message). This test's teeth are under --enable-asan
// (as CI's asan job builds), same as how the original bug was only ever
// caught there: on the pre-fix code, enough iterations reliably abort the
// process; on the fixed code, weak_ptr::lock() just no-ops and the loop
// completes.
//
// Each iteration drains right after server_client.reset() -- not just for
// timing, but because skipping it entirely (an earlier version of this
// test did, to give draining a single generous pass at the end instead)
// starved the poll backend's completion queue (librawio/src/poll_queue.hpp's
// _cqes, a fixed-capacity rawstd::RingBuf sized to the Queue's `depth`) of
// ever being serviced across all 100 iterations. Once _cqes fills up,
// RingBuf::push() throws ENOBUFS from inside rawio_cancel() itself, so the
// cancel never completes and that client's registration -- and the
// weak_ptr<Client> its callback data owns (_arm_recv()) -- is orphaned
// for good; no amount of draining afterwards recovers from a cancel that
// already failed. CI's asan job (--without-liburing) caught exactly this,
// twice, as a LeakSanitizer failure even after the drain-more-at-the-end
// attempt.
// close() ends the connection for the peer, and does not mind a peer that is
// gone already.
TEST(OstClientTest, close_ends_the_connection_for_the_peer) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;

    {
        auto [raw_client, client_fd] = connect_client(server, queue);
        ClientCleanup server_client(std::move(raw_client), queue);

        rawstd::Task<void> closing = server_client->close();
        ASSERT_TRUE(pump_until(queue, [&] { return closing.done(); }));
        EXPECT_NO_THROW(closing.get());

        char buf[1];
        EXPECT_EQ(::recv(client_fd, buf, sizeof(buf), MSG_DONTWAIT), 0);
        ::close(client_fd);
    }

    {
        auto [raw_client, client_fd] = connect_client(server, queue);
        ClientCleanup server_client(std::move(raw_client), queue);
        ::close(client_fd);

        rawstd::Task<void> closing = server_client->close();
        ASSERT_TRUE(pump_until(queue, [&] { return closing.done(); }));
        EXPECT_NO_THROW(closing.get());
    }
}

TEST(OstClientTest, disconnect_races_client_destruction) {
    constexpr unsigned int iterations = 100;

    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;

    for (unsigned int i = 0; i < iterations; ++i) {
        auto [server_client, client_fd] = connect_client(server, queue);

        // Disconnect: closing the client's end terminates the server-side
        // client's already-armed recv with EPIPE once the kernel gets to
        // it.
        {
            rawstor::ostserver::tests::Client client(client_fd);
        }

        // Give the kernel a chance to actually post that terminal
        // completion into the queue before the next line runs, without
        // ever draining it ourselves -- the window ~Client() must cope
        // with.
        std::this_thread::sleep_for(std::chrono::milliseconds(2));

        // Drop the only owning shared_ptr: ~Client() runs here,
        // synchronously, calling rawio_cancel() on a registration that
        // may have already self-terminated (-ENOENT, "too late").
        server_client.reset();

        // Service whatever's ready so far. If the terminal completion was
        // already queued before server_client.reset() ran above, this is
        // where the old code dereferenced freed memory; the fixed code's
        // weak_ptr::lock() just no-ops. Just as importantly, this keeps
        // the poll backend's completion queue from filling up over 100
        // iterations -- see the comment above the test for what happens
        // if it does.
        int res = rawio_wait_timeout(queue, 5);
        ASSERT_TRUE(res >= 0 || res == -ETIME);
    }

    // Catch-all for any stragglers the per-iteration drains above didn't
    // happen to catch (the kernel/backend can still take a little longer
    // than one 5ms wait to actually deliver a given completion). Stop
    // once a few consecutive waits come back empty rather than always
    // burning the full budget.
    unsigned int idle = 0;
    for (unsigned int elapsed_ms = 0; elapsed_ms < 2000 && idle < 5;
         elapsed_ms += 20) {
        int res = rawio_wait_timeout(queue, 20);
        ASSERT_TRUE(res >= 0 || res == -ETIME);
        idle = (res == -ETIME) ? idle + 1 : 0;
    }
}

namespace {

struct CreateResult {
    bool done = false;
    ssize_t result = 0;
};

int create_cb(ssize_t result, void* data) {
    CreateResult* r = static_cast<CreateResult*>(data);
    r->result = result;
    r->done = true;
    return 0;
}

} // namespace

// A multi-chunk object -- two chunks of the same id, at offset 0 and a
// second, non-adjacent offset -- must come back over the wire as one row
// per offset (RawstorFrameListEntry's own doc comment, protocol.h),
// not just its first chunk's own offset repeated or dropped.
TEST(OstClientTest, list_reports_every_chunk_offset) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString id_str;
    rawstd_uuid_to_string(&id, &id_str);

    const uint64_t second_offset = 1ull << 20;
    char offset_hex[17];
    std::snprintf(offset_hex, sizeof(offset_hex), "%" PRIx64, second_offset);

    std::string target0 = dir.uri() + "/" + id_str + "/0";
    std::string target1 =
        dir.uri() + "/" + std::string(id_str) + "/" + offset_hex;

    RawstorObjectSpec spec{
        .size = 4096,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };

    CreateResult res0;
    int rc =
        rawstor_target_create(queue, target0.c_str(), &spec, create_cb, &res0);
    ASSERT_GE(rc, 0);
    ASSERT_TRUE(pump_until(queue, [&] { return res0.done; }));
    ASSERT_EQ(res0.result, 0);

    CreateResult res1;
    rc = rawstor_target_create(queue, target1.c_str(), &spec, create_cb, &res1);
    ASSERT_GE(rc, 0);
    ASSERT_TRUE(pump_until(queue, [&] { return res1.done; }));
    ASSERT_EQ(res1.result, 0);

    RawstdUUID token{};
    client.send_list(token, 16);

    // Two real rows (one per offset) plus the trailing resume cursor.
    const size_t expected_rows = 3;
    const size_t payload_size = expected_rows * sizeof(RawstorFrameListEntry);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + payload_size;
    }));
    std::vector<RawstorFrameListEntry> entries(expected_rows);
    RawstorFrameResponse response =
        client.recv_response(entries.data(), payload_size);
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_LIST);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(payload_size));

    RawstdUUID row_id;
    std::memcpy(row_id.bytes, entries[0].id, sizeof(row_id.bytes));
    EXPECT_EQ(rawstd_uuid_cmp(&row_id, &id), 0);
    EXPECT_EQ(entries[0].chunk_offset, 0u);
    EXPECT_EQ(entries[0].type, RAWSTOR_LIST_ENTRY_CHUNK);

    std::memcpy(row_id.bytes, entries[1].id, sizeof(row_id.bytes));
    EXPECT_EQ(rawstd_uuid_cmp(&row_id, &id), 0);
    EXPECT_EQ(entries[1].chunk_offset, second_offset);

    // Bind to the second chunk and use offsets relative to it.
    client.send_set_object(id, second_offset);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, 0);
    const std::string data = "chunk";
    client.send_write_at_epoch(0, data.data(), data.size(), 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(
        client.recv_response().body.res, static_cast<int32_t>(data.size())
    );
    client.send_read(0, data.size(), 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + data.size();
    }));
    std::string read_back(data.size(), '\0');
    EXPECT_EQ(
        client.recv_response(read_back.data(), read_back.size()).body.res,
        static_cast<int32_t>(data.size())
    );
    EXPECT_EQ(read_back, data);
    for (uint64_t offset : {uint64_t{4096}, UINT64_MAX}) {
        client.send_read(offset, 1, 1);
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        EXPECT_EQ(client.recv_response().body.res, -EINVAL);
        client.send_write_at_epoch(offset, data.data(), data.size(), 1);
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        EXPECT_EQ(client.recv_response().body.res, -EINVAL);
    }

    // The last row is always the resume cursor -- nil here, since nothing
    // was left after this one id (RawstorPaginationToken's own doc
    // comment, rawstor.h: a nil id means "from the start").
    RawstdUUID nil_id{};
    std::memcpy(row_id.bytes, entries[2].id, sizeof(row_id.bytes));
    EXPECT_EQ(rawstd_uuid_cmp(&row_id, &nil_id), 0);
}

// A location of a topology is the MDS's: an OST has none to list by.
TEST(OstClientTest, list_by_location_is_refused) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    // The answer to a request with a location, and the bytes of its body, so
    // that the next answer is read from where it starts.
    auto answer = [&](const std::string& held_by) {
        // A long request does not fit the socket buffers, some 8 KiB on
        // macOS: it is sent while the server, run by this thread, reads it.
        auto sent = std::async(std::launch::async, [&] {
            client.send_list(RawstdUUID{}, 0, held_by);
        });
        EXPECT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        sent.get();
        RawstorFrameResponse response = client.recv_response();
        EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_LIST);
        if (response.body.res > 0) {
            std::vector<unsigned char> body(response.body.res);
            EXPECT_TRUE(pump_until(queue, [&] {
                return client.bytes_available() >= body.size();
            }));
            client.recv_payload(body.data(), body.size());
        }
        return response.body.res;
    };

    EXPECT_EQ(answer("ost://127.0.0.1:7777"), -EINVAL);
    // The location was read with the request: the next one is understood.
    EXPECT_GE(answer(""), 0);
    // The longest location a request can carry is read whole as well.
    EXPECT_EQ(answer(std::string(UINT16_MAX, 'a')), -EINVAL);
    EXPECT_GE(answer(""), 0);
}

namespace {

RawstorObjectSyncStateValue stored_state(
    RawIOQueue* queue, const std::string& location, const RawstdUUID& id
) {
    RawstdUUIDString id_string;
    rawstd_uuid_to_string(&id, &id_string);
    std::string target = location + "/" + id_string;

    RawstorObjectMeta meta{};
    bool done = false;
    ssize_t result = 0;
    struct Ctx {
        bool* done;
        ssize_t* result;
    } ctx{&done, &result};
    int res = rawstor_target_meta(
        queue, target.c_str(), &meta, 1,
        [](ssize_t r, void* data) {
            Ctx* c = static_cast<Ctx*>(data);
            *c->result = r;
            *c->done = true;
            return 0;
        },
        &ctx
    );
    EXPECT_EQ(res, 0);
    EXPECT_TRUE(pump_until(queue, [&] { return done; }));
    EXPECT_GE(result, 0);
    return meta.state;
}

// The state a copy settles in once the server has decided what a writer
// that dropped without a LEAVE left behind: it waits for a replacement of
// that writer for a while before it marks the copy LOST.
RawstorObjectSyncStateValue wait_stored_state(
    RawIOQueue* queue, const std::string& location, const RawstdUUID& id,
    RawstorObjectSyncStateValue expected
) {
    RawstorObjectSyncStateValue state = stored_state(queue, location, id);
    pump_until(
        queue,
        [&] {
            state = stored_state(queue, location, id);
            return state == expected;
        },
        10000
    );
    return state;
}

void write_and_wait(
    rawstor::ostserver::tests::Client& client, RawIOQueue* queue
) {
    std::string payload = "ping";
    client.send_write(0, payload.data(), payload.size(), false);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    ASSERT_EQ(
        client.recv_response().body.res, static_cast<int32_t>(payload.size())
    );
}

} // namespace

// A session's LEAVE closes its object cleanly, and the copy goes CLEAN
// once no session open for writing is left; a session that wrote and
// whose connection drops without one leaves the copy LOST
// (docs/mirroring.md, "DIRTY, CLEAN and LOST").
TEST(OstClientTest, leave_cleans_and_a_dropped_writer_loses) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    {
        auto [raw_client, client_fd] = connect_client(server, queue);
        ClientCleanup server_client(std::move(raw_client), queue);
        rawstor::ostserver::tests::Client client(client_fd);

        client.send_allocate(id, 4096, 1);
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        ASSERT_EQ(client.recv_response().body.res, 0);

        client.send_set_object(id);
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        ASSERT_EQ(client.recv_response().body.res, 0);

        write_and_wait(client, queue);
        EXPECT_EQ(
            stored_state(queue, dir.uri(), id), RAWSTOR_OBJECT_SYNC_STATE_DIRTY
        );

        // Pipeline another write with LEAVE: departure must drain the I/O
        // already dispatched to the Slot before marking the copy CLEAN.
        std::string pending(4096, 'W');
        uint16_t write_cid =
            client.send_write(0, pending.data(), pending.size(), false);
        uint16_t leave_cid = client.send_leave();
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= 2 * sizeof(RawstorFrameResponse);
        }));
        for (size_t i = 0; i < 2; ++i) {
            RawstorFrameResponse response = client.recv_response();
            if (response.head.cid == write_cid) {
                EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_WRITE);
                EXPECT_EQ(
                    response.body.res, static_cast<int32_t>(pending.size())
                );
            } else {
                EXPECT_EQ(response.head.cid, leave_cid);
                EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_LEAVE);
                EXPECT_EQ(response.body.res, 0);
            }
        }
        EXPECT_EQ(
            stored_state(queue, dir.uri(), id), RAWSTOR_OBJECT_SYNC_STATE_CLEAN
        );
    }

    {
        auto [raw_client, client_fd] = connect_client(server, queue);
        ClientCleanup server_client(std::move(raw_client), queue);
        {
            rawstor::ostserver::tests::Client client(client_fd);
            client.send_set_object(id);
            ASSERT_TRUE(pump_until(queue, [&] {
                return client.bytes_available() >= sizeof(RawstorFrameResponse);
            }));
            ASSERT_EQ(client.recv_response().body.res, 0);
            write_and_wait(client, queue);
        }
        // The client's end is closed without a LEAVE.
    }
    // The server's Client goes away with the connection, closing the
    // object it set as an unclean departure.
    EXPECT_EQ(
        wait_stored_state(queue, dir.uri(), id, RAWSTOR_OBJECT_SYNC_STATE_LOST),
        RAWSTOR_OBJECT_SYNC_STATE_LOST
    );
}

namespace {

// A writer's first connection wrote and drops without a LEAVE while a
// second one, opened with `second_writer`, is open on the copy.
// Returns the copy's state once the first one is gone; if `leave` is set,
// the second one then departs cleanly.
RawstorObjectSyncStateValue drop_first_writer(
    RawIOQueue* queue, rawstor::ostserver::Server& server,
    const std::string& location, const RawstdUUID& first_writer,
    const RawstdUUID& second_writer, bool leave
) {
    RawstdUUID id;
    EXPECT_EQ(rawstd_uuid7_init(&id), 0);

    auto [raw_second, second_fd] = connect_client(server, queue);
    ClientCleanup second_cleanup(std::move(raw_second), queue);
    rawstor::ostserver::tests::Client second(second_fd);
    {
        auto [raw_first, first_fd] = connect_client(server, queue);
        ClientCleanup first_cleanup(std::move(raw_first), queue);
        rawstor::ostserver::tests::Client first(first_fd);

        first.send_allocate(id, 4096, 1);
        EXPECT_TRUE(pump_until(queue, [&] {
            return first.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        EXPECT_EQ(first.recv_response().body.res, 0);

        first.send_set_object(id, 0, first_writer);
        EXPECT_TRUE(pump_until(queue, [&] {
            return first.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        EXPECT_EQ(first.recv_response().body.res, 0);
        write_and_wait(first, queue);

        second.send_set_object(id, 0, second_writer);
        EXPECT_TRUE(pump_until(queue, [&] {
            return second.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        EXPECT_EQ(second.recv_response().body.res, 0);
    }
    RawstorObjectSyncStateValue state =
        leave ? stored_state(queue, location, id)
              : wait_stored_state(
                    queue, location, id, RAWSTOR_OBJECT_SYNC_STATE_LOST
                );
    if (leave) {
        second.send_leave();
        EXPECT_TRUE(pump_until(queue, [&] {
            return second.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        EXPECT_EQ(second.recv_response().body.res, 0);
        EXPECT_EQ(
            stored_state(queue, location, id), RAWSTOR_OBJECT_SYNC_STATE_CLEAN
        );
    }
    return state;
}

} // namespace

// A writer whose connection dropped and was replaced by another one of the
// same session id (a client reconnecting after a short write) does not
// leave the copy LOST: the replacement answers for what the dropped one
// wrote, and its own LEAVE closes the copy CLEAN.
TEST(OstClientTest, replacement_connection_takes_over_a_dropped_writer) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;

    RawstdUUID writer;
    ASSERT_EQ(rawstd_uuid7_init(&writer), 0);
    EXPECT_EQ(
        drop_first_writer(queue, server, dir.uri(), writer, writer, true),
        RAWSTOR_OBJECT_SYNC_STATE_DIRTY
    );
}

namespace {

// The state `client` reads from META of the chunk at offset 0 of `id`.
RawstorSyncStateType read_meta_state(
    rawstor::ostserver::tests::Client& client, RawIOQueue* queue,
    const RawstdUUID& id
) {
    client.send_meta(id, 0);
    EXPECT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + sizeof(RawstorFrameMetaPayload);
    }));
    RawstorFrameMetaPayload meta;
    RawstorFrameResponse response = client.recv_response(&meta, sizeof(meta));
    EXPECT_EQ(response.body.res, static_cast<int32_t>(sizeof(meta)));
    return meta.state;
}

} // namespace

// Several writers of one object are connected to one OST, which keeps the
// records of its store in memory: what one connection writes, another
// reads at once, not after the record's time to live.
TEST(OstClientTest, a_cached_meta_shows_what_another_connection_wrote) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(
        256, listen_fd, dir.uri().c_str(), -1, nullptr,
        std::make_shared<rawstor::MetaCache>(std::chrono::hours(1))
    );
    rawstor::ostserver::tests::Queue queue;

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    auto [raw_writer, writer_fd] = connect_client(server, queue);
    ClientCleanup writer_cleanup(std::move(raw_writer), queue);
    rawstor::ostserver::tests::Client writer(writer_fd);
    auto [raw_reader, reader_fd] = connect_client(server, queue);
    ClientCleanup reader_cleanup(std::move(raw_reader), queue);
    rawstor::ostserver::tests::Client reader(reader_fd);

    writer.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return writer.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    ASSERT_EQ(writer.recv_response().body.res, 0);
    writer.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return writer.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    ASSERT_EQ(writer.recv_response().body.res, 0);

    // The reader's record is now in the cache.
    EXPECT_EQ(
        read_meta_state(reader, queue, id), RAWSTOR_OBJECT_SYNC_STATE_CLEAN
    );
    EXPECT_EQ(
        read_meta_state(reader, queue, id), RAWSTOR_OBJECT_SYNC_STATE_CLEAN
    );

    write_and_wait(writer, queue);
    EXPECT_EQ(
        read_meta_state(reader, queue, id), RAWSTOR_OBJECT_SYNC_STATE_DIRTY
    );

    writer.send_leave();
    ASSERT_TRUE(pump_until(queue, [&] {
        return writer.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    ASSERT_EQ(writer.recv_response().body.res, 0);
    EXPECT_EQ(
        read_meta_state(reader, queue, id), RAWSTOR_OBJECT_SYNC_STATE_CLEAN
    );
}

// Another writer does not take over.
TEST(OstClientTest, another_writer_does_not_take_over_a_dropped_one) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;

    RawstdUUID first;
    RawstdUUID second;
    ASSERT_EQ(rawstd_uuid7_init(&first), 0);
    ASSERT_EQ(rawstd_uuid7_init(&second), 0);
    EXPECT_EQ(
        drop_first_writer(queue, server, dir.uri(), first, second, false),
        RAWSTOR_OBJECT_SYNC_STATE_LOST
    );
}

// Neither do anonymous ones.
TEST(OstClientTest, anonymous_writers_do_not_take_over) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;

    EXPECT_EQ(
        drop_first_writer(
            queue, server, dir.uri(), RawstdUUID{}, RawstdUUID{}, false
        ),
        RAWSTOR_OBJECT_SYNC_STATE_LOST
    );
}

// Direct construction can bypass the CLI's one-location constraint.
// One server represents one member backed by one Slot.
TEST(OstClientTest, several_locations_are_rejected) {
    rawstor::ostserver::tests::TmpDir a;
    rawstor::ostserver::tests::TmpDir b;
    std::string locations = a.uri() + "," + b.uri();
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    try {
        rawstor::ostserver::Server server(256, listen_fd, locations.c_str());
        ADD_FAILURE() << "server accepted multiple locations";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EINVAL);
    }
    ::close(listen_fd);
}

namespace {

RawstorFrameSyncPropose sync_frame(
    RawstorCommandType cmd, const RawstdUUID& id, uint64_t counter,
    uint64_t proposer
) {
    RawstorFrameSyncPropose frame{};
    frame.head.cmd = cmd;
    std::memcpy(frame.payload.object_id, id.bytes, sizeof(id.bytes));
    frame.payload.ballot = {counter, proposer};
    return frame;
}

RawstorFrameSyncReplyPayload sync_round_trip(
    rawstor::ostserver::tests::Client& client, RawIOQueue* queue,
    const RawstorFrameSyncPropose& frame
) {
    client.send_sync(frame);
    RawstorFrameSyncReplyPayload reply{};
    EXPECT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + sizeof(reply);
    }));
    RawstorFrameResponse response = client.recv_response(&reply, sizeof(reply));
    EXPECT_EQ(response.head.cmd, frame.head.cmd);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(sizeof(reply)));
    return reply;
}

} // namespace

// The copy's record as a register acceptor (docs/multiattach.md, "The
// register"): rawstor-ost applies the rawstd::caspaxos rules to its copy's
// record and replies with that record whether the request succeeded or
// not.
TEST(OstClientTest, sync_register_promises_and_accepts) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    client.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    ASSERT_EQ(client.recv_response().body.res, 0);
    client.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    ASSERT_EQ(client.recv_response().body.res, 0);

    RawstorFrameSyncReplyPayload reply = sync_round_trip(
        client, queue, sync_frame(RAWSTOR_CMD_SYNC_PREPARE, id, 2, 7)
    );
    EXPECT_EQ(reply.ok, 1);
    EXPECT_EQ(reply.meta.promised.counter, 2u);
    EXPECT_EQ(reply.meta.promised.proposer, 7u);
    EXPECT_EQ(reply.meta.accepted.counter, 0u);

    // A lower ballot is refused, and the reply shows the promise that
    // beat it.
    reply = sync_round_trip(
        client, queue, sync_frame(RAWSTOR_CMD_SYNC_PREPARE, id, 1, 9)
    );
    EXPECT_EQ(reply.ok, 0);
    EXPECT_EQ(reply.meta.promised.counter, 2u);
    EXPECT_EQ(reply.meta.promised.proposer, 7u);

    RawstorFrameSyncPropose accept =
        sync_frame(RAWSTOR_CMD_SYNC_ACCEPT, id, 2, 7);
    accept.payload.next = {3, 7};
    accept.payload.config.epoch = 5;
    accept.payload.config.sync_history[0] = 0xabc;
    accept.payload.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;
    // An invalid role must not change the register or the copy's epoch.
    RawstorFrameSyncPropose invalid_accept = accept;
    invalid_accept.payload.config.role = RAWSTOR_OBJECT_MEMBER_HEALING + 1;
    invalid_accept.payload.config.epoch = 100;
    client.send_sync(invalid_accept);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, -EINVAL);
    reply = sync_round_trip(client, queue, accept);
    EXPECT_EQ(reply.ok, 1);
    EXPECT_EQ(reply.meta.config.epoch, 5u);
    EXPECT_EQ(reply.meta.config.sync_history[0], 0xabcu);
    EXPECT_EQ(reply.meta.accepted.counter, 2u);
    EXPECT_EQ(reply.meta.promised.counter, 3u);

    EXPECT_EQ(reply.meta.config.role, RAWSTOR_OBJECT_MEMBER_SYNCING);

    // The same ballot again: already accepted under it, refused, and the
    // reply carries the value it holds.
    accept.payload.config.epoch = 6;
    reply = sync_round_trip(client, queue, accept);
    EXPECT_EQ(reply.ok, 0);
    EXPECT_EQ(reply.meta.config.epoch, 5u);

    // The promised next ballot goes through without a prepare.
    accept.payload.ballot = {3, 7};
    accept.payload.next = {0, 0};
    reply = sync_round_trip(client, queue, accept);
    EXPECT_EQ(reply.ok, 1);
    EXPECT_EQ(reply.meta.config.epoch, 6u);
    EXPECT_EQ(reply.meta.accepted.counter, 3u);

    // The one local copy follows roles[1], not roles[0]. A RESYNC write
    // succeeds only while the requested member's role is SYNCING.
    std::string copy(512, 'R');
    client.send_write_at_epoch(
        0, copy.data(), copy.size(), 6, RAWSTOR_FLAG_RESYNC
    );
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, 512);
}

// A request stamped with an epoch below the copy's accepted configuration is
// refused with -ESTALE, and so is an unstamped (0) one; one at the current
// epoch goes through (docs/multiattach.md, "Epoch on I/O").
TEST(OstClientTest, io_below_the_accepted_epoch_is_stale) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    auto expect_response = [&](RawstorCommandType cmd, int32_t res) {
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        RawstorFrameResponse response = client.recv_response();
        EXPECT_EQ(response.head.cmd, cmd);
        EXPECT_EQ(response.body.res, res);
    };

    client.send_allocate(id, 4096, 1);
    expect_response(RAWSTOR_CMD_ALLOCATE, 0);
    client.send_set_object(id);
    expect_response(RAWSTOR_CMD_SET_OBJECT, 0);

    RawstorFrameSyncPropose accept =
        sync_frame(RAWSTOR_CMD_SYNC_ACCEPT, id, 1, 1);
    accept.payload.config.epoch = 5;
    ASSERT_EQ(sync_round_trip(client, queue, accept).ok, 1);

    std::string payload = "ping";
    client.send_read(0, payload.size(), 3);
    expect_response(RAWSTOR_CMD_READ, -ESTALE);
    client.send_read(0, payload.size(), 0);
    expect_response(RAWSTOR_CMD_READ, -ESTALE);
    client.send_write_at_epoch(0, payload.data(), payload.size(), 3);
    expect_response(RAWSTOR_CMD_WRITE, -ESTALE);
    client.send_flush_at_epoch(3);
    expect_response(RAWSTOR_CMD_FLUSH, -ESTALE);

    client.send_write_at_epoch(0, payload.data(), payload.size(), 5);
    expect_response(RAWSTOR_CMD_WRITE, static_cast<int32_t>(payload.size()));
    client.send_write_at_epoch(0, payload.data(), payload.size(), 0);
    expect_response(RAWSTOR_CMD_WRITE, -ESTALE);
    client.send_flush_at_epoch(0);
    expect_response(RAWSTOR_CMD_FLUSH, -ESTALE);
    client.send_flush_at_epoch(5);
    expect_response(RAWSTOR_CMD_FLUSH, 0);
}

// A resync's copy onto a SYNCING member (docs/multiattach.md, "Resync
// across processes"): the copy takes its role from the configuration at
// the position the request names; a RESYNC write then lands only on the
// sectors no client write covered whole since it became SYNCING, and once
// its role is anything else a RESYNC write is refused.
TEST(OstClientTest, resync_write_preserves_exact_client_ranges) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());
    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    auto expect_response = [&](RawstorCommandType cmd, int32_t res) {
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        }));
        RawstorFrameResponse response = client.recv_response();
        EXPECT_EQ(response.head.cmd, cmd);
        EXPECT_EQ(response.body.res, res);
    };
    // This copy is member 1 of 2; member 0 is the source of the resync.
    uint64_t counter = 0;
    uint64_t epoch = 0;
    auto previous_role = RAWSTOR_OBJECT_MEMBER_UNKNOWN;
    auto set_role = [&](RawstorObjectMemberRole role) {
        RawstorFrameSyncPropose frame =
            sync_frame(RAWSTOR_CMD_SYNC_ACCEPT, id, ++counter, 9);
        if (role != previous_role) {
            ++epoch;
            previous_role = role;
        }
        frame.payload.config.epoch = epoch;
        frame.payload.config.role = role;
        EXPECT_EQ(sync_round_trip(client, queue, frame).ok, 1);
    };
    auto read_all = [&](size_t size) {
        client.send_read(0, static_cast<uint32_t>(size), epoch);
        std::string ret(size, '\0');
        EXPECT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >=
                   sizeof(RawstorFrameResponse) + size;
        }));
        client.recv_response(ret.data(), ret.size());
        return ret;
    };

    client.send_allocate(id, 4096, 1);
    expect_response(RAWSTOR_CMD_ALLOCATE, 0);
    client.send_set_object(id);
    expect_response(RAWSTOR_CMD_SET_OBJECT, 0);

    // Not SYNCING yet: nothing to tell a RESYNC write what to skip.
    std::string copy(2048, 'R');
    client.send_write_at_epoch(
        0, copy.data(), copy.size(), epoch, RAWSTOR_FLAG_RESYNC
    );
    expect_response(RAWSTOR_CMD_WRITE, -ESTALE);

    set_role(RAWSTOR_OBJECT_MEMBER_SYNCING);

    // Sector 1 whole, sector 2 in part.
    std::string whole(512, 'A');
    client.send_write_at_epoch(512, whole.data(), whole.size(), epoch);
    expect_response(RAWSTOR_CMD_WRITE, 512);
    std::string part(2, 'B');
    client.send_write_at_epoch(1024, part.data(), part.size(), epoch);
    expect_response(RAWSTOR_CMD_WRITE, 2);

    // Still SYNCING: the record of what clients wrote stays.
    set_role(RAWSTOR_OBJECT_MEMBER_SYNCING);

    client.send_write_at_epoch(
        0, copy.data(), copy.size(), epoch, RAWSTOR_FLAG_RESYNC
    );
    expect_response(RAWSTOR_CMD_WRITE, 2048);

    std::string expected =
        std::string(512, 'R') + whole + part + std::string(1022, 'R');
    EXPECT_EQ(read_all(2048), expected);

    // Zeroing during restoration protects the same client-written sectors.
    client.send_write_zeroes(0, 2048, false, true, RAWSTOR_FLAG_RESYNC, epoch);
    expect_response(RAWSTOR_CMD_WRITE_ZEROES, 2048);
    expected = std::string(512, '\0') + whole + part + std::string(1022, '\0');
    EXPECT_EQ(read_all(2048), expected);

    set_role(RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    client.send_write_at_epoch(
        0, copy.data(), copy.size(), epoch, RAWSTOR_FLAG_RESYNC
    );
    expect_response(RAWSTOR_CMD_WRITE, -ESTALE);
    client.send_write_zeroes(0, 2048, false, false, RAWSTOR_FLAG_RESYNC, epoch);
    expect_response(RAWSTOR_CMD_WRITE_ZEROES, -ESTALE);
    EXPECT_EQ(read_all(2048), expected);
}

TEST(
    OstClientTest,
    shutdown_disconnects_idle_and_partial_requests_and_persists_lost
) {
    for (bool partial_request : {false, true}) {
        SCOPED_TRACE(partial_request);
        rawstor::ostserver::tests::TmpDir dir;
        int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
        sockaddr_in address{};
        socklen_t length = sizeof(address);
        ASSERT_EQ(
            getsockname(
                listen_fd, reinterpret_cast<sockaddr*>(&address), &length
            ),
            0
        );
        rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
        std::promise<void> finished;
        auto done = finished.get_future();
        std::jthread worker([&] {
            try {
                {
                    rawstor::ostserver::Server server(
                        256, listen_fd, dir.uri().c_str(), wake.read_fd()
                    );
                    server.loop();
                }
                finished.set_value();
            } catch (...) {
                finished.set_exception(std::current_exception());
            }
        });
        struct StopServer {
            int wake_fd;
            int listen_fd;
            std::jthread& worker;
            ~StopServer() {
                char byte = 0;
                ssize_t ignored = ::write(wake_fd, &byte, 1);
                (void)ignored;
                if (worker.joinable()) {
                    worker.join();
                }
                ::close(listen_fd);
            }
        } stop{wake.write_fd(), listen_fd, worker};
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        ASSERT_GE(fd, 0);
        rawstor::ostserver::tests::Client client(fd);
        struct ShutdownPeer {
            int fd;
            ~ShutdownPeer() { shutdown(fd, SHUT_RDWR); }
        } shutdown_peer{fd};
        ASSERT_EQ(
            connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)),
            0
        );
        timeval timeout{5, 0};
        ASSERT_EQ(
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)),
            0
        );
        client.send_handshake(RAWSTOR_FEATURES_SUPPORTED);
        RawstorFrameHandshakePayload reply{};
        ASSERT_EQ(
            client.recv_response(&reply, sizeof(reply)).body.res,
            static_cast<int32_t>(sizeof(reply))
        );
        RawstdUUID id;
        ASSERT_EQ(rawstd_uuid7_init(&id), 0);
        client.send_allocate(id, 4096, 1);
        ASSERT_EQ(client.recv_response().body.res, 0);
        client.send_set_object(id);
        ASSERT_EQ(client.recv_response().body.res, 0);
        const std::string data = "written before shutdown";
        client.send_write(0, data.data(), data.size(), false);
        ASSERT_EQ(
            client.recv_response().body.res, static_cast<int32_t>(data.size())
        );
        if (partial_request) {
            RawstorFrameSetObject frame{};
            frame.head.magic = RAWSTOR_MAGIC;
            frame.head.cmd = RAWSTOR_CMD_SET_OBJECT;
            const size_t bytes = sizeof(frame.head) + 1;
            ASSERT_EQ(send(fd, &frame, bytes, 0), static_cast<ssize_t>(bytes));
        }
        char byte = 0;
        ASSERT_EQ(::write(wake.write_fd(), &byte, 1), 1);
        auto status = done.wait_for(std::chrono::seconds(5));
        EXPECT_EQ(status, std::future_status::ready);
        if (status != std::future_status::ready) {
            shutdown(fd, SHUT_RDWR);
        }
        worker.join();
        EXPECT_NO_THROW(done.get());
        rawstor::ostserver::tests::Queue queue;
        EXPECT_EQ(
            stored_state(queue, dir.uri(), id), RAWSTOR_OBJECT_SYNC_STATE_LOST
        );
    }
}

namespace {

// Allocates and opens a fresh single-copy object on `client`.
void open_fresh_object(
    RawIOQueue* queue, rawstor::ostserver::tests::Client& client,
    const RawstdUUID& id
) {
    client.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, 0);
    client.send_set_object(id);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, 0);
}

void expect_response(
    RawIOQueue* queue, rawstor::ostserver::tests::Client& client,
    RawstorCommandType cmd, int32_t res
) {
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    RawstorFrameResponse response = client.recv_response();
    EXPECT_EQ(response.head.cmd, cmd);
    EXPECT_EQ(response.body.res, res);
}

} // namespace

// The write barrier of a consistent version: while a member is frozen, its
// writes wait (they neither fail nor get lost) and go through on THAW.
TEST(OstClientTest, freeze_holds_writes_until_thaw) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUID token;
    ASSERT_EQ(rawstd_uuid7_init(&token), 0);
    open_fresh_object(queue, client, id);

    client.send_freeze_thaw(RAWSTOR_CMD_FREEZE, id, 0, token, 60000);
    expect_response(queue, client, RAWSTOR_CMD_FREEZE, 0);

    std::string payload = "ping";
    client.send_write(0, payload.data(), payload.size(), false);
    EXPECT_FALSE(pump_until(
        queue,
        [&] {
            return client.bytes_available() >= sizeof(RawstorFrameResponse);
        },
        200
    )) << "a write was answered while its member was frozen";

    // Reads are not held.
    client.send_read(0, 4);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse) + 4;
    }));
    char buf[4];
    RawstorFrameResponse read = client.recv_response(buf, sizeof(buf));
    EXPECT_EQ(read.head.cmd, RAWSTOR_CMD_READ);

    client.send_freeze_thaw(RAWSTOR_CMD_THAW, id, 0, token);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= 2 * sizeof(RawstorFrameResponse);
    }));
    bool thawed = false;
    bool written = false;
    for (int i = 0; i < 2; ++i) {
        RawstorFrameResponse response = client.recv_response();
        if (response.head.cmd == RAWSTOR_CMD_THAW) {
            EXPECT_EQ(response.body.res, 0);
            thawed = true;
        } else if (response.head.cmd == RAWSTOR_CMD_WRITE) {
            EXPECT_EQ(response.body.res, static_cast<int32_t>(payload.size()));
            written = true;
        }
    }
    EXPECT_TRUE(thawed);
    EXPECT_TRUE(written);

    // A barrier that is not held cannot be thawed: the caller learns that
    // the version it took was not a consistent point.
    client.send_freeze_thaw(RAWSTOR_CMD_THAW, id, 0, token);
    expect_response(queue, client, RAWSTOR_CMD_THAW, -ESTALE);
}

// A holder that never thaws does not wedge the writers: the lease ends it.
TEST(OstClientTest, freeze_lease_expiry_releases_writes) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUID token;
    ASSERT_EQ(rawstd_uuid7_init(&token), 0);
    open_fresh_object(queue, client, id);

    client.send_freeze_thaw(RAWSTOR_CMD_FREEZE, id, 0, token, 200);
    expect_response(queue, client, RAWSTOR_CMD_FREEZE, 0);

    std::string payload = "ping";
    client.send_write(0, payload.data(), payload.size(), false);
    expect_response(
        queue, client, RAWSTOR_CMD_WRITE, static_cast<int32_t>(payload.size())
    );

    client.send_freeze_thaw(RAWSTOR_CMD_THAW, id, 0, token);
    expect_response(queue, client, RAWSTOR_CMD_THAW, -ESTALE);
}

// A FREEZE needs a holder to name.
TEST(OstClientTest, freeze_without_a_token_is_invalid) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    client.send_freeze_thaw(RAWSTOR_CMD_FREEZE, id, 0, RawstdUUID{});
    expect_response(queue, client, RAWSTOR_CMD_FREEZE, -EINVAL);
}

namespace {

RawstdUUID make_account() {
    RawstdUUID id;
    EXPECT_EQ(rawstd_uuid7_init(&id), 0);
    return id;
}

// One LIST page of `client`'s account: its rows, without the cursor.
std::vector<RawstorFrameListEntry>
list_rows(RawIOQueue* queue, rawstor::ostserver::tests::Client& client) {
    client.send_list(RawstdUUID{}, 0);
    EXPECT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    // The response head first, so the row count is known.
    RawstorFrameResponse head = client.recv_response();
    EXPECT_GE(head.body.res, 0);
    size_t count =
        static_cast<size_t>(head.body.res) / sizeof(RawstorFrameListEntry);
    std::vector<RawstorFrameListEntry> rows(count);
    if (count != 0) {
        EXPECT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >=
                   count * sizeof(RawstorFrameListEntry);
        }));
        client.recv_payload(rows.data(), count * sizeof(RawstorFrameListEntry));
    }
    // The last row is the resume cursor.
    if (!rows.empty()) {
        rows.pop_back();
    }
    return rows;
}

// One LIST page of `client`'s account: the ids it names, without the cursor.
std::vector<RawstdUUID>
list_ids(RawIOQueue* queue, rawstor::ostserver::tests::Client& client) {
    std::vector<RawstdUUID> ids;
    for (const RawstorFrameListEntry& row : list_rows(queue, client)) {
        RawstdUUID id;
        std::memcpy(id.bytes, row.id, sizeof(id.bytes));
        ids.push_back(id);
    }
    return ids;
}

} // namespace

TEST(OstClientTest, list_with_an_unknown_scope_is_refused) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    client.send_list(RawstdUUID{}, 0, {}, RAWSTOR_LIST_SCOPE_ACCOUNT + 1);
    expect_response(queue, client, RAWSTOR_CMD_LIST, -EINVAL);
}

// An object records the account that owns it when it is created, and META
// reports it.
TEST(OstClientTest, an_object_records_its_owner) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID owned;
    ASSERT_EQ(rawstd_uuid7_init(&owned), 0);
    RawstdUUID unowned;
    ASSERT_EQ(rawstd_uuid7_init(&unowned), 0);
    RawstdUUID acme = make_account();

    client.set_account(acme);
    client.send_allocate(owned, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);
    // Without an account named, the default account owns it.
    client.set_account(RawstdUUID{});
    client.send_allocate(unowned, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);

    for (const auto& [id, owner] :
         {std::pair{owned, acme}, std::pair{unowned, client.default_owner()}}) {
        client.send_meta(id, 0);
        ASSERT_TRUE(pump_until(queue, [&] {
            return client.bytes_available() >=
                   sizeof(RawstorFrameResponse) +
                       sizeof(RawstorFrameMetaPayload);
        }));
        RawstorFrameMetaPayload meta;
        RawstorFrameResponse response =
            client.recv_response(&meta, sizeof(meta));
        ASSERT_EQ(response.body.res, static_cast<int32_t>(sizeof(meta)));
        EXPECT_EQ(
            std::memcmp(meta.account_id, owner.bytes, sizeof(meta.account_id)),
            0
        );
    }
}

// The nil UUID is an account like any other: ALLOCATE records it as the owner,
// META reports it, and a LIST of that scope names the object.
TEST(OstClientTest, an_object_is_owned_by_the_nil_account) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    client.send_allocate_for(RawstdUUID{}, id, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);

    client.send_meta(id, 0);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) + sizeof(RawstorFrameMetaPayload);
    }));
    RawstorFrameMetaPayload meta;
    RawstorFrameResponse response = client.recv_response(&meta, sizeof(meta));
    ASSERT_EQ(response.body.res, static_cast<int32_t>(sizeof(meta)));
    const uint8_t zero[16] = {};
    EXPECT_EQ(std::memcmp(meta.account_id, zero, sizeof(zero)), 0);

    // The scope names the nil account: the object and the cursor row.
    client.send_list(RawstdUUID{}, 0, {}, RAWSTOR_LIST_SCOPE_ACCOUNT);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    response = client.recv_response();
    EXPECT_EQ(
        response.body.res,
        static_cast<int32_t>(2 * sizeof(RawstorFrameListEntry))
    );
}

// LIST names the objects an account owns; without an account it names them all.
TEST(OstClientTest, list_shows_the_objects_a_account_owns) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID acme = make_account();
    RawstdUUID other = make_account();
    RawstdUUID in_acme;
    RawstdUUID in_other;
    RawstdUUID in_none;
    ASSERT_EQ(rawstd_uuid7_init(&in_acme), 0);
    ASSERT_EQ(rawstd_uuid7_init(&in_other), 0);
    ASSERT_EQ(rawstd_uuid7_init(&in_none), 0);

    client.set_account(acme);
    client.send_allocate(in_acme, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);
    client.set_account(other);
    client.send_allocate(in_other, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);
    client.set_account(RawstdUUID{});
    client.send_allocate(in_none, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);

    auto only = [&](const RawstdUUID& account, const RawstdUUID& expected) {
        client.set_account(account);
        std::vector<RawstdUUID> ids = list_ids(queue, client);
        ASSERT_EQ(ids.size(), 1u);
        EXPECT_EQ(rawstd_uuid_cmp(&ids[0], &expected), 0);
    };
    only(acme, in_acme);
    only(other, in_other);

    // An administrator names no account and sees every object.
    client.set_account(RawstdUUID{});
    EXPECT_EQ(list_ids(queue, client).size(), 3u);

    // Every row names the owner of its object, whoever asked.
    for (const RawstorFrameListEntry& row : list_rows(queue, client)) {
        RawstdUUID id;
        std::memcpy(id.bytes, row.id, sizeof(id.bytes));
        const RawstdUUID& owner = rawstd_uuid_cmp(&id, &in_acme) == 0 ? acme
                                  : rawstd_uuid_cmp(&id, &in_other) == 0
                                      ? other
                                      : client.default_owner();
        EXPECT_EQ(
            std::memcmp(row.account_id, owner.bytes, sizeof(row.account_id)), 0
        );
    }

    // An account that owns nothing sees nothing.
    client.set_account(make_account());
    EXPECT_TRUE(list_ids(queue, client).empty());
}

// An object id is unique on its own: a second account cannot create it again.
TEST(OstClientTest, an_object_id_is_unique_across_accounts) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    client.set_account(make_account());
    client.send_allocate(id, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);
    client.set_account(make_account());
    client.send_allocate(id, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, -EEXIST);
}

// The topology is the MDS's: an OST has none.
TEST(OstClientTest, an_ost_has_no_topology) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    client.send_list_locations();
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, -ENOSYS);
}

// HANDSHAKE answers with the subset of the offered features the server
// knows; none is defined yet, so whatever is offered, none is accepted.
TEST(OstClientTest, handshake_accepts_no_unknown_feature) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue, false);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    client.send_handshake(~UINT64_C(0));
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >=
               sizeof(RawstorFrameResponse) +
                   sizeof(RawstorFrameHandshakePayload);
    }));
    RawstorFrameHandshakePayload reply{.features = ~UINT64_C(0)};
    RawstorFrameResponse response = client.recv_response(&reply, sizeof(reply));
    EXPECT_EQ(response.head.cmd, RAWSTOR_CMD_HANDSHAKE);
    EXPECT_EQ(response.body.res, static_cast<int32_t>(sizeof(reply)));
    EXPECT_EQ(reply.features, RAWSTOR_FEATURES_SUPPORTED);

    // The connection is served from now on.
    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    client.send_allocate(id, 4096, 1);
    expect_response(queue, client, RAWSTOR_CMD_ALLOCATE, 0);
}

// Nothing is served before the handshake: the request is refused with
// -EPROTO and the connection ends.
TEST(OstClientTest, a_request_before_the_handshake_is_refused) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue, false);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    client.send_allocate(id, 4096, 1);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, -EPROTO);
}

// A second handshake on a connection is refused the same way.
TEST(OstClientTest, a_second_handshake_is_refused) {
    rawstor::ostserver::tests::TmpDir dir;
    int listen_fd = rawstor::ostserver::Server::bind_listen("127.0.0.1", 0);
    rawstor::ostserver::Server server(256, listen_fd, dir.uri().c_str());

    rawstor::ostserver::tests::Queue queue;
    auto [raw_client, client_fd] = connect_client(server, queue);
    ClientCleanup server_client(std::move(raw_client), queue);
    rawstor::ostserver::tests::Client client(client_fd);

    client.send_handshake(0);
    ASSERT_TRUE(pump_until(queue, [&] {
        return client.bytes_available() >= sizeof(RawstorFrameResponse);
    }));
    EXPECT_EQ(client.recv_response().body.res, -EPROTO);
}
