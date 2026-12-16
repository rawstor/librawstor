#include "rawio_sync.hpp"
#include "register.hpp"
#include "server.hpp"
#include "session.hpp"
#include "tmp_dir.hpp"

#include <ost/server.hpp>

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include "object.hpp"
#include "target.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <exception>
#include <fstream>
#include <future>
#include <memory>
#include <string>
#include <thread>

#include <unistd.h>

namespace {

template <class T>
T run(rawio::Queue& queue, rawstd::Task<T> task) {
    while (!task.done()) {
        queue.wait();
    }
    return task.get();
}

void run(rawio::Queue& queue, rawstd::Task<void> task) {
    while (!task.done()) {
        queue.wait();
    }
    task.get();
}

// A real rawstor-ost on its own thread, serving a given directory.
class OstServer {
private:
    int _listen_fd;
    int _wake_write_fd;
    std::thread _thread;

public:
    OstServer(unsigned int port, const std::string& location) :
        _listen_fd(rawstor::ostserver::Server::bind_listen("127.0.0.1", port)),
        _wake_write_fd(-1) {
        rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
        _wake_write_fd = wake.release_write();
        int wake_read_fd = wake.release_read();
        auto ready = std::make_shared<std::promise<void>>();
        std::future<void> ready_future = ready->get_future();
        _thread =
            std::thread([fd = _listen_fd, location, wake_read_fd, ready]() {
                try {
                    rawstor::ostserver::Server s(
                        64, fd, location.c_str(), wake_read_fd
                    );
                    ready->set_value();
                    s.loop();
                } catch (...) {
                    try {
                        ready->set_exception(std::current_exception());
                    } catch (const std::future_error&) {
                    }
                }
            });
        ready_future.get();
    }
    OstServer(const OstServer&) = delete;
    OstServer& operator=(const OstServer&) = delete;
    ~OstServer() {
        char byte = 0;
        ssize_t ignored = write(_wake_write_fd, &byte, 1);
        (void)ignored;
        _thread.join();
        close(_wake_write_fd);
        close(_listen_fd);
    }
};

void pause(rawio::Queue& queue) {
    run(queue, [](rawio::Queue& q) -> rawstd::Task<void> {
        co_await q.timeout(100000u);
    }(queue));
}

// Runs `op` until it succeeds, for at most 10 seconds; returns the last error.
template <class Op>
int eventually(rawio::Queue& queue, Op op) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (;;) {
        try {
            run(queue, op());
            return 0;
        } catch (const std::system_error& e) {
            if (std::chrono::steady_clock::now() > deadline) {
                return e.code().value();
            }
        }
        pause(queue);
    }
}

// Whether the data of the copy in `dir` comes to hold `expected` at `offset`
// while the queue runs, within 10 seconds.
bool catches_up(
    rawio::Queue& queue, const rawstor::tests::TmpDir& dir,
    const std::string& uuid, size_t offset, const std::string& expected
) {
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (std::chrono::steady_clock::now() < deadline) {
        std::ifstream f(dir.path() / uuid / "0" / "data", std::ios::binary);
        std::string data(expected.size(), '\0');
        f.seekg(offset);
        f.read(data.data(), data.size());
        if (data == expected) {
            return true;
        }
        pause(queue);
    }
    return false;
}

/*
 * The first member is a copy that stays; the other two are scripted OSTs
 * that fail, then come back as real ones. With `in_turn` one of them fails
 * first, and the other refuses to record its exclusion: the surviving copy
 * alone accepts it and moves to an epoch the client never does. Otherwise
 * both fail the same write, and no exclusion is attempted.
 */
void recovers(bool in_turn) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000915";
    auto file_uri = [&](size_t i) {
        return rawstd::URI(rawstd::URI(dirs[i].uri()), uuid);
    };

    rawstor::Target files({file_uri(0), file_uri(1), file_uri(2)});
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    run(*queue, files.create(*queue, spec));

    RawstorObjectMeta initial =
        run(*queue, rawstor::Target({file_uri(1)}).meta(*queue)).front();
    RawstorFrameMetaPayload meta{};
    ASSERT_EQ(rawstor_frame_meta_encode(&meta, &initial), 0);

    auto server1 = std::make_unique<rawstor::tests::Server>(8915, 256);
    auto server2 = std::make_unique<rawstor::tests::Server>(8916, 256);
    auto handshake = [&](rawstor::tests::Session& s) {
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, meta);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 5, 0, meta);
    };
    auto fails_second_write = [&](rawstor::tests::Server& server) {
        {
            rawstor::tests::Session s(server);
            handshake(s);
            s.cmd_write(RAWSTOR_MAGIC, 7, 4);
            s.cmd_write_request(4);
            s.cmd_write_response(RAWSTOR_MAGIC, 8, -EIO);
        }
        // Repeated on replacement sessions for the whole retry budget.
        for (int attempt = 2; attempt <= 3; ++attempt) {
            rawstor::tests::Session s(server);
            s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 1, 0, meta);
            s.cmd_write_request(4);
            s.cmd_write_response(RAWSTOR_MAGIC, 2, -EIO);
        }
    };
    fails_second_write(*server1);
    if (in_turn) {
        rawstor::tests::Session s(*server2);
        handshake(s);
        s.cmd_write(RAWSTOR_MAGIC, 7, 4);
        s.cmd_write(RAWSTOR_MAGIC, 8, 4);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 9, -ENOSPC, meta);
    } else {
        fails_second_write(*server2);
    }

    rawstor::Target target(
        {file_uri(0), rawstd::URI("ost://127.0.0.1:8915/" + uuid),
         rawstd::URI("ost://127.0.0.1:8916/" + uuid)}
    );
    auto object = run(*queue, target.open(*queue, 0));

    std::string ping = "ping";
    run(*queue, object->pwrite(ping.data(), ping.size(), 0, false));
    EXPECT_THROW(
        run(*queue, object->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );

    server1.reset();
    server2.reset();
    OstServer ost1(8915, dirs[1].uri());
    OstServer ost2(8916, dirs[2].uri());

    std::string data(4, '\0');
    EXPECT_EQ(
        eventually(
            *queue, [&] { return object->pread(data.data(), data.size(), 0); }
        ),
        0
    );
    EXPECT_EQ(data, "ping");

    std::string pong = "pong";
    EXPECT_EQ(
        eventually(
            *queue,
            [&] { return object->pwrite(pong.data(), pong.size(), 16, false); }
        ),
        0
    );

    for (size_t i = 1; i < 3; ++i) {
        EXPECT_TRUE(catches_up(*queue, dirs[i], uuid, 16, pong)) << i;
    }

    run(*queue, object->close());
}

TEST(QuorumRecoveryTest, an_open_object_recovers_after_an_undecided_exclusion) {
    recovers(true);
}

TEST(QuorumRecoveryTest, an_open_object_recovers_after_a_lost_quorum) {
    recovers(false);
}

} // namespace
