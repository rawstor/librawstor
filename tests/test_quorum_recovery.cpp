#include "ports.hpp"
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

#include <algorithm>
#include <chrono>
#include <exception>
#include <fstream>
#include <future>
#include <memory>
#include <string>
#include <thread>
#include <vector>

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
    rawstd::Pipe _wake;
    int _listen_fd;
    std::thread _thread;

public:
    OstServer(unsigned int port, const std::string& location) :
        _wake(rawstd::Pipe::Mode::NonBlocking),
        _listen_fd(
            rawstor::ostserver::Server::bind_listen(
                "127.0.0.1", rawstor::tests::port(port)
            )
        ) {
        int wake_read_fd = _wake.read_fd();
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
        try {
            ready_future.get();
        } catch (...) {
            _thread.join();
            close(_listen_fd);
            throw;
        }
    }
    OstServer(const OstServer&) = delete;
    OstServer& operator=(const OstServer&) = delete;
    ~OstServer() {
        char byte = 0;
        ssize_t ignored = write(_wake.write_fd(), &byte, 1);
        (void)ignored;
        _thread.join();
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

enum class Failure {
    // The second member fails a write, then the third refuses to record its
    // exclusion: the surviving copy alone accepts it and moves to an epoch
    // the client never does.
    Undecided,
    // Both scripted members fail the same write: no exclusion is attempted.
    Minority,
    // Every member fails the same write: nothing is left to copy from.
    EveryWrite,
    // Every member refuses the first write's dirty barrier.
    EveryBarrier,
};

/*
 * The members are scripted OSTs that fail, then come back as real ones; in
 * the first two cases the first member is a copy that stays.
 */
void recovers(Failure failure) {
    const bool all =
        failure == Failure::EveryWrite || failure == Failure::EveryBarrier;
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
    // The scripted members keep no data: every copy holds it beforehand.
    std::string ping = "ping";
    {
        auto seeded = run(*queue, files.open(*queue, 0));
        run(*queue, seeded->pwrite(ping.data(), ping.size(), 0, false));
        run(*queue, seeded->close());
    }

    RawstorObjectMeta initial =
        run(*queue, rawstor::Target({file_uri(1)}).meta(*queue)).front();
    RawstorFrameMetaPayload meta{};
    ASSERT_EQ(rawstor_frame_meta_encode(&meta, &initial), 0);

    std::unique_ptr<rawstor::tests::Server> server0;
    if (all) {
        server0 = std::make_unique<rawstor::tests::Server>(8914, 256);
    }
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
    switch (failure) {
    case Failure::Undecided: {
        fails_second_write(*server1);
        rawstor::tests::Session s(*server2);
        handshake(s);
        s.cmd_write(RAWSTOR_MAGIC, 7, 4);
        s.cmd_write(RAWSTOR_MAGIC, 8, 4);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 9, -ENOSPC, meta);
        break;
    }
    case Failure::Minority:
    case Failure::EveryWrite:
        if (server0) {
            fails_second_write(*server0);
        }
        fails_second_write(*server1);
        fails_second_write(*server2);
        break;
    case Failure::EveryBarrier:
        for (auto* server : {server0.get(), server1.get(), server2.get()}) {
            rawstor::tests::Session s(*server);
            s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
            s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
            s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, -ENOSPC, meta);
        }
        break;
    }

    rawstor::Target target(
        {all ? rawstd::URI((rawstor::tests::loc("ost", 8914) + "/") + uuid)
             : file_uri(0),
         rawstd::URI((rawstor::tests::loc("ost", 8915) + "/") + uuid),
         rawstd::URI((rawstor::tests::loc("ost", 8916) + "/") + uuid)}
    );
    auto object = run(*queue, target.open(*queue, 0));

    if (failure != Failure::EveryBarrier) {
        run(*queue, object->pwrite(ping.data(), ping.size(), 0, false));
    }
    EXPECT_THROW(
        run(*queue, object->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );

    server0.reset();
    server1.reset();
    server2.reset();
    std::unique_ptr<OstServer> ost0;
    if (all) {
        ost0 = std::make_unique<OstServer>(8914, dirs[0].uri());
    }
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

    for (size_t i = 0; i < 3; ++i) {
        EXPECT_TRUE(catches_up(*queue, dirs[i], uuid, 16, pong)) << i;
    }

    run(*queue, object->close());
}

TEST(QuorumRecoveryTest, an_open_object_recovers_after_an_undecided_exclusion) {
    recovers(Failure::Undecided);
}

TEST(QuorumRecoveryTest, an_open_object_recovers_after_a_lost_quorum) {
    recovers(Failure::Minority);
}

TEST(QuorumRecoveryTest, an_open_object_recovers_after_every_member_failed) {
    recovers(Failure::EveryWrite);
}

TEST(QuorumRecoveryTest, an_open_object_recovers_after_a_failed_dirty_barrier) {
    recovers(Failure::EveryBarrier);
}

// Every virtqueue of a multiqueue device opens the object on its own: one of
// the opens recovers the chunk, and all of them serve it again.
TEST(QuorumRecoveryTest, every_open_of_an_object_recovers) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000916";
    std::unique_ptr<OstServer> servers[3];
    auto start = [&](size_t i) {
        servers[i] = std::make_unique<OstServer>(8914 + i, dirs[i].uri());
    };
    std::vector<rawstd::URI> uris;
    for (size_t i = 0; i < 3; ++i) {
        start(i);
        uris.emplace_back(rawstor::tests::loc("ost", 8914 + i) + "/" + uuid);
    }

    rawstor::Target target(uris);
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    run(*queue, target.create(*queue, spec));
    auto first = run(*queue, target.open(*queue, 0));
    auto second = run(*queue, target.open(*queue, 0));

    std::string ping = "ping";
    run(*queue, first->pwrite(ping.data(), ping.size(), 0, false));
    run(*queue, second->pwrite(ping.data(), ping.size(), 4, false));

    servers[1].reset();
    servers[2].reset();
    EXPECT_THROW(
        run(*queue, first->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );
    start(1);
    start(2);

    size_t offset = 16;
    for (auto* object : {second.get(), first.get()}) {
        std::string data(4, '\0');
        EXPECT_EQ(
            eventually(
                *queue,
                [&] { return object->pread(data.data(), data.size(), 0); }
            ),
            0
        );
        EXPECT_EQ(data, "ping");
        EXPECT_EQ(
            eventually(
                *queue,
                [&] {
                    return object->pwrite(
                        ping.data(), ping.size(), offset, false
                    );
                }
            ),
            0
        );
        offset += 4;
    }
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_TRUE(catches_up(*queue, dirs[i], uuid, 16, "pingping")) << i;
    }

    run(*queue, first->close());
    run(*queue, second->close());
}

// An open made during the outage has no connection to the members that are
// away: it connects to them once they are back in the set.
TEST(QuorumRecoveryTest, an_open_made_during_the_outage_recovers) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000920";
    std::unique_ptr<OstServer> servers[3];
    auto start = [&](size_t i) {
        servers[i] = std::make_unique<OstServer>(8914 + i, dirs[i].uri());
    };
    std::vector<rawstd::URI> uris;
    for (size_t i = 0; i < 3; ++i) {
        start(i);
        uris.emplace_back(rawstor::tests::loc("ost", 8914 + i) + "/" + uuid);
    }

    rawstor::Target target(uris);
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    run(*queue, target.create(*queue, spec));
    auto first = run(*queue, target.open(*queue, 0));

    std::string ping = "ping";
    run(*queue, first->pwrite(ping.data(), ping.size(), 0, false));

    servers[1].reset();
    servers[2].reset();
    EXPECT_THROW(
        run(*queue, first->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );
    auto second = run(*queue, target.open(*queue, 0));
    start(1);
    start(2);

    EXPECT_EQ(
        eventually(
            *queue,
            [&] { return first->pwrite(ping.data(), ping.size(), 12, false); }
        ),
        0
    );
    EXPECT_NO_THROW(
        run(*queue, second->pwrite(ping.data(), ping.size(), 16, false))
    );
    for (size_t i = 0; i < 3; ++i) {
        EXPECT_TRUE(catches_up(*queue, dirs[i], uuid, 16, ping)) << i;
    }

    run(*queue, first->close());
    run(*queue, second->close());
}

// The write that lost the quorum reached the surviving copy only: the copies
// are made equal once the others return.
TEST(QuorumRecoveryTest, the_copies_are_made_equal_after_a_recovery) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000917";
    std::unique_ptr<OstServer> servers[3];
    auto start = [&](size_t i) {
        servers[i] = std::make_unique<OstServer>(8914 + i, dirs[i].uri());
    };
    std::vector<rawstd::URI> uris;
    for (size_t i = 0; i < 3; ++i) {
        start(i);
        uris.emplace_back(rawstor::tests::loc("ost", 8914 + i) + "/" + uuid);
    }

    rawstor::Target target(uris);
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    run(*queue, target.create(*queue, spec));
    auto object = run(*queue, target.open(*queue, 0));

    std::string ping = "ping";
    run(*queue, object->pwrite(ping.data(), ping.size(), 0, false));
    servers[1].reset();
    servers[2].reset();
    EXPECT_THROW(
        run(*queue, object->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );
    start(1);
    start(2);

    for (size_t i = 0; i < 3; ++i) {
        EXPECT_TRUE(catches_up(*queue, dirs[i], uuid, 8, ping)) << i;
    }

    run(*queue, object->close());
}

TEST(QuorumRecoveryTest, a_new_writer_waits_for_the_copy_restoring_its_quorum) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000921";
    std::vector<rawstd::URI> uris;
    for (const auto& dir : dirs) {
        uris.emplace_back(rawstd::URI(dir.uri()), uuid);
    }
    rawstor::Target target(uris);
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    run(*queue, target.create(*queue, spec));
    {
        auto seeded = run(*queue, target.open(*queue, 0));
        run(*queue, seeded->pwrite("before", 6, 0, true));
        run(*queue, seeded->close());
    }
    const auto metas = run(*queue, target.meta(*queue));
    rawstor::tests::Configuration current(metas[0].config);
    ++current.config.epoch;
    std::move_backward(
        std::begin(current.config.sync_history),
        std::end(current.config.sync_history) - 1,
        std::end(current.config.sync_history)
    );
    current.config.sync_history[0] = 1234567;
    current.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_EXCLUDED,
        RAWSTOR_OBJECT_MEMBER_EXCLUDED
    };
    run(*queue, rawstor::tests::force_config(*queue, target, 0, current));
    run(*queue, rawstor::tests::force_config(*queue, target, 1, current));

    auto writer = run(*queue, target.open(*queue, 0));
    EXPECT_NO_THROW(run(*queue, writer->pwrite("after!", 6, 0, true)));
    for (const auto& dir : dirs) {
        EXPECT_TRUE(catches_up(*queue, dir, uuid, 0, "after!"));
    }
    EXPECT_NO_THROW(run(*queue, writer->close()));
}

// A copy the open recreated and resynced holds the data like any other: with
// one more copy it makes the quorum again.
TEST(QuorumRecoveryTest, a_recreated_copy_counts_once_resynced) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000918";
    std::unique_ptr<OstServer> servers[3];
    auto start = [&](size_t i) {
        servers[i] = std::make_unique<OstServer>(8914 + i, dirs[i].uri());
    };
    std::vector<rawstd::URI> uris;
    for (size_t i = 0; i < 3; ++i) {
        start(i);
        uris.emplace_back(rawstor::tests::loc("ost", 8914 + i) + "/" + uuid);
    }

    rawstor::Target target(uris);
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    run(*queue, target.create(*queue, spec));
    std::string ping = "ping";
    {
        auto seeded = run(*queue, target.open(*queue, 0));
        run(*queue, seeded->pwrite(ping.data(), ping.size(), 0, false));
        run(*queue, seeded->close());
    }
    std::filesystem::remove_all(dirs[2].path() / uuid);

    auto object = run(*queue, target.open(*queue, 0));
    run(*queue, object->pwrite(ping.data(), ping.size(), 4, false));
    ASSERT_TRUE(catches_up(*queue, dirs[2], uuid, 0, "pingping"));
    // The resync is committed once a write goes to all three.
    for (int i = 0; i < 10; ++i) {
        pause(*queue);
    }

    servers[1].reset();
    servers[2].reset();
    EXPECT_THROW(
        run(*queue, object->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );
    start(2);

    EXPECT_EQ(
        eventually(
            *queue,
            [&] { return object->pwrite(ping.data(), ping.size(), 12, false); }
        ),
        0
    );

    run(*queue, object->close());
}

// A set with no sync id yet tells a recreated copy from one holding data by
// nothing in its records.
TEST(QuorumRecoveryTest, a_set_with_no_sync_id_is_not_recovered) {
    auto queue = rawio::Queue::create(64);
    rawstor::tests::TmpDir dirs[3];
    const std::string uuid = "00000000-0000-7000-8000-000000000919";
    std::unique_ptr<OstServer> servers[3];
    auto start = [&](size_t i) {
        servers[i] = std::make_unique<OstServer>(8914 + i, dirs[i].uri());
    };
    std::vector<rawstd::URI> uris;
    for (size_t i = 0; i < 3; ++i) {
        uris.emplace_back(rawstor::tests::loc("ost", 8914 + i) + "/" + uuid);
    }

    // Copies with no record at all, as a set made before sync ids has them.
    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid_from_string(&id, uuid.c_str()), 0);
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    std::string ping = "ping";
    for (size_t i = 0; i < 3; ++i) {
        auto slot =
            run(*queue,
                rawstor::Slot::create(*queue, rawstd::URI(dirs[i].uri())));
        run(*queue,
            slot->create(id, 0, spec, RAWSTOR_MEMBER_DATA, RawstdUUID{}));
        run(*queue, slot->close());
        std::fstream f(
            dirs[i].path() / uuid / "0" / "data",
            std::ios::binary | std::ios::in | std::ios::out
        );
        f.write(ping.data(), ping.size());
    }
    std::filesystem::remove_all(dirs[0].path() / uuid);

    for (size_t i = 0; i < 3; ++i) {
        start(i);
    }
    rawstor::Target target(uris);
    auto object = run(*queue, target.open(*queue, 0));
    servers[1].reset();
    servers[2].reset();
    EXPECT_THROW(
        run(*queue, object->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );

    // Nothing tells the blank copy from the ones with data: the chunk stays
    // frozen, and they keep it.
    start(1);
    start(2);
    for (int i = 0; i < 20; ++i) {
        pause(*queue);
    }
    EXPECT_THROW(
        run(*queue, object->pwrite(ping.data(), ping.size(), 8, false)),
        std::system_error
    );
    std::string data(4, '\0');
    EXPECT_EQ(
        eventually(
            *queue, [&] { return object->pread(data.data(), data.size(), 0); }
        ),
        0
    );
    EXPECT_EQ(data, ping);
    EXPECT_TRUE(catches_up(*queue, dirs[1], uuid, 0, ping));
    EXPECT_TRUE(catches_up(*queue, dirs[2], uuid, 0, ping));

    run(*queue, object->close());
}

} // namespace
