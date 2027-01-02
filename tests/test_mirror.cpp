#include "chunk.hpp"
#include "opts.h"
#include "ports.hpp"
#include "rawio_sync.hpp"
#include "register.hpp"
#include "revision.hpp"
#include "server.hpp"
#include "session.hpp"
#include "stderr_capture.hpp"

#include <rawstd/gpp.hpp>
#include <rawstd/logging.h>

#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

int callback(size_t result, int error, void* data) {
    std::unique_ptr<std::function<void(size_t, int)>> cb(
        static_cast<std::function<void(size_t, int)>*>(data)
    );
    try {
        (*cb)(result, error);
        return 0;
    } catch (const std::system_error& e) {
        return -e.code().value();
    } catch (const std::exception& e) {
        rawstd_error("Unexpected error: %s\n", e.what());
        return -EINVAL;
    } catch (...) {
        rawstd_error("Unexpected error\n");
        return -EINVAL;
    }
}

class Queue {
private:
    RawIOQueue* _queue;

public:
    Queue(unsigned int size) : _queue(nullptr) {
        int res = rawio_queue_create(size, &_queue);
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    }
    Queue(const Queue&) = delete;
    Queue(Queue&&) = delete;

    ~Queue() { rawio_queue_delete(_queue); }

    Queue& operator=(const Queue&) = delete;
    Queue& operator=(Queue&&) = delete;
    operator RawIOQueue*() noexcept { return _queue; }

    void wait() {
        int res = rawio_wait(_queue);
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    }
};

// Every control-plane operation (create/open/meta/set_sync_state/close) is
// queue-driven now (see ChangeLog.md's rawstor_target_*() migration) --
// these mirror tests/rawio_sync.hpp's own sync_run() usage pattern,
// already established by test_lifecycle.cpp's target_*() helpers.
ssize_t target_create(
    Queue& queue, const std::string& target, const RawstorObjectSpec& spec
) {
    return rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_target_create(queue, target.c_str(), &spec, cb, data);
    });
}

ssize_t target_open(
    Queue& queue, const std::string& target, RawstorObject** object,
    int flags = 0
) {
    return rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_target_open(
            queue, target.c_str(), flags, object, cb, data
        );
    });
}

// rawstor_target_meta() now takes an array (one entry per URI of the
// chunk at `offset`) instead of a single out-parameter -- every call
// site here queries a single-URI, single-chunk target at offset 0, so
// this keeps their own signature (one RawstorObjectMeta* out-parameter)
// by unwrapping that one entry.
ssize_t
target_meta(Queue& queue, const std::string& target, RawstorObjectMeta* meta) {
    ssize_t res = rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_target_meta(queue, target.c_str(), meta, 1, cb, data);
    });
    if (res < 0) {
        return res;
    }
    return meta->state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE ? -ENOTCONN : 0;
}

// Every call site here passes a Members::target(i) -- a single-URI
// target naming exactly one mirror member -- so that member is always
// index 0.
ssize_t target_set_config(
    Queue& queue, const std::string& target,
    rawstor::tests::Configuration sync_state, size_t role_index = 0
) {
    // A ballot above every one the member holds.
    RawstorObjectMeta meta{};
    ssize_t res = rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_target_meta(queue, target.c_str(), &meta, 1, cb, data);
    });
    if (res < 0) {
        return res;
    }
    if (sync_state.roles.empty()) {
        sync_state.roles.resize(1);
        sync_state.roles[0] = meta.config.role;
    } else {
        sync_state.roles[0] = sync_state.roles[role_index];
    }
    sync_state.config.role = sync_state.roles[0];
    RawstorObjectBallot ballot{
        std::max(meta.promised.counter, meta.accepted.counter) + 1, 7
    };
    RawstorObjectBallot next{0, 0};
    res = rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_target_sync_accept(
            queue, target.c_str(), 0, &ballot, &next, &sync_state.config, &meta,
            cb, data
        );
    });
    return res < 0 ? res : (res == 1 ? 0 : -EAGAIN);
}

ssize_t target_remove(Queue& queue, const std::string& target) {
    return rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_target_remove(queue, target.c_str(), cb, data);
    });
}

ssize_t object_close(Queue& queue, RawstorObject* object) {
    return rawstor::tests::sync_run(queue, [&](auto cb, void* data) {
        return rawstor_object_close(object, cb, data);
    });
}

/*
 * File-backed mirror members in per-member temp directories, sharing one UUID.
 */
class Members {
private:
    std::vector<fs::path> _dirs;
    std::string _uuid;

public:
    Members(size_t n, const std::string& uuid) : _uuid(uuid) {
        for (size_t i = 0; i < n; ++i) {
            std::ostringstream oss;
            oss << "test_mirror_arm" << i;
            fs::path dir = fs::temp_directory_path() / oss.str();
            fs::remove_all(dir);
            _dirs.push_back(dir);
        }
    }

    ~Members() {
        for (const fs::path& dir : _dirs) {
            std::error_code ec;
            fs::remove_all(dir, ec);
        }
    }

    std::string target(size_t i) const {
        std::ostringstream oss;
        oss << "file://" << (_dirs[i] / _uuid).string();
        return oss.str();
    }

    std::string target_all() const {
        std::ostringstream oss;
        for (size_t i = 0; i < _dirs.size(); ++i) {
            if (i != 0) {
                oss << ",";
            }
            oss << target(i);
        }
        return oss.str();
    }

    // The whole location gone (e.g. an unmounted disk): the member is
    // unreachable.
    void drop(size_t i) const { fs::remove_all(_dirs[i]); }

    // Only this object's own copy gone, its location still there
    // (docs/mirroring.md, case F10).
    void drop_copy(size_t i) const { fs::remove_all(_dirs[i] / _uuid); }

    // file::Backend keeps one chunk directory per object,
    // <uuid>/<offset>/, holding a "data" file and a "meta" file
    // (see get_target_dir() in src/file_backend.cpp) -- every target
    // here is a plain, non-chunked object, offset 0.
    fs::path dat(size_t i) const { return _dirs[i] / _uuid / "0" / "data"; }
    fs::path meta(size_t i) const { return _dirs[i] / _uuid / "0" / "meta"; }
};

std::string read_file(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    std::ostringstream oss;
    oss << f.rdbuf();
    return oss.str();
}

void object_write(
    Queue& queue, RawstorObject* object, const void* buf, size_t size,
    uint64_t offset, int expected_error
) {
    bool completed = false;
    auto cb = std::make_unique<std::function<void(size_t, int)>>(
        [&completed, size, expected_error](size_t result, int error) {
            EXPECT_EQ(error, expected_error);
            if (!expected_error) {
                EXPECT_EQ(result, size);
            }
            completed = true;
        }
    );
    int res = rawstor_object_pwrite(
        object, buf, size, offset, false, callback, cb.get()
    );
    ASSERT_EQ(res, 0);
    cb.release();

    while (!completed) {
        queue.wait();
    }
}

int object_flush(Queue& queue, RawstorObject* object) {
    struct Flushed {
        bool done = false;
        ssize_t result = 0;
    } flushed;
    int res = rawstor_object_flush(
        object,
        [](ssize_t result, void* data) {
            Flushed& f = *static_cast<Flushed*>(data);
            f.result = result;
            f.done = true;
            return 0;
        },
        &flushed
    );
    if (res < 0) {
        return res;
    }
    while (!flushed.done) {
        queue.wait();
    }
    return static_cast<int>(flushed.result);
}

void object_read(
    Queue& queue, RawstorObject* object, void* buf, size_t size, uint64_t offset
) {
    bool completed = false;
    auto cb = std::make_unique<std::function<void(size_t, int)>>(
        [&completed, size](size_t result, int error) {
            EXPECT_EQ(error, 0);
            EXPECT_EQ(result, size);
            completed = true;
        }
    );
    int res =
        rawstor_object_pread(object, buf, size, offset, callback, cb.get());
    ASSERT_EQ(res, 0);
    cb.release();

    while (!completed) {
        queue.wait();
    }
}

// The single rawstor_object_close() now performs a clean close for a
// mirrored, DIRTY object (flush + durable CLEAN mark) -- see
// Chunk::close()'s own doc comment; there's no separate "_async"
// variant to reach for anymore.
void object_close_clean(Queue& queue, RawstorObject* object) {
    ssize_t res = object_close(queue, object);
    EXPECT_EQ(res, 0);
}

// A single-member write, opened and closed via the same queue-driven
// rawstor_target_*() path as every other control-plane call here -- unlike
// the original commit, there's no synchronous rawstor_object_open() left to
// reach for.
void object_write_single(
    Queue& queue, const std::string& target, const void* buf, size_t size,
    uint64_t offset
) {
    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, target, &member), 0);
    object_write(queue, member, buf, size, offset, 0);
    EXPECT_EQ(object_close(queue, member), 0);
}

/*
 * Drives the queue until the member at `behind` reports the same established
 * sync set as the member at `fresh`. This checks the persisted configuration,
 * not completion of the background resync on the client.
 */
bool wait_member_config_synced(
    Queue& queue, const std::string& fresh, const std::string& behind,
    size_t = 1
) {
    for (int i = 0; i < 3000; ++i) {
        rawio_wait_timeout(queue, 10);

        RawstorObjectMeta a{};
        RawstorObjectMeta b{};
        if (target_meta(queue, fresh, &a) != 0) {
            continue;
        }
        if (target_meta(queue, behind, &b) != 0) {
            continue;
        }
        // Config publication precedes clearing LOST. Wait for both
        // externally visible steps before treating the rejoin as complete.
        if (b.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
            b.config.epoch == a.config.epoch &&
            b.state != RAWSTOR_OBJECT_SYNC_STATE_LOST &&
            a.config.sync_history[0] != 0 &&
            b.config.sync_history[0] == a.config.sync_history[0]) {
            return true;
        }
    }
    return false;
}

TEST(MirrorQuorumTest, open_refused_without_quorum_n2) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a0");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop(1);

    RawstorObject* object = nullptr;
    ssize_t res = target_open(queue, members.target_all(), &object);
    EXPECT_EQ(res, -ENOTCONN);
    EXPECT_EQ(object, nullptr);
}

/*
 * F1/F3 (docs/mirroring.md): every mirror member unreachable at open() --
 * not just below quorum, none at all. docs/mirroring.md's own F3 row
 * claims "-EIO to the caller" for this case ("all mirrors failed"); the
 * code's actual open()-time error is -ENOTCONN, same family as
 * open_refused_without_quorum_n2 above and matching the doc's own summary
 * line ("open without quorum fails with -ENOTCONN") rather than F3's row.
 * -EIO is what an already-open object's next write gets instead, once
 * every member has gone stale with none left to record DIRTY on (see
 * MirrorOstTest.all_mirrors_stale_write_reports_eio).
 */
TEST(MirrorQuorumTest, all_mirrors_down_at_open_refused) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000a9");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop(0);
    members.drop(1);
    members.drop(2);

    RawstorObject* object = nullptr;
    ssize_t res = target_open(queue, members.target_all(), &object);
    EXPECT_EQ(res, -ENOTCONN);
    EXPECT_EQ(object, nullptr);
}

// RAWSTOR_READONLY alone needs the same quorum as a writable open, and
// RAWSTOR_FORCE without it never lifts the requirement for a writable one.
TEST(MirrorQuorumTest, readonly_or_force_alone_needs_quorum_n2) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000b1");

    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop(1);

    for (int flags : {RAWSTOR_READONLY, RAWSTOR_FORCE}) {
        RawstorObject* object = nullptr;
        EXPECT_EQ(
            target_open(queue, members.target_all(), &object, flags), -ENOTCONN
        );
        EXPECT_EQ(object, nullptr);
    }
}

// RAWSTOR_FORCE | RAWSTOR_READONLY drops the quorum requirement: one
// reachable member of two is enough to read from, but nothing may write.
TEST(MirrorQuorumTest, force_readonly_open_without_quorum_n2) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000b0");

    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    std::string ping = "ping";
    object_write(queue, writer, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, writer);

    members.drop(1);

    RawstorObject* object = nullptr;
    ASSERT_EQ(
        target_open(
            queue, members.target_all(), &object,
            RAWSTOR_FORCE | RAWSTOR_READONLY
        ),
        0
    );

    std::string data(4, '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");

    object_write(queue, object, ping.data(), ping.size(), 0, EROFS);

    EXPECT_EQ(object_close(queue, object), 0);
}

TEST(MirrorQuorumTest, degraded_open_with_quorum_n3) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000a1");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObjectMeta initial{};
    ASSERT_EQ(target_meta(queue, members.target(0), &initial), 0);

    members.drop(2);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, object);

    /* The survivors got a fresh sync set; both are CLEAN and identical. */
    RawstorObjectMeta a{};
    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_EQ(a.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(b.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_NE(a.config.sync_history[0], 0u);
    EXPECT_EQ(a.config.sync_history[0], b.config.sync_history[0]);
    EXPECT_NE(a.config.sync_history[0], initial.config.sync_history[0]);
    EXPECT_EQ(a.config.epoch, initial.config.epoch + 1);
    EXPECT_EQ(b.config.epoch, initial.config.epoch + 1);

    /* Both survivors carry the data. */
    for (size_t i = 0; i < 2; ++i) {
        RawstorObject* member = nullptr;
        ASSERT_EQ(target_open(queue, members.target(i), &member), 0);
        std::string data(4, '\0');
        object_read(queue, member, data.data(), data.size(), 0);
        EXPECT_EQ(data, "ping");
        EXPECT_EQ(object_close(queue, member), 0);
    }
}

TEST(MirrorQuorumTest, stale_arm_resynced) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a2");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    /* Member 0 is one sync set ahead of member 1. */
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    /* Distinct content on the fresh member only. */
    std::string ping = "ping";
    object_write_single(queue, members.target(0), ping.data(), ping.size(), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    /* The stale member is resynced online while the object is open. */
    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );

    object_close_clean(queue, object);

    RawstorObjectMeta a{};
    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_EQ(a.config.sync_history[0], b.config.sync_history[0]);
    EXPECT_EQ(a.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);

    /* The rejoined member carries the fresh member's data now. */
    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

namespace {
// Both members of a two-way mirror under one settled membership whose voters
// are the two of them; member 0 is one sync set ahead of member 1.
void set_managed_members(
    Queue& queue, const Members& members, const RawstorObjectVoterSet& source,
    RawstorObjectMembershipPhase phase = RAWSTOR_OBJECT_PHASE_SETTLED,
    const RawstorObjectVoterSet& target = {}
) {
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 3;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    memcpy(fresh.config.revision, source.revision, sizeof(source.revision));
    fresh.config.phase = phase;
    fresh.config.source = source;
    fresh.config.target = target;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);

    rawstor::tests::Configuration stale = fresh;
    stale.config.epoch = 2;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    stale.config.sync_history[1] = 0;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);
}
} // namespace

// The decisions of a rejoin are health changes: they move the epoch and the
// sync set, and keep the membership the members record.
TEST(MirrorQuorumTest, rejoin_keeps_the_membership) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a6");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    const RawstorObjectVoterSet voters = rawstor::tests::voter_set(7, 2, 0, 1);
    set_managed_members(queue, members, voters);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );
    object_close_clean(queue, object);

    RawstorObjectConfig expected{};
    rawstor::tests::set_uuid(expected.revision, 7);
    expected.source = voters;
    for (size_t i = 0; i < 2; ++i) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_GT(meta.config.epoch, 3u);
        EXPECT_TRUE(rawstor_object_same_membership(&meta.config, &expected, 1))
            << "member " << i;
    }
}

// A writer counts quorums over the voters of the membership its members
// record. A membership it cannot count them for -- voters it has no members
// for -- is not opened.
TEST(MirrorQuorumTest, membership_this_writer_cannot_count_is_not_opened) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a7");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // Three voters behind two members.
    set_managed_members(queue, members, rawstor::tests::voter_set(7, 3, 0, 1));
    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(queue, members.target_all(), &object), -EOPNOTSUPP);

    // A forced read-only open counts no quorum and still reads.
    ASSERT_EQ(
        target_open(
            queue, members.target_all(), &object,
            RAWSTOR_FORCE | RAWSTOR_READONLY
        ),
        0
    );
    EXPECT_EQ(object_close(queue, object), 0);
    object = nullptr;

    // A joint change to three voters, with only two members to count them.
    rawstor::tests::Configuration later{};
    for (size_t i = 0; i < 2; ++i) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        later.config = meta.config;
        ++later.config.epoch;
        ++later.config.epoch;
        rawstor::tests::set_uuid(later.config.revision, 8);
        later.config.phase = RAWSTOR_OBJECT_PHASE_JOINT;
        later.config.source = rawstor::tests::voter_set(7, 2, 0, 1);
        later.config.target = rawstor::tests::voter_set(8, 3, 0, 1);
        ASSERT_EQ(target_set_config(queue, members.target(i), later), 0);
    }
    EXPECT_EQ(target_open(queue, members.target_all(), &object), -EOPNOTSUPP);
}

namespace {
// Every member of `members` at one epoch and sync set, under one membership
// whose `source` and `target` voters are the members marked in `in_source`
// and `in_target`: each records its own bits.
void set_voted_members(
    Queue& queue, const Members& members, RawstorObjectMembershipPhase phase,
    const RawstorObjectVoterSet& source, const std::vector<bool>& in_source,
    const RawstorObjectVoterSet& target, const std::vector<bool>& in_target
) {
    for (size_t i = 0; i < in_source.size(); ++i) {
        rawstor::tests::Configuration value{};
        value.config.epoch = 3;
        value.config.sync_history[0] = 0x1111111111111111ull;
        memcpy(value.config.revision, source.revision, sizeof(source.revision));
        value.config.phase = phase;
        value.config.source = source;
        value.config.source.member = in_source[i] ? 1 : 0;
        value.config.target = target;
        value.config.target.member = in_target[i] ? 1 : 0;
        ASSERT_EQ(target_set_config(queue, members.target(i), value), 0);
    }
}
} // namespace

// The quorum is a majority of the voters, not of the members: with one voter
// and two members being added, the voter alone decides. A majority of the
// members would refuse it.
TEST(MirrorQuorumTest, an_added_member_is_not_a_voter) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000c1");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    set_voted_members(
        queue, members, RAWSTOR_OBJECT_PHASE_ADD,
        rawstor::tests::voter_set(7, 1, 0, 0), {true, false, false},
        rawstor::tests::voter_set(8, 3, 0, 0), {true, true, true}
    );
    members.drop(1);
    members.drop(2);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "voter";
    object_write(queue, object, data.data(), data.size(), 0, 0);
    EXPECT_EQ(object_close(queue, object), 0);
}

// A value only an added member took was never decided: its higher ballot does
// not make a writer follow it instead of the voters' own.
TEST(MirrorQuorumTest, a_value_only_an_added_member_took_is_not_followed) {
    Queue queue(16);
    Members members(4, "00000000-0000-7000-8000-0000000000c4");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 4,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    set_voted_members(
        queue, members, RAWSTOR_OBJECT_PHASE_ADD,
        rawstor::tests::voter_set(7, 3, 0, 0), {true, true, true, false},
        rawstor::tests::voter_set(8, 4, 0, 0), {true, true, true, true}
    );

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    // The voters move to a new epoch; the added member alone takes another
    // value, under a higher ballot than theirs.
    for (size_t i : {0, 1, 2}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        rawstor::tests::Configuration next = meta.config;
        ++next.config.epoch;
        ASSERT_EQ(target_set_config(queue, members.target(i), next), 0);
    }
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(3), &meta), 0);
    rawstor::tests::Configuration other = meta.config;
    ++other.config.epoch;
    other.config.sync_history[1] = other.config.sync_history[0];
    other.config.sync_history[0] = 0x5151515151515151ull;
    for (int i = 0; i < 4; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(3), other), 0);
    }

    object_write(queue, object, data.data(), data.size(), 16, 0);
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
    }
    EXPECT_EQ(object_close(queue, object), 0);
}

// A joint change needs a majority of the old voters and of the new ones. Three
// of five members are a majority of the members, and of the old voters, but
// one of the three new voters.
TEST(MirrorQuorumTest, a_joint_change_needs_both_majorities) {
    Queue queue(16);
    Members members(5, "00000000-0000-7000-8000-0000000000c2");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 5,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    set_voted_members(
        queue, members, RAWSTOR_OBJECT_PHASE_JOINT,
        rawstor::tests::voter_set(7, 3, 0, 0), {true, true, true, false, false},
        rawstor::tests::voter_set(8, 3, 0, 0), {false, false, true, true, true}
    );

    // The old voters are all there, the new ones but one are not.
    members.drop(3);
    members.drop(4);
    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(queue, members.target_all(), &object), -ENOTCONN);
    EXPECT_EQ(object, nullptr);
}

// Two of the three old voters and two of the three new ones, with the one
// they share among them.
TEST(MirrorQuorumTest, a_joint_change_is_served_by_both_majorities) {
    Queue queue(16);
    Members members(5, "00000000-0000-7000-8000-0000000000c3");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 5,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    set_voted_members(
        queue, members, RAWSTOR_OBJECT_PHASE_JOINT,
        rawstor::tests::voter_set(7, 3, 0, 0), {true, true, true, false, false},
        rawstor::tests::voter_set(8, 3, 0, 0), {false, false, true, true, true}
    );

    members.drop(0);
    members.drop(4);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    EXPECT_EQ(object_close(queue, object), 0);
}

// A single copy recording voters it does not stand for alone is not opened
// either: its writes would be acknowledged without their quorum.
TEST(MirrorQuorumTest, single_copy_of_a_wider_membership_is_not_opened) {
    Queue queue(16);
    Members members(1, "00000000-0000-7000-8000-0000000000b5");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);
    rawstor::tests::Configuration wider{};
    wider.config = meta.config;
    ++wider.config.epoch;
    rawstor::tests::set_uuid(wider.config.revision, 7);
    wider.config.source = rawstor::tests::voter_set(7, 3, 0, 1);
    ASSERT_EQ(target_set_config(queue, members.target(0), wider), 0);

    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(queue, members.target_all(), &object), -EOPNOTSUPP);

    // A forced read-only open counts no quorum and still reads.
    ASSERT_EQ(
        target_open(
            queue, members.target_all(), &object,
            RAWSTOR_FORCE | RAWSTOR_READONLY
        ),
        0
    );
    std::string data(4, 'x');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(object_close(queue, object), 0);
}

// A writer that finds, on a refused write, a membership another writer
// decided and that it has no way to resolve (it was not opened through an
// MDS) does not take it over: its writes fail rather than be acknowledged
// by its own members alone.
TEST(MirrorQuorumTest, write_does_not_take_over_a_membership_it_cannot_count) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000b6");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);
    ASSERT_EQ(object_flush(queue, object), 0);

    // Three voters behind the two members, decided by the other writer.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.assign(2, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    ++decided.config.epoch;
    rawstor::tests::set_uuid(decided.config.revision, 7);
    decided.config.source = rawstor::tests::voter_set(7, 3, 0, 1);
    ASSERT_EQ(target_set_config(queue, members.target(0), decided), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), decided), 0);

    rawstor::tests::ScopedStderrCapture capture;
    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, EIO);
    // Nothing is left unflushed, yet the chunk cannot promise durability.
    EXPECT_EQ(object_flush(queue, object), -EIO);
    std::string log = capture.take();
    EXPECT_NE(log.find("cannot be followed"), std::string::npos) << log;
    for (size_t i = 0; i < 2; ++i) {
        EXPECT_NE(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
    object_close(queue, object);
}

// close() ends the copy it runs instead of waiting for it. Zero is only the
// environment's to give: in RawstorOpts it stands for the default.
struct ScopedNoCloseWait {
    ScopedNoCloseWait() {
        setenv("RAWSTOR_OPTS_MIRROR_RESYNC_CLOSE_WAIT", "0", 1);
        rawstor_opts_initialize(nullptr);
    }
    ~ScopedNoCloseWait() {
        unsetenv("RAWSTOR_OPTS_MIRROR_RESYNC_CLOSE_WAIT");
        rawstor_opts_initialize(nullptr);
    }
};

// Closing the object while the online resync is still copying, then
// destroying the queue: the sweeper's in-flight I/O must not outlive the
// members' Slots it was issued on. The interrupted copy stays untrusted
// and a later open resyncs it to the end.
TEST(MirrorResyncTest, close_during_resync) {
    Members members(3, "00000000-0000-7000-8000-0000000000a9");

    {
        Queue queue(16);
        RawstorObjectSpec spec{
            .size = 256ull << 20,
            .width = 3,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

        rawstor::tests::Configuration fresh{};
        fresh.config.epoch = 2;
        fresh.config.sync_history[0] = 0x1111111111111111ull;
        fresh.config.sync_history[1] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
        ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

        rawstor::tests::Configuration stale{};
        stale.config.epoch = 1;
        stale.config.sync_history[0] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

        std::string ping = "ping";
        object_write_single(
            queue, members.target(0), ping.data(), ping.size(), 0
        );
        object_write_single(
            queue, members.target(2), ping.data(), ping.size(), 0
        );
    }

    ScopedNoCloseWait no_close_wait;

    // The queue goes away right after each close: whatever I/O close()
    // left behind completes inside its destructor.
    for (int i = 0; i < 20; ++i) {
        Queue queue(16);
        RawstorObject* object = nullptr;
        ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
        EXPECT_EQ(object_close(queue, object), 0);

        // A resync the closing writer ran does not outlive it in the
        // register: no writer is left to duplicate onto the member for it.
        RawstorObjectMeta a{};
        ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
        EXPECT_EQ(a.config.resync_owner, 0u);
        EXPECT_EQ(a.config.resync_owner, 0u);
        EXPECT_EQ(a.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    }

    Queue queue(16);

    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_NE(b.config.sync_history[0], 0x1111111111111111ull);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );
    object_close_clean(queue, object);

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

// Resync copies all-zero blocks as write_zeroes() and the rest as data:
// both must leave the rejoined member byte-identical to the fresh one,
// even over a stale member holding garbage everywhere.
TEST(MirrorQuorumTest, stale_arm_resynced_zero_blocks) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000c0");

    const size_t size = 2ull << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    // Fresh: "ping" in the first block, the second block never written.
    std::string ping = "ping";
    object_write_single(queue, members.target(0), ping.data(), ping.size(), 0);
    // Stale: garbage over both blocks.
    std::string garbage(size, 'x');
    object_write_single(
        queue, members.target(1), garbage.data(), garbage.size(), 0
    );

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );
    object_close_clean(queue, object);

    std::string expected(size, '\0');
    memcpy(expected.data(), ping.data(), ping.size());

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(size, 'y');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_TRUE(data == expected);
    EXPECT_EQ(object_close(queue, member), 0);
}

// With a rate set, the copy of a resync takes at least what its bytes take at
// that rate, and still ends with the member equal to the fresh one.
TEST(MirrorResyncTest, resync_copies_no_faster_than_its_rate) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000c1");

    const size_t regions = 6;
    const size_t size = regions << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    std::string content(size, 'a');
    object_write_single(
        queue, members.target(0), content.data(), content.size(), 0
    );

    // 4 MiB/s: each of the regions takes a quarter of a second.
    RawstorOpts opts{};
    opts.copy_rate = 4u << 20;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);

    auto begin = std::chrono::steady_clock::now();
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    bool synced =
        wait_member_config_synced(queue, members.target(0), members.target(1));
    auto elapsed = std::chrono::steady_clock::now() - begin;
    object_close_clean(queue, object);
    rawstor_opts_initialize(nullptr);

    EXPECT_TRUE(synced);
    // The first region goes at once, the other five are paid for.
    EXPECT_GE(elapsed, std::chrono::milliseconds(1200));

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(size, 'y');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_TRUE(data == content);
    EXPECT_EQ(object_close(queue, member), 0);
}

// A resync paused by its rate does not hold the writer's close for the pause:
// at 1 KiB/s the second region would wait a thousand seconds.
TEST(MirrorResyncTest, close_during_a_paused_resync) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000c2");

    const size_t size = 6ull << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    RawstorOpts opts{};
    opts.copy_rate = 1024;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    // The sweeper copies its first region and pauses before the second.
    usleep(500000);

    auto begin = std::chrono::steady_clock::now();
    EXPECT_EQ(object_close(queue, object), 0);
    auto elapsed = std::chrono::steady_clock::now() - begin;
    rawstor_opts_initialize(nullptr);

    EXPECT_LT(elapsed, std::chrono::seconds(5));
}

// A writer that closes while its resync is still copying waits for it, so
// sessions shorter than the copy bring the member back nevertheless.
TEST(MirrorResyncTest, close_waits_for_the_resync_it_runs) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000c3");

    const size_t size = 6ull << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    std::string content(size, 'a');
    object_write_single(
        queue, members.target(0), content.data(), content.size(), 0
    );

    // 4 MiB/s: the copy takes more than a second.
    RawstorOpts opts{};
    opts.copy_rate = 4u << 20;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    RawstorObjectMeta meta{};
    for (int i = 0; i < 2000 && meta.config.resync_owner == 0; ++i) {
        rawio_wait_timeout(queue, 1);
        ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);
    }
    ASSERT_NE(meta.config.resync_owner, 0u);

    EXPECT_EQ(object_close(queue, object), 0);
    rawstor_opts_initialize(nullptr);

    // The rejoin moves the set to a new sync_id, and the member with it.
    RawstorObjectMeta source{};
    ASSERT_EQ(target_meta(queue, members.target(0), &source), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(meta.config.epoch, source.config.epoch);
    EXPECT_EQ(meta.config.sync_history[0], source.config.sync_history[0]);

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(size, 'y');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_TRUE(data == content);
    EXPECT_EQ(object_close(queue, member), 0);
}

// The copies of a process share the resync rate. Closed together, those that
// fit the wait are finished and the rest ended, rather than all of them.
TEST(MirrorResyncTest, copies_closed_together_share_the_wait) {
    Queue queue(16);
    Members first(2, "00000000-0000-7000-8000-0000000000c4");
    Members second(2, "00000000-0000-7000-8000-0000000000c5");
    Members* const both[] = {&first, &second};

    const size_t size = 6ull << 20;
    for (Members* members : both) {
        RawstorObjectSpec spec{
            .size = size,
            .width = 2,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        ASSERT_EQ(target_create(queue, members->target_all(), spec), 0);

        rawstor::tests::Configuration fresh{};
        fresh.config.epoch = 2;
        fresh.config.sync_history[0] = 0x1111111111111111ull;
        fresh.config.sync_history[1] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members->target(0), fresh), 0);

        rawstor::tests::Configuration stale{};
        stale.config.epoch = 1;
        stale.config.sync_history[0] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members->target(1), stale), 0);
    }

    // 2 MiB/s: one copy takes about 2.5 s, the two of them twice that.
    RawstorOpts opts{};
    opts.copy_rate = 2u << 20;
    opts.mirror_resync_close_wait = 4000;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);

    RawstorObject* objects[2] = {};
    for (size_t i = 0; i < 2; ++i) {
        ASSERT_EQ(target_open(queue, both[i]->target_all(), &objects[i]), 0);
    }
    for (int i = 0; i < 100; ++i) {
        rawio_wait_timeout(queue, 1);
    }

    int closed = 0;
    auto on_close = [](ssize_t result, void* data) -> int {
        EXPECT_EQ(result, 0);
        ++*static_cast<int*>(data);
        return 0;
    };
    for (RawstorObject* object : objects) {
        ASSERT_EQ(rawstor_object_close(object, on_close, &closed), 0);
    }
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (closed < 2 && std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    rawstor_opts_initialize(nullptr);
    ASSERT_EQ(closed, 2);

    int rejoined = 0;
    for (Members* members : both) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members->target(1), &meta), 0);
        rejoined += meta.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
                    meta.config.epoch > 1;
    }
    EXPECT_EQ(rejoined, 1);
}

// A closing copy holds only what it still has to send: one that closes later
// finds the room the first has freed by copying.
TEST(MirrorResyncTest, a_later_close_takes_the_room_an_earlier_copy_freed) {
    Queue queue(16);
    Members first(2, "00000000-0000-7000-8000-0000000000c6");
    Members second(2, "00000000-0000-7000-8000-0000000000c7");

    const size_t size = 6ull << 20;
    for (Members* members : {&first, &second}) {
        RawstorObjectSpec spec{
            .size = size,
            .width = 2,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        ASSERT_EQ(target_create(queue, members->target_all(), spec), 0);

        rawstor::tests::Configuration fresh{};
        fresh.config.epoch = 2;
        fresh.config.sync_history[0] = 0x1111111111111111ull;
        fresh.config.sync_history[1] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members->target(0), fresh), 0);

        rawstor::tests::Configuration stale{};
        stale.config.epoch = 1;
        stale.config.sync_history[0] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members->target(1), stale), 0);
    }

    // 2 MiB/s, 5 s to wait: at the second close about 3 MiB of the first
    // copy are left, which the rate sends along with the second in time.
    // All of the first one's 6 MiB would not fit beside it.
    RawstorOpts opts{};
    opts.copy_rate = 2u << 20;
    opts.mirror_resync_close_wait = 5000;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);

    int closed = 0;
    auto on_close = [](ssize_t result, void* data) -> int {
        EXPECT_EQ(result, 0);
        ++*static_cast<int*>(data);
        return 0;
    };

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, first.target_all(), &object), 0);
    RawstorObjectMeta meta{};
    for (int i = 0; i < 2000 && meta.config.resync_owner == 0; ++i) {
        rawio_wait_timeout(queue, 1);
        ASSERT_EQ(target_meta(queue, first.target(0), &meta), 0);
    }
    ASSERT_NE(meta.config.resync_owner, 0u);
    ASSERT_EQ(rawstor_object_close(object, on_close, &closed), 0);

    auto until =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    while (std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }

    ASSERT_EQ(target_open(queue, second.target_all(), &object), 0);
    meta = {};
    for (int i = 0; i < 2000 && meta.config.resync_owner == 0; ++i) {
        rawio_wait_timeout(queue, 1);
        ASSERT_EQ(target_meta(queue, second.target(0), &meta), 0);
    }
    ASSERT_NE(meta.config.resync_owner, 0u);
    ASSERT_EQ(rawstor_object_close(object, on_close, &closed), 0);

    until = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (closed < 2 && std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    rawstor_opts_initialize(nullptr);
    ASSERT_EQ(closed, 2);

    for (Members* members : {&first, &second}) {
        ASSERT_EQ(target_meta(queue, members->target(1), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
        EXPECT_GT(meta.config.epoch, 1u);
    }
}

// A copy pays the rate for what it sends only: once its last region is out it
// is over, without a turn at the rate to find that out.
TEST(MirrorResyncTest, a_copy_with_nothing_left_does_not_wait_for_the_rate) {
    Queue queue(16);
    Members first(2, "00000000-0000-7000-8000-0000000000c8");
    Members second(2, "00000000-0000-7000-8000-0000000000c9");
    Members* const both[] = {&first, &second};

    for (Members* members : both) {
        RawstorObjectSpec spec{
            .size = 1ull << 20,
            .width = 2,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        ASSERT_EQ(target_create(queue, members->target_all(), spec), 0);

        rawstor::tests::Configuration fresh{};
        fresh.config.epoch = 2;
        fresh.config.sync_history[0] = 0x1111111111111111ull;
        fresh.config.sync_history[1] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members->target(0), fresh), 0);

        rawstor::tests::Configuration stale{};
        stale.config.epoch = 1;
        stale.config.sync_history[0] = 0x2222222222222222ull;
        ASSERT_EQ(target_set_config(queue, members->target(1), stale), 0);
    }

    // 1 MiB/s: the second copy's region goes a second after the first's, and
    // both fit the wait.
    RawstorOpts opts{};
    opts.copy_rate = 1u << 20;
    opts.mirror_resync_close_wait = 1500;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);

    RawstorObject* objects[2] = {};
    for (size_t i = 0; i < 2; ++i) {
        ASSERT_EQ(target_open(queue, both[i]->target_all(), &objects[i]), 0);
    }

    int closed = 0;
    auto on_close = [](ssize_t result, void* data) -> int {
        EXPECT_EQ(result, 0);
        ++*static_cast<int*>(data);
        return 0;
    };
    for (RawstorObject* object : objects) {
        ASSERT_EQ(rawstor_object_close(object, on_close, &closed), 0);
    }
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while (closed < 2 && std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    rawstor_opts_initialize(nullptr);
    ASSERT_EQ(closed, 2);

    for (Members* members : both) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members->target(1), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
        EXPECT_GT(meta.config.epoch, 1u);
    }
}

TEST(MirrorQuorumTest, split_brain_refused) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a3");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    /* Disjoint histories sharing only a common ancestor. */
    rawstor::tests::Configuration a{};
    a.config.epoch = 2;
    a.config.sync_history[0] = 0x1111111111111111ull;
    a.config.sync_history[1] = 0x3333333333333333ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), a), 0);

    rawstor::tests::Configuration b{};
    b.config.epoch = 2;
    b.config.sync_history[0] = 0x2222222222222222ull;
    b.config.sync_history[1] = 0x3333333333333333ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), b), 0);

    RawstorObject* object = nullptr;
    ssize_t res = target_open(queue, members.target_all(), &object);
    EXPECT_EQ(res, -ENOTRECOVERABLE);
    EXPECT_EQ(object, nullptr);
}

namespace {

// A configuration of the given epoch on its own lineage: `sync_id` and the
// `history` before it, newest first.
rawstor::tests::Configuration lineage(
    uint64_t epoch, uint64_t sync_id, std::initializer_list<uint64_t> history
) {
    rawstor::tests::Configuration ret{};
    ret.config.epoch = epoch;
    ret.config.sync_history[0] = sync_id;
    size_t i = 1;
    for (uint64_t ancestor : history) {
        ret.config.sync_history[i++] = ancestor;
    }
    return ret;
}

// Three copies of an object; the copies 1 and 2 are on the same lineage,
// five sync sets after its start.
struct ThreeCopies {
    Queue& queue;
    Members members;

    ThreeCopies(Queue& queue, const std::string& uuid) :
        queue(queue),
        members(3, uuid) {
        RawstorObjectSpec spec{
            .size = 1ull << 20,
            .width = 3,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        EXPECT_EQ(target_create(queue, members.target_all(), spec), 0);
    }

    void set(size_t i, const rawstor::tests::Configuration& config) {
        ASSERT_EQ(target_set_config(queue, members.target(i), config), 0);
    }

    void majority(size_t i) {
        set(i, lineage(
                   6, 0x5555555555555555ull,
                   {0x4444444444444444ull, 0x3333333333333333ull,
                    0x2222222222222222ull, 0x1111111111111111ull}
               ));
    }

    void expect_refused() {
        RawstorObject* object = nullptr;
        EXPECT_EQ(
            target_open(queue, members.target_all(), &object), -ENOTRECOVERABLE
        );
        EXPECT_EQ(object, nullptr);
    }
};

} // namespace

/*
 * A copy that missed more sync sets than the history keeps is not a split
 * brain: the other two agree on a lineage, and it is far ahead of the third
 * (case F4 of docs/mirroring.md reopened several times, then F7). The third
 * copy's sync_id has dropped out of the history, but its epoch is below the
 * majority's, so it holds no write the majority lacks. It is resynced.
 */
TEST(MirrorQuorumTest, minority_left_behind_beyond_the_history_is_resynced) {
    Queue queue(16);
    ThreeCopies copies(queue, "00000000-0000-7000-8000-0000000000f5");
    copies.majority(1);
    copies.majority(2);
    copies.set(0, lineage(1, 0x0000000000000001ull, {}));

    /* The data the majority holds. */
    std::string ping = "ping";
    object_write_single(
        queue, copies.members.target(1), ping.data(), ping.size(), 0
    );
    object_write_single(
        queue, copies.members.target(2), ping.data(), ping.size(), 0
    );

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, copies.members.target_all(), &object), 0);

    EXPECT_TRUE(wait_member_config_synced(
        queue, copies.members.target(1), copies.members.target(0)
    ));

    object_close_clean(queue, object);

    /* The resynced copy carries the data now. */
    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, copies.members.target(0), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

/*
 * The epoch is what tells the stale copy from a forked one: a copy off the
 * majority's lineage with the same epoch may hold writes the majority lacks.
 */
TEST(MirrorQuorumTest, minority_of_the_same_epoch_is_refused) {
    Queue queue(16);
    ThreeCopies copies(queue, "00000000-0000-7000-8000-0000000000f6");
    copies.majority(1);
    copies.majority(2);
    copies.set(0, lineage(6, 0x7777777777777777ull, {0x6666666666666666ull}));

    copies.expect_refused();
}

TEST(MirrorQuorumTest, minority_of_a_higher_epoch_is_refused) {
    Queue queue(16);
    ThreeCopies copies(queue, "00000000-0000-7000-8000-0000000000f7");
    copies.majority(1);
    copies.majority(2);
    copies.set(0, lineage(9, 0x7777777777777777ull, {0x6666666666666666ull}));

    copies.expect_refused();
}

/* No two copies agree on a lineage: there is no majority to decide. */
TEST(MirrorQuorumTest, disjoint_copies_without_a_majority_are_refused) {
    Queue queue(16);
    ThreeCopies copies(queue, "00000000-0000-7000-8000-0000000000f8");
    copies.set(0, lineage(1, 0x0000000000000001ull, {}));
    copies.set(1, lineage(6, 0x5555555555555555ull, {0x4444444444444444ull}));
    copies.set(2, lineage(6, 0x7777777777777777ull, {0x6666666666666666ull}));

    copies.expect_refused();
}

/*
 * Two copies cannot make a majority between them: the one with the lower
 * epoch is not taken for stale on the strength of that alone.
 */
TEST(MirrorQuorumTest, two_disjoint_copies_of_different_epochs_are_refused) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000f9");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    ASSERT_EQ(
        target_set_config(
            queue, members.target(0),
            lineage(
                6, 0x5555555555555555ull,
                {0x4444444444444444ull, 0x3333333333333333ull}
            )
        ),
        0
    );
    ASSERT_EQ(
        target_set_config(
            queue, members.target(1), lineage(1, 0x0000000000000001ull, {})
        ),
        0
    );

    RawstorObject* object = nullptr;
    EXPECT_EQ(
        target_open(queue, members.target_all(), &object), -ENOTRECOVERABLE
    );
    EXPECT_EQ(object, nullptr);
}

TEST(MirrorQuorumTest, all_dirty_same_sync_id_opens) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a4");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    /* Unclean shutdown: every copy DIRTY within the same sync set. */
    rawstor::tests::Configuration dirty{};
    dirty.config.epoch = 1;
    dirty.config.sync_history[0] = 0x4444444444444444ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), dirty), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), dirty), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, object);

    /* Full membership, established sync set: no identity churn. */
    RawstorObjectMeta a{};
    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_EQ(a.config.sync_history[0], dirty.config.sync_history[0]);
    EXPECT_EQ(b.config.sync_history[0], dirty.config.sync_history[0]);
    EXPECT_EQ(a.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(b.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

TEST(MirrorQuorumTest, syncing_arm_resynced) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000a5");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration established{};
    established.config.epoch = 1;
    established.config.sync_history[0] = 0x5555555555555555ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), established), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), established), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), established), 0);

    /* An interrupted resync left the member's role syncing: untrusted. */
    rawstor::tests::Configuration syncing = established;
    syncing.roles.resize(3);
    syncing.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    syncing.roles[1] = RAWSTOR_OBJECT_MEMBER_SYNCING;
    syncing.roles[2] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    ++syncing.config.epoch;
    ASSERT_EQ(target_set_config(queue, members.target(0), syncing, 0), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), syncing, 1), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), syncing, 2), 0);

    std::string ping = "ping";
    object_write_single(queue, members.target(0), ping.data(), ping.size(), 0);
    object_write_single(queue, members.target(2), ping.data(), ping.size(), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    /* The untrusted member is resynced from scratch. */
    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );

    object_close_clean(queue, object);

    RawstorObjectMeta a{};
    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_EQ(a.config.sync_history[0], b.config.sync_history[0]);

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

TEST(MirrorQuorumTest, physical_shrink_does_not_change_logical_size) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000aa");
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    fs::resize_file(members.dat(1), spec.size - 4096);
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    EXPECT_EQ(meta.spec.size, spec.size);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_close_clean(queue, object);
}

TEST(MirrorQuorumTest, truncated_first_member_reads_from_surviving_copy) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000af");
    RawstorObjectSpec spec{};
    spec.size = 8192;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_write(queue, object, "tail", 4, 8188, 0);
    object_close_clean(queue, object);
    fs::resize_file(members.dat(0), 4096);
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    char data[4]{};
    object_read(queue, object, data, sizeof(data), 8188);
    EXPECT_EQ(std::string(data, sizeof(data)), "tail");
    object_close_clean(queue, object);
}

TEST(MirrorQuorumTest, physical_growth_does_not_change_logical_size) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ae");
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    fs::resize_file(members.dat(1), 2 * spec.size);
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    EXPECT_EQ(meta.spec.size, spec.size);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_write(queue, object, "x", 1, spec.size, EINVAL);
    object_close_clean(queue, object);
}

// A write that starts while the rejoining member is getting its final
// state is duplicated onto that member and may still fail there after the
// final state lands. The member joins the set without waiting for it, but
// the write is not acknowledged before the member it missed is excluded
// again: here the write comes back short on it, which degrades the member
// once it has joined.
TEST(MirrorResyncTest, write_failing_on_rejoining_member_degrades_it) {
    struct ScopedOpts {
        ScopedOpts() {
            RawstorOpts opts{};
            // Keep the reconnect probe away from the scripted member.
            opts.mirror_probe_interval = 60000;
            rawstor_opts_initialize(&opts);
        }
        ~ScopedOpts() { rawstor_opts_initialize(nullptr); }
    } opts;

    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000ab");
    // Small enough for the test server to take the copy in one read.
    RawstorObjectSpec spec{
        .size = 4096,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

    // The second member is a scripted OST holding a stale copy.
    rawstor::tests::Server server(8812, 256);
    RawstorFrameMetaPayload stale = {
        .account_id = {},
        .size = spec.size,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 3,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 1,
                .sync_history = {0x2222222222222222ull},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .resync_renewal = 0,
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
    std::atomic<bool> final_state_sent(false);
    auto s = std::make_unique<rawstor::tests::Session>(server);
    s->cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
    s->cmd_set_object(RAWSTOR_MAGIC, 1, 0);
    s->cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
    // The SYNCING role is decided with the first change of the register:
    // a prepare and an accept.
    s->cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
    std::atomic<bool> syncing_sent(false);
    s->cmd_meta(RAWSTOR_MAGIC, 5, 0, stale);
    server.read(
        "SYNCING SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
        [&syncing_sent](const void*) { syncing_sent = true; }
    );
    // The member answers with the record it holds: it names the member
    // syncing, so the copy that follows is a RESYNC write.
    RawstorFrameMetaPayload syncing = stale;
    syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;

    s->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 6, 0, true, syncing
    );

    std::string target = members.target(0) +
                         ("," + rawstor::tests::loc("ost", 8812) +
                          "/00000000-0000-7000-8000-0000000000ab,") +
                         members.target(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    for (int i = 0; i < 1000 && !syncing_sent; ++i) {
        rawio_wait_timeout(queue, 10);
    }
    ASSERT_TRUE(syncing_sent);

    // The resync's decision recorded the set: the writes below need no dirty
    // barrier.
    // The copy of an empty chunk goes out as zeroes.
    s->cmd_write_zeroes(RAWSTOR_MAGIC, 7, spec.size);
    s->cmd_flush(RAWSTOR_MAGIC, 8, 0); // durable before it rejoins
    RawstorFrameMetaPayload final_meta = stale;
    final_meta.state = RAWSTOR_OBJECT_SYNC_STATE_DIRTY;
    // The rejoin, answered only once the client's write is in.
    s->cmd_meta(RAWSTOR_MAGIC, 9, 0, stale);
    server.read(
        "rejoin SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
        [&final_state_sent, &final_meta](const void* data) {
            final_meta.config =
                static_cast<const RawstorFrameSyncPropose*>(data)
                    ->payload.config;
            final_state_sent = true;
        }
    );
    s->cmd_write_request(4096);
    s->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 10, 0, true, stale
    );
    for (int i = 0; i < 1000 && !final_state_sent; ++i) {
        rawio_wait_timeout(queue, 10);
    }
    ASSERT_TRUE(final_state_sent);

    rawstor::tests::ScopedStderrCapture capture;
    bool written = false;
    auto cb = std::make_unique<std::function<void(size_t, int)>>(
        [&written](size_t result, int error) {
            EXPECT_EQ(error, 0);
            EXPECT_EQ(result, 4096u);
            written = true;
        }
    );
    std::string block(4096, 'W');
    ASSERT_EQ(
        rawstor_object_pwrite(
            object, block.data(), block.size(), 0, false, callback, cb.get()
        ),
        0
    );
    cb.release();
    // The final state lands while the write still waits on the member.
    for (int i = 0; i < 20; ++i) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_FALSE(written);
    s->cmd_write_response(RAWSTOR_MAGIC, 11, 2048);
    for (int i = 0; i < 1000 && !written; ++i) {
        rawio_wait_timeout(queue, 10);
    }
    ASSERT_TRUE(written);
    std::string log = capture.take();
    size_t rejoined = log.find("rejoined the set");
    ASSERT_NE(rejoined, std::string::npos) << log;
    EXPECT_NE(log.find("Mirror member degraded", rejoined), std::string::npos)
        << log;

    // The member is out of the set: the close touches only the current members.
    object_close_clean(queue, object);
}

TEST(MirrorResyncTest, a_new_resync_drains_its_predecessors_tracked_writes) {
    struct ScopedOpts {
        ScopedOpts() {
            RawstorOpts opts{};
            opts.mirror_probe_interval = 60000;
            opts.mirror_resync_lease = 3000;
            rawstor_opts_initialize(&opts);
        }
        ~ScopedOpts() { rawstor_opts_initialize(nullptr); }
    } opts;

    Queue queue(32);
    Members members(5, "00000000-0000-7000-8000-0000000000b1");
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 5;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    for (size_t i : {0u, 2u, 4u}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), fresh), 0);
    }
    rawstor::tests::Configuration older{};
    older.config.epoch = 1;
    older.config.sync_history[0] = fresh.config.sync_history[1];
    ASSERT_EQ(target_set_config(queue, members.target(3), older), 0);

    RawstorFrameMetaPayload peer{};
    std::atomic<bool> first_rejoin(false);
    std::atomic<bool> released(false);
    std::function<void()> serve;
    rawstor::tests::Server server(8816, 256);
    auto s = std::make_unique<rawstor::tests::Session>(server);
    RawstorFrameMetaPayload stale{};
    stale.size = spec.size;
    stale.width = spec.width;
    stale.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    stale.member_role = RAWSTOR_MEMBER_DATA;
    stale.config.epoch = 1;
    stale.config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    stale.config.sync_history[0] = older.config.sync_history[0];
    s->cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
    s->cmd_set_object(RAWSTOR_MAGIC, 1, 0);
    s->cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
    s->cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
    s->cmd_meta(RAWSTOR_MAGIC, 5, 0, stale);
    s->cmd_sync_accept_request();
    auto syncing = stale;
    syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;
    s->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 6, 0, true, syncing
    );
    s->cmd_write_zeroes(RAWSTOR_MAGIC, 7, spec.size);
    s->cmd_flush(RAWSTOR_MAGIC, 8, 0);
    s->cmd_meta(RAWSTOR_MAGIC, 9, 0, stale);
    peer = stale;
    peer.state = RAWSTOR_OBJECT_SYNC_STATE_DIRTY;
    server.read(
        "first rejoin <<<", sizeof(RawstorFrameSyncPropose),
        [&](const void* data) {
            peer.config = static_cast<const RawstorFrameSyncPropose*>(data)
                              ->payload.config;
            first_rejoin = true;
        }
    );
    // Rejoin the first target only after a duplicated client write arrives,
    // and leave that write outstanding while the second target starts.
    s->cmd_write_request(spec.size);
    s->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 10, 0, true, stale
    );
    const std::string target =
        members.target(0) + "," + rawstor::tests::loc("ost", 8816) +
        "/00000000-0000-7000-8000-0000000000b1," + members.target(2) + "," +
        members.target(3) + "," + members.target(4);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    auto wait = [&](auto ready) {
        const auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!ready() && std::chrono::steady_clock::now() < deadline) {
            rawio_wait_timeout(queue, 10);
        }
        return ready();
    };
    ASSERT_TRUE(wait([&] { return first_rejoin.load(); }));

    // Answer subsequent register traffic by its actual CID. A renewal of
    // the second resync proves that it has attached before the old write
    // is released; ordinary register traffic cannot release it early.
    serve = [&] {
        server.read(
            "request head <<<", sizeof(RawstorFrameHead),
            [&](const void* data) {
                const auto head = *static_cast<const RawstorFrameHead*>(data);
                const bool sync = head.cmd == RAWSTOR_CMD_SYNC_PREPARE ||
                                  head.cmd == RAWSTOR_CMD_SYNC_ACCEPT;
                const size_t size = sync
                                        ? sizeof(RawstorFrameSyncProposePayload)
                                        : sizeof(RawstorFrameBasicPayload);
                server.read(
                    "request payload <<<", size,
                    [&, head, sync](const void* payload) {
                        if (sync) {
                            const auto& proposal = *static_cast<
                                const RawstorFrameSyncProposePayload*>(payload);
                            peer.promised = proposal.ballot;
                            if (head.cmd == RAWSTOR_CMD_SYNC_ACCEPT) {
                                peer.config = proposal.config;
                                peer.accepted = proposal.ballot;
                                peer.promised = proposal.next;
                            }
                            s->cmd_sync_response(
                                static_cast<RawstorCommandType>(head.cmd),
                                head.magic, head.cid, 0, true, peer
                            );
                            if (head.cmd == RAWSTOR_CMD_SYNC_ACCEPT &&
                                peer.config.resync_owner != 0 &&
                                peer.config.resync_renewal != 0 &&
                                !released.exchange(true)) {
                                s->cmd_write_response(
                                    RAWSTOR_MAGIC, 11, spec.size
                                );
                            }
                        } else if (head.cmd == RAWSTOR_CMD_META) {
                            s->cmd_meta_response(head.magic, head.cid, 0, peer);
                        } else {
                            RawstorFrameResponse response{};
                            response.head = head;
                            server.write(
                                "response >>>", &response, sizeof(response)
                            );
                        }
                        if (head.cmd != RAWSTOR_CMD_RELEASE &&
                            head.cmd != RAWSTOR_CMD_LEAVE) {
                            serve();
                        }
                    }
                );
            }
        );
    };
    serve();

    bool written = false;
    auto cb =
        std::make_unique<std::function<void(size_t, int)>>([&](size_t result,
                                                               int error) {
            EXPECT_EQ(error, 0);
            EXPECT_EQ(result, spec.size);
            written = true;
        });
    std::string block(spec.size, 'W');
    ASSERT_EQ(
        rawstor_object_pwrite(
            object, block.data(), block.size(), 0, false, callback, cb.get()
        ),
        0
    );
    cb.release();
    EXPECT_TRUE(wait([&] { return written; }));
    EXPECT_TRUE(released);
    EXPECT_TRUE(wait([&] {
        RawstorObjectMeta meta{};
        return target_meta(queue, members.target(3), &meta) == 0 &&
               meta.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    }));
    object_close_clean(queue, object);
    RawstorObject* copy = nullptr;
    ASSERT_EQ(target_open(queue, members.target(3), &copy), 0);
    std::string held(spec.size, '\0');
    object_read(queue, copy, held.data(), held.size(), 0);
    EXPECT_EQ(held, block);
    object_close_clean(queue, copy);
}

// A member that refuses the decision which brings it back has not rejoined:
// it is excluded again, and the writers go on without it.
TEST(MirrorResyncTest, member_refusing_its_rejoin_is_excluded_again) {
    struct ScopedOpts {
        ScopedOpts() {
            RawstorOpts opts{};
            // Keep the reconnect probe away from the scripted member.
            opts.mirror_probe_interval = 60000;
            rawstor_opts_initialize(&opts);
        }
        ~ScopedOpts() { rawstor_opts_initialize(nullptr); }
    } opts;

    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000ac");
    RawstorObjectSpec spec{
        .size = 4096,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

    // The second member is a scripted OST holding a stale copy.
    rawstor::tests::Server server(8813, 256);
    RawstorFrameMetaPayload stale = {
        .account_id = {},
        .size = spec.size,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 3,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 1,
                .sync_history = {0x2222222222222222ull},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .resync_renewal = 0,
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
    std::atomic<uint64_t> rejoin_epoch{0};
    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
        // The SYNCING role: a prepare and an accept.
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
        // The member answers with the record it holds, which names it
        // syncing: the copy that follows is a RESYNC write.
        RawstorFrameMetaPayload syncing = stale;
        syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;

        s.cmd_meta(RAWSTOR_MAGIC, 5, 0, stale);
        s.cmd_sync_accept_request();
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 6, 0, true, syncing
        );
        // The copy of an empty chunk goes out as zeroes, durable before the
        // member rejoins.
        s.cmd_write_zeroes(RAWSTOR_MAGIC, 7, spec.size);
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
        // The rejoin is refused: the member holds a higher ballot.
        s.cmd_meta(RAWSTOR_MAGIC, 9, 0, stale);
        server.read(
            "rejoin SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
            [&rejoin_epoch](const void* data) {
                rejoin_epoch = static_cast<const RawstorFrameSyncPropose*>(data)
                                   ->payload.config.epoch;
            }
        );
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 10, 0, false, stale
        );
    }

    std::string target = members.target(0) +
                         ("," + rawstor::tests::loc("ost", 8813) +
                          "/00000000-0000-7000-8000-0000000000ac,") +
                         members.target(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    // The start moves the epoch to 3, the rejoin decision to 4 and the
    // exclusion of the member that did not take it to 5.
    bool excluded = false;
    for (int i = 0; i < 1000 && !excluded; ++i) {
        rawio_wait_timeout(queue, 10);
        RawstorObjectMeta meta{};
        if (target_meta(queue, members.target(0), &meta) != 0) {
            continue;
        }
        excluded = rejoin_epoch != 0 && meta.config.epoch > rejoin_epoch &&
                   meta.config.resync_owner == 0 &&
                   meta.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    }
    EXPECT_TRUE(excluded);

    std::string block(4096, 'W');
    object_write(queue, object, block.data(), block.size(), 0, 0);
    object_close_clean(queue, object);
}

TEST(MirrorResyncTest, a_higher_promise_does_not_discard_a_completed_resync) {
    struct ScopedOpts {
        ScopedOpts() {
            RawstorOpts opts{};
            opts.mirror_probe_interval = 60000;
            rawstor_opts_initialize(&opts);
        }
        ~ScopedOpts() { rawstor_opts_initialize(nullptr); }
    } opts;

    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-000000000115");
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 3;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

    rawstor::tests::Server server(8814, 256);
    RawstorFrameMetaPayload stale{};
    stale.size = spec.size;
    stale.width = 3;
    stale.member_role = RAWSTOR_MEMBER_DATA;
    stale.state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN;
    stale.config.epoch = 1;
    stale.config.sync_history[0] = fresh.config.sync_history[1];
    stale.config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    auto session = std::make_unique<rawstor::tests::Session>(server);
    session->cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
    session->cmd_set_object(RAWSTOR_MAGIC, 1, 0);
    session->cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
    session->cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
    auto syncing = stale;
    syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;
    session->cmd_sync_accept(RAWSTOR_MAGIC, 5, 0, syncing);
    session->cmd_write_zeroes(RAWSTOR_MAGIC, 7, spec.size);
    session->cmd_flush(RAWSTOR_MAGIC, 8, 0);

    // Another proposer promised the joiner a higher ballot after the other
    // voters decided the rejoin. The protected copy itself is complete.
    std::atomic<bool> refused{false};
    RawstorObjectBallot first{};
    session->cmd_meta(RAWSTOR_MAGIC, 9, 0, syncing);
    server.read(
        "first rejoin SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
        [&](const void* data) {
            first = static_cast<const RawstorFrameSyncPropose*>(data)
                        ->payload.ballot;
            refused = true;
        }
    );
    auto promised = syncing;
    promised.promised = {100, 9};
    session->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 10, 0, false, promised
    );
    std::atomic<bool> rejoined{false};
    session->cmd_meta(RAWSTOR_MAGIC, 11, 0, promised);
    server.read(
        "retried rejoin SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
        [&](const void* data) {
            const auto& request =
                static_cast<const RawstorFrameSyncPropose*>(data)->payload;
            EXPECT_GT(request.ballot.counter, promised.promised.counter);
            EXPECT_EQ(request.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
            EXPECT_EQ(request.config.resync_owner, 0u);
            rejoined = true;
        }
    );
    auto final_meta = stale;
    final_meta.config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    session->cmd_sync_response(
        RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 12, 0, true, final_meta
    );
    session->cmd_leave(RAWSTOR_MAGIC, 13, 0);

    const std::string target =
        members.target(0) + "," + rawstor::tests::loc("ost", 8814) +
        "/00000000-0000-7000-8000-000000000115," + members.target(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!rejoined && std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(refused);
    if (refused) {
        EXPECT_LT(first.counter, promised.promised.counter);
    }
    EXPECT_TRUE(rejoined);
    object_close_clean(queue, object);
}

// Another writer decides a new configuration (here: it excludes the third
// member) while this one has the object open. This writer's next write is
// refused for its old epoch; it takes the decision over and writes to the
// members the decision names, instead of excluding the members that refused.
namespace {

/*
 * A three-member mirror with one acknowledged write, then a configuration
 * one epoch newer recorded on the first member alone: a writer that died
 * after its first accept. With `new_sync_id` the configuration starts a new
 * sync set, otherwise it keeps the current one, as the start of a resync or
 * a heal does.
 */
RawstorObjectMeta
seed_partial_decision(Queue& queue, const Members& members, bool new_sync_id) {
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    EXPECT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta before{};
    EXPECT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration partial = before.config;
    ++partial.config.epoch;
    if (new_sync_id) {
        memmove(
            &partial.config.sync_history[1], partial.config.sync_history,
            (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
        );
        partial.config.sync_history[0] = 0x5252525252525252ull;
    }
    partial.roles = {RAWSTOR_OBJECT_MEMBER_IN_SYNC};
    EXPECT_EQ(target_set_config(queue, members.target(0), partial), 0);
    return before;
}

} // namespace

// The members that missed an undecided configuration of the same sync set
// hold every acknowledged write: the set opens with all of them, and the
// next decision records them in-sync without a resync.
TEST(MirrorQuorumTest, partial_decision_of_the_same_sync_set_keeps_the_set) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f1");
    RawstorObjectMeta before = seed_partial_decision(queue, members, false);

    rawstor::tests::ScopedStderrCapture capture;
    RawstorObject* object = nullptr;
    int res = target_open(queue, members.target_all(), &object);
    std::string second = "second";
    if (res == 0) {
        object_write(queue, object, second.data(), second.size(), 16, 0);
        object_close_clean(queue, object);
    }
    std::string log = capture.take();
    ASSERT_EQ(res, 0) << log;
    EXPECT_EQ(log.find("Stale mirror member"), std::string::npos) << log;
    EXPECT_EQ(log.find("Mirror member degraded"), std::string::npos) << log;
    EXPECT_EQ(log.find("copying onto member"), std::string::npos) << log;

    RawstorObjectMeta first{};
    ASSERT_EQ(target_meta(queue, members.target(0), &first), 0);
    EXPECT_GT(first.config.epoch, before.config.epoch + 1);
    for (size_t i = 0; i < 3; ++i) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN) << i;
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_EQ(meta.config.epoch, first.config.epoch) << i;
        EXPECT_EQ(meta.config.sync_history[0], first.config.sync_history[0])
            << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(0, 5), "first") << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
}

// With a member out of reach the configuration may have been decided with
// it: the open is refused until the member is back, then the set opens whole.
TEST(MirrorQuorumTest, partial_decision_of_the_same_sync_set_waits_for_all) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f2");
    seed_partial_decision(queue, members, false);
    fs::path dir = members.dat(2).parent_path().parent_path().parent_path();
    fs::path offline = dir.string() + "-offline";
    fs::rename(dir, offline);

    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(queue, members.target_all(), &object), -ENOTCONN);

    fs::rename(offline, dir);
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta first{};
    ASSERT_EQ(target_meta(queue, members.target(0), &first), 0);
    for (size_t i = 0; i < 3; ++i) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_EQ(meta.config.epoch, first.config.epoch) << i;
        EXPECT_EQ(meta.config.sync_history[0], first.config.sync_history[0])
            << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
}

// A configuration of the same sync set a majority recorded was decided and
// may exclude the member that missed it: that one is resynced.
TEST(
    MirrorQuorumTest,
    decided_configuration_of_the_same_sync_set_resyncs_the_rest
) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f4");
    seed_partial_decision(queue, members, false);
    RawstorObjectMeta decided{};
    ASSERT_EQ(target_meta(queue, members.target(0), &decided), 0);
    rawstor::tests::Configuration majority = decided.config;
    majority.roles = {RAWSTOR_OBJECT_MEMBER_IN_SYNC};
    ASSERT_EQ(target_set_config(queue, members.target(1), majority), 0);

    rawstor::tests::ScopedStderrCapture capture;
    RawstorObject* object = nullptr;
    int res = target_open(queue, members.target_all(), &object);
    bool synced =
        res == 0 &&
        wait_member_config_synced(queue, members.target(0), members.target(2));
    if (res == 0) {
        object_close_clean(queue, object);
    }
    std::string log = capture.take();
    ASSERT_EQ(res, 0) << log;
    EXPECT_TRUE(synced) << log;
    EXPECT_NE(
        log.find("copying onto member: " + members.target(2)), std::string::npos
    ) << log;
}

// A configuration of a new sync set may have been decided by members out of
// reach, with writes the others missed: they are not trusted then.
TEST(MirrorQuorumTest, partial_decision_of_a_new_sync_set_excludes_the_others) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f3");
    seed_partial_decision(queue, members, true);

    rawstor::tests::ScopedStderrCapture capture;
    RawstorObject* object = nullptr;
    int res = target_open(queue, members.target_all(), &object);
    std::string log = capture.take();
    ASSERT_EQ(res, 0) << log;
    for (size_t i : {1, 2}) {
        EXPECT_NE(
            log.find(
                "Stale mirror member excluded from the set: " +
                members.target(i)
            ),
            std::string::npos
        ) << log;
    }
    object_close_clean(queue, object);
}

TEST(MirrorQuorumTest, write_takes_over_another_writers_decision) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d1");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    // The decision of the other writer, on a majority of the members.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    memmove(
        &decided.config.sync_history[1], decided.config.sync_history,
        (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
    );
    decided.config.sync_history[0] = 0x5151515151515151ull;
    decided.roles[2] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    ASSERT_EQ(target_set_config(queue, members.target(0), decided), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), decided), 0);

    rawstor::tests::ScopedStderrCapture capture;
    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);
    std::string log = capture.take();
    EXPECT_EQ(log.find("Mirror member degraded"), std::string::npos) << log;

    // This writer made no decision of its own, and wrote to the members the
    // other writer's decision names.
    for (size_t i : {0, 1}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_GE(meta.config.epoch, decided.config.epoch) << i;
        EXPECT_EQ(meta.config.sync_history[0], decided.config.sync_history[0])
            << i;
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        RawstorObjectMeta excluded{};
        ASSERT_EQ(target_meta(queue, members.target(2), &excluded), 0);
        EXPECT_LT(excluded.config.epoch, meta.config.epoch);
        EXPECT_EQ(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
    // The excluded member keeps its record. The first attempt of the write
    // may have reached it before the refusals came; it is resynced anyway.
    RawstorObjectMeta third{};
    ASSERT_EQ(target_meta(queue, members.target(2), &third), 0);
    EXPECT_EQ(third.config.epoch, before.config.epoch);
    EXPECT_EQ(third.config.sync_history[0], before.config.sync_history[0]);

    // The writes that follow need no second look at the register.
    std::string third_write = "third";
    object_write(queue, object, third_write.data(), third_write.size(), 32, 0);
    object_close_clean(queue, object);
}

// A read refused for another writer's epoch takes that writer's decision over
// and is served by the members it names.
TEST(MirrorQuorumTest, read_takes_over_another_writers_decision) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d8");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    // The other writer excludes the last member; the one reads prefer
    // records the decision and refuses the old epoch.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    ++decided.config.epoch;
    decided.config.sync_history[1] = decided.config.sync_history[0];
    decided.config.sync_history[0] = 0x5353535353535353ull;
    decided.roles.assign(3, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    decided.roles[2] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    for (size_t i : {0, 1}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }

    std::string data(first.size(), '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, first);
    object_close_clean(queue, object);
}

// A member this writer is excluding stays excluded when another writer's
// decision names it in-sync: its writes failed here, and none may be
// acknowledged without it in the set. The exclusion is recorded on top of the
// decision.
TEST(MirrorQuorumTest, pending_exclusion_survives_another_writers_decision) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d7");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // The last member is a scripted OST that answers as the copy it
    // replaces, and fails the second write.
    RawstorObjectMeta replaced{};
    ASSERT_EQ(target_meta(queue, members.target(2), &replaced), 0);
    RawstorFrameMetaPayload meta{};
    ASSERT_EQ(rawstor_frame_meta_encode(&meta, &replaced), 0);

    const std::string first = "first";
    const std::string second = "second";
    std::atomic<bool> injected(false);
    rawstor::tests::Configuration decided{};
    rawstor::tests::Server server(8760, 256);
    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
        // The dirty gate of the first write: a prepare and an accept.
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, meta);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 5, 0, meta);
        s.cmd_write(RAWSTOR_MAGIC, 7, first.size());
        // The second write reaches this member once the other two have it.
        // Before the member fails it, another writer decides a configuration
        // that names every member in-sync, on the other two.
        server.read(
            "second WRITE <<<", sizeof(RawstorFrameIO) + second.size(),
            [&](const void*) {
                for (int i = 0; i < 5000; ++i) {
                    if (read_file(members.dat(0)).substr(16, second.size()) ==
                            second &&
                        read_file(members.dat(1)).substr(16, second.size()) ==
                            second) {
                        break;
                    }
                    usleep(1000);
                }
                Queue other(16);
                RawstorObjectMeta before{};
                if (target_meta(other, members.target(0), &before) != 0) {
                    return;
                }
                decided = before.config;
                decided.roles.resize(3);
                std::fill(
                    decided.roles.begin(), decided.roles.end(),
                    RAWSTOR_OBJECT_MEMBER_IN_SYNC
                );
                ++decided.config.epoch;
                for (size_t i : {0, 1}) {
                    if (target_set_config(other, members.target(i), decided) !=
                        0) {
                        return;
                    }
                }
                injected = true;
            }
        );
        s.cmd_write_response(RAWSTOR_MAGIC, 8, -EINVAL);
    }

    std::string target = members.target(0) + "," + members.target(1) +
                         ("," + rawstor::tests::loc("ost", 8760) +
                          "/00000000-0000-7000-8000-0000000000d7");
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    object_write(queue, object, first.data(), first.size(), 0, 0);
    object_write(queue, object, second.data(), second.size(), 16, 0);
    ASSERT_TRUE(injected);
    object_close_clean(queue, object);

    for (size_t i : {0, 1}) {
        RawstorObjectMeta recorded{};
        ASSERT_EQ(target_meta(queue, members.target(i), &recorded), 0);
        EXPECT_EQ(recorded.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_GT(recorded.config.epoch, decided.config.epoch) << i;
    }
}

// A transition of this writer meets another writer's decision first: the
// dirty gate of its first write takes the decision over and records the set
// as it is decided, instead of replacing it with this writer's view of the
// chunk.
TEST(MirrorQuorumTest, dirty_gate_builds_on_another_writers_decision) {
    Queue queue(16);
    Members members(5, "00000000-0000-7000-8000-0000000000d2");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 5,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    // The other writer excludes the last member, deciding on a majority.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(1), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.config.sync_history[1] = decided.config.sync_history[0];
    decided.config.sync_history[0] = 0x5252525252525252ull;
    decided.roles.resize(5);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    decided.roles[4] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    for (size_t i : {1, 2, 3}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }

    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);
    object_close_clean(queue, object);

    for (size_t i : {1, 2, 3}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_GE(meta.config.epoch, decided.config.epoch) << i;
        EXPECT_EQ(meta.config.sync_history[0], decided.config.sync_history[0])
            << i;
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(0, first.size()), first);
        RawstorObjectMeta excluded{};
        ASSERT_EQ(target_meta(queue, members.target(4), &excluded), 0);
        EXPECT_LT(excluded.config.epoch, meta.config.epoch);
    }
    // Member 0 missed the other writer's epoch and requires resync too.
    RawstorObjectMeta missed{};
    ASSERT_EQ(target_meta(queue, members.target(0), &missed), 0);
    EXPECT_EQ(missed.config.epoch, before.config.epoch);
    RawstorObjectMeta last{};
    ASSERT_EQ(target_meta(queue, members.target(4), &last), 0);
    EXPECT_EQ(last.config.epoch, before.config.epoch);
}

// Another writer starts a resync onto the third member. This writer takes
// the decision over at its next write and duplicates its writes onto the
// member too, without a resync of its own to attach to.
TEST(MirrorResyncTest, write_duplicates_onto_another_writers_syncing_member) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d3");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.roles[2] = RAWSTOR_OBJECT_MEMBER_SYNCING;
    decided.config.resync_owner = 0x77;
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }

    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);

    for (size_t i : {0, 1, 2}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_GE(meta.config.epoch, decided.config.epoch) << i;
        EXPECT_EQ(
            meta.config.role, i == 2 ? RAWSTOR_OBJECT_MEMBER_SYNCING
                                     : RAWSTOR_OBJECT_MEMBER_IN_SYNC
        ) << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
    object_close_clean(queue, object);
}

namespace {

struct ScopedLease {
    ScopedLease(unsigned int probe, unsigned int lease) {
        RawstorOpts opts{};
        opts.mirror_probe_interval = probe;
        opts.mirror_resync_lease = lease;
        rawstor_opts_initialize(&opts);
    }
    ~ScopedLease() { rawstor_opts_initialize(nullptr); }
};

// Another writer has started a resync onto the third member, and this one
// has taken it over with its next write.
struct ForeignResync {
    Queue queue;
    Members members;
    RawstorObject* object = nullptr;
    rawstor::tests::Configuration decided{};

    ForeignResync(const char* uuid) : queue(16), members(3, uuid) {}

    void start(uint64_t owner = 0x77) {
        RawstorObjectSpec spec{
            .size = 1ull << 20,
            .width = 3,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
        ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
        std::string first = "first";
        object_write(queue, object, first.data(), first.size(), 0, 0);

        RawstorObjectMeta before{};
        ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
        decided = before.config;
        decided.roles.resize(3);
        std::fill(
            decided.roles.begin(), decided.roles.end(),
            RAWSTOR_OBJECT_MEMBER_IN_SYNC
        );
        ++decided.config.epoch;
        decided.roles[2] = RAWSTOR_OBJECT_MEMBER_SYNCING;
        decided.config.resync_owner = owner;
        for (size_t i : {0, 1, 2}) {
            ASSERT_EQ(
                target_set_config(queue, members.target(i), decided, i), 0
            );
        }
        std::string second = "second";
        object_write(queue, object, second.data(), second.size(), 16, 0);
    }

    // The owner advances its renewal counter before recording the value.
    void renew() {
        ++decided.config.resync_renewal;
        for (size_t i : {0, 1}) {
            ASSERT_EQ(
                target_set_config(queue, members.target(i), decided, i), 0
            );
        }
    }

    bool excluded() {
        RawstorObjectMeta meta{};
        if (target_meta(queue, members.target(0), &meta) != 0) {
            return false;
        }
        RawstorObjectMeta old{};
        if (target_meta(queue, members.target(2), &old) != 0) {
            return false;
        }
        return old.config.epoch < meta.config.epoch &&
               meta.config.resync_owner == 0 &&
               meta.config.epoch > decided.config.epoch;
    }

    bool wait_excluded(int tenths_of_a_second) {
        for (int i = 0; i < tenths_of_a_second * 10 && !excluded(); ++i) {
            rawio_wait_timeout(queue, 10);
        }
        return excluded();
    }
};

} // namespace

// The writer that runs a resync is gone: it never renews the register. Once
// the lease is over, a writer that duplicates onto the member for it
// excludes the member.
TEST(MirrorResyncTest, silent_foreign_resync_is_released_after_the_lease) {
    ScopedLease lease(50, 300);
    ForeignResync f("00000000-0000-7000-8000-0000000000d4");
    f.start();
    EXPECT_FALSE(f.excluded());
    EXPECT_TRUE(f.wait_excluded(50));

    // The writer goes on without the member.
    std::string third = "third";
    object_write(f.queue, f.object, third.data(), third.size(), 32, 0);
    object_close_clean(f.queue, f.object);
}

TEST(MirrorResyncTest, an_idle_writer_observes_a_completed_foreign_resync) {
    for (bool stale_source : {false, true}) {
        SCOPED_TRACE(stale_source);
        ScopedLease lease(10, 30000);
        ForeignResync f("00000000-0000-7000-8000-00000000010a");
        f.start();
        auto queue = rawio::Queue::create(16);
        auto finish = [&]<typename T>(rawstd::Task<T> task) -> T {
            while (!task.done()) {
                queue->wait();
            }
            return task.get();
        };
        auto locations = rawstd::URI::uriv(f.members.target_all().c_str());
        for (auto& location : locations) {
            const std::string target = location.str();
            location = rawstd::URI(target.substr(0, target.rfind('/')));
        }
        RawstdUUID id{};
        ASSERT_EQ(
            rawstd_uuid_from_string(
                &id, "00000000-0000-7000-8000-00000000010a"
            ),
            0
        );
        auto observer =
            finish(rawstor::Chunk::create(*queue, locations, id, 0, 0, {}));
        EXPECT_FALSE(observer->member_in_sync(locations[2]));

        ++f.decided.config.epoch;
        f.decided.config.resync_owner = 0;
        f.decided.roles[2] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        // Publishing must not drive either open writer's background work.
        Queue publisher(16);
        for (size_t i = stale_source ? 1 : 0; i < 3; ++i) {
            ASSERT_EQ(
                target_set_config(publisher, f.members.target(i), f.decided, i),
                0
            );
        }
        const auto until =
            std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!observer->member_in_sync(locations[2]) &&
               std::chrono::steady_clock::now() < until) {
            queue->wait_timeout(20);
        }
        EXPECT_TRUE(observer->member_in_sync(locations[2]));
        finish(observer->close());
        object_close_clean(f.queue, f.object);
    }
}

TEST(MirrorResyncTest, other_writers_cannot_renew_a_dead_resync_owner) {
    ScopedLease lease(20, 200);
    ForeignResync f("00000000-0000-7000-8000-00000000010e");
    // target_set_config publishes under proposer 7, not this owner's prefix.
    f.start(0x10077);
    bool released = false;
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < until) {
        RawstorObjectMeta current{};
        ASSERT_EQ(target_meta(f.queue, f.members.target(0), &current), 0);
        if (current.config.resync_owner != f.decided.config.resync_owner) {
            released = true;
            break;
        }
        for (size_t i = 0; i < 3; ++i) {
            const auto res =
                target_set_config(f.queue, f.members.target(i), f.decided, i);
            EXPECT_TRUE(res == 0 || res == -EAGAIN) << res;
        }
        rawio_wait_timeout(f.queue, 30);
    }
    EXPECT_TRUE(released);
    object_close_clean(f.queue, f.object);
}

TEST(
    MirrorResyncTest, a_partial_final_renewal_can_expire_beside_a_stale_source
) {
    ScopedLease lease(20, 200);
    ForeignResync f("00000000-0000-7000-8000-00000000010f");
    f.start();
    ASSERT_EQ(target_set_config(f.queue, f.members.target(0), f.decided, 0), 0);
    auto last = f.decided;
    ++last.config.resync_renewal;
    // The higher ballot and final heartbeat reached only the second source.
    for (int i = 0; i < 2; ++i) {
        ASSERT_EQ(target_set_config(f.queue, f.members.target(1), last, 1), 0);
    }
    EXPECT_TRUE(f.wait_excluded(50));
    object_close_clean(f.queue, f.object);
}

TEST(
    MirrorResyncTest, a_partial_renewal_can_expire_after_its_only_holder_fails
) {
    ScopedLease lease(20, 200);
    Queue queue(16);
    Members members(5, "00000000-0000-7000-8000-000000000114");
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 5;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    const std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration copying = before.config;
    ++copying.config.epoch;
    copying.config.resync_owner = 0x77;
    copying.roles.assign(5, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    copying.roles[4] = RAWSTOR_OBJECT_MEMBER_SYNCING;
    for (size_t i = 0; i < 5; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(i), copying, i), 0);
    }
    auto last = copying;
    ++last.config.resync_renewal;
    ASSERT_EQ(target_set_config(queue, members.target(0), last, 0), 0);

    // The short open observes the partial renewal without publishing it.
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_close_clean(queue, object);
    RawstorObjectMeta partial{};
    ASSERT_EQ(target_meta(queue, members.target(0), &partial), 0);
    ASSERT_EQ(partial.config.resync_renewal, last.config.resync_renewal);
    for (size_t i = 1; i < 4; ++i) {
        RawstorObjectMeta older{};
        ASSERT_EQ(target_meta(queue, members.target(i), &older), 0);
        ASSERT_EQ(older.config.resync_owner, copying.config.resync_owner);
        ASSERT_EQ(older.config.resync_renewal, copying.config.resync_renewal);
    }
    members.drop(0);

    // The cached renewal is now old enough to expire, but the surviving
    // quorum carries the earlier marker. It must receive a fresh lease wait.
    const auto expired_at =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    while (std::chrono::steady_clock::now() < expired_at) {
        rawio_wait_timeout(queue, 10);
    }
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    RawstorObjectMeta current{};
    ASSERT_EQ(target_meta(queue, members.target(1), &current), 0);
    EXPECT_EQ(current.config.resync_owner, copying.config.resync_owner);

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        ASSERT_EQ(target_meta(queue, members.target(1), &current), 0);
        if (current.config.resync_owner == 0) {
            break;
        }
        rawio_wait_timeout(queue, 10);
    } while (std::chrono::steady_clock::now() < until);
    EXPECT_EQ(current.config.resync_owner, 0u);
    EXPECT_GT(current.config.epoch, copying.config.epoch);
    object_close_clean(queue, object);
}

// A resync that renews itself within the lease is left alone.
TEST(MirrorResyncTest, renewed_foreign_resync_is_not_released) {
    ScopedLease lease(50, 300);
    ForeignResync f("00000000-0000-7000-8000-0000000000d5");
    f.start();
    for (int i = 0; i < 20; ++i) {
        f.renew();
        rawio_wait_timeout(f.queue, 50);
    }
    EXPECT_FALSE(f.excluded());
    EXPECT_TRUE(f.wait_excluded(50));
    object_close_clean(f.queue, f.object);
}

// The writer that runs a resync closes before it ends: the register is left
// without a resync nobody runs, and the member is excluded.
TEST(MirrorResyncTest, closing_the_writer_releases_its_resync) {
    ScopedNoCloseWait no_close_wait;
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d6");
    RawstorObjectSpec spec{
        .size = 256ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);
    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    // The register names the member syncing, with this writer as the owner.
    RawstorObjectMeta meta{};
    bool running = false;
    for (int i = 0; i < 2000 && !running; ++i) {
        rawio_wait_timeout(queue, 1);
        running = target_meta(queue, members.target(0), &meta) == 0 &&
                  meta.config.resync_owner != 0;
    }
    ASSERT_TRUE(running);
    uint64_t epoch = meta.config.epoch;

    EXPECT_EQ(object_close(queue, object), 0);

    ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(meta.config.resync_owner, 0u);
    EXPECT_GT(meta.config.epoch, epoch);
}

// The writer that runs a resync renews the register on a timer of its own:
// a write to the member that takes longer than the lease does not make the
// other writers take the resync for dead.
void renew_resync_while_copy_pending(bool contend) {
    SCOPED_TRACE(contend);
    ScopedLease lease(60000, 300);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d8");
    RawstorObjectSpec spec{
        .size = 4096,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

    // The second member is a scripted OST holding a stale copy, which takes
    // three leases to answer the copy.
    std::atomic<bool> answered(false);
    std::atomic<bool> copy_pending(false);
    rawstor::tests::Server server(8814, 256);
    RawstorFrameMetaPayload stale = {
        .account_id = {},
        .size = spec.size,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 3,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 1,
                .sync_history = {0x2222222222222222ull},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .resync_renewal = 0,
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
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
        RawstorFrameMetaPayload syncing = stale;
        syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;

        s.cmd_meta(RAWSTOR_MAGIC, 5, 0, stale);
        s.cmd_sync_accept_request();
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 6, 0, true, syncing
        );
        server.read(
            "WRITE_ZEROES <<<", sizeof(RawstorFrameIO),
            [&answered, &copy_pending](const void*) {
                copy_pending = true;
                usleep(900 * 1000);
                answered = true;
            }
        );
        s.cmd_write_zeroes_response(RAWSTOR_MAGIC, 7, spec.size);
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
        // The rejoin is refused, which ends the test's resync.
        s.cmd_meta(RAWSTOR_MAGIC, 9, 0, stale);
        s.cmd_sync_accept_request();
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 10, 0, false, stale
        );
    }

    std::string target = members.target(0) +
                         ("," + rawstor::tests::loc("ost", 8814) +
                          "/00000000-0000-7000-8000-0000000000d8,") +
                         members.target(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    // While the member does not answer, the register keeps being decided.
    std::set<uint64_t> ballots;
    std::set<uint32_t> renewals;
    std::set<uint64_t> epochs;
    bool contended = false;
    for (int i = 0; i < 500 && !answered; ++i) {
        rawio_wait_timeout(queue, 10);
        RawstorObjectMeta meta{};
        if (target_meta(queue, members.target(0), &meta) == 0 &&
            meta.config.resync_owner != 0) {
            ballots.insert(meta.accepted.counter);
            renewals.insert(meta.config.resync_renewal);
            epochs.insert(meta.config.epoch);
            if (contend && !contended && copy_pending) {
                rawstor::tests::Configuration copying = meta.config;
                copying.roles = {
                    RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                    RAWSTOR_OBJECT_MEMBER_SYNCING, RAWSTOR_OBJECT_MEMBER_IN_SYNC
                };
                // One source accepting a foreign ballot forces the owner
                // through PREPARE; a renewal may win the other source's race.
                for (size_t member : {0, 2}) {
                    const auto res = target_set_config(
                        queue, members.target(member), copying, member
                    );
                    EXPECT_TRUE(res == 0 || res == -EAGAIN) << res;
                    contended = contended || res == 0;
                }
            }
        }
    }
    if (contend) {
        EXPECT_TRUE(contended);
        EXPECT_EQ(epochs.size(), 1u);
    }
    EXPECT_TRUE(answered);
    EXPECT_GE(ballots.size(), 4u);
    EXPECT_GE(renewals.size(), 4u);

    for (int i = 0; i < 500; ++i) {
        rawio_wait_timeout(queue, 10);
        RawstorObjectMeta meta{};
        if (target_meta(queue, members.target(0), &meta) == 0 &&
            meta.config.resync_owner == 0) {
            break;
        }
    }
    object_close_clean(queue, object);
}

TEST(MirrorResyncTest, resync_renews_the_register_while_a_write_is_pending) {
    renew_resync_while_copy_pending(false);
}

TEST(MirrorResyncTest, a_competing_ballot_does_not_restart_the_owners_copy) {
    renew_resync_while_copy_pending(true);
}

// A resync whose register cannot be renewed for a whole lease ends: the
// other writers take it for dead by then and exclude the member, so the
// owner does not go on copying.
TEST(MirrorResyncTest, resync_ends_when_its_lease_cannot_be_renewed) {
    ScopedLease lease(60000, 200);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000d9");
    RawstorObjectSpec spec{
        .size = 4096,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), fresh), 0);

    // The second member is in sync and scripted: it takes the start of the
    // resync and fails the next request, so the register cannot be decided
    // again.
    RawstorObjectMeta replaced{};
    ASSERT_EQ(target_meta(queue, members.target(1), &replaced), 0);
    RawstorFrameMetaPayload meta{};
    ASSERT_EQ(rawstor_frame_meta_encode(&meta, &replaced), 0);
    rawstor::tests::Server in_sync(8815, 256);
    {
        rawstor::tests::Session s(in_sync);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, meta);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 5, 0, meta);
        s.cmd_meta(RAWSTOR_MAGIC, 7, 0, meta);
        s.cmd_sync_accept_request();
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 8, -EINVAL, false, meta
        );
        // Whatever the close asks of it.
        s.cmd_flush(RAWSTOR_MAGIC, 9, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 10, 0);
    }

    // The third member is the one brought back, and scripted too: it takes
    // many leases to answer the copy.
    rawstor::tests::Server syncing_server(8816, 256);
    RawstorFrameMetaPayload stale = meta;
    stale.config = {};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    RawstorFrameMetaPayload syncing = stale;
    syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;

    {
        rawstor::tests::Session s(syncing_server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
        s.cmd_meta(RAWSTOR_MAGIC, 5, 0, stale);
        s.cmd_sync_accept_request();
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 6, 0, true, syncing
        );
        syncing_server.read(
            "WRITE_ZEROES <<<", sizeof(RawstorFrameIO),
            [](const void*) { usleep(1500 * 1000); }
        );
        s.cmd_write_zeroes_response(RAWSTOR_MAGIC, 7, spec.size);
    }

    std::string target = members.target(0) +
                         ("," + rawstor::tests::loc("ost", 8815) +
                          "/00000000-0000-7000-8000-0000000000d9,") +
                         (rawstor::tests::loc("ost", 8816) +
                          "/00000000-0000-7000-8000-0000000000d9");
    rawstor::tests::ScopedStderrCapture capture;
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    // The copy keeps the queue busy: wait by the clock, not by the number of
    // times it is driven.
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(1000);
    while (std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_EQ(object_close(queue, object), 0);
    std::string log = capture.take();
    EXPECT_NE(
        log.find("could not be renewed for a whole lease, ending the resync"),
        std::string::npos
    ) << log;
}

namespace {

// A writer that wrote the copy of one member and vanished: the copy is LOST
// and holds a write no other copy has.
void vanished_writer(
    Queue& queue, Members& members, size_t member, uint64_t offset,
    const std::string& data
) {
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target(member), &object), 0);
    object_write(queue, object, data.data(), data.size(), offset, 0);
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* d) {
                return rawstor_object_abandon(object, cb, d);
            }
        ),
        0
    );
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(member), &meta), 0);
    ASSERT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
}

// Whether no member of the set is LOST and every copy holds what the first
// one does.
bool healed(Queue& queue, Members& members, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        RawstorObjectMeta meta{};
        if (target_meta(queue, members.target(i), &meta) != 0 ||
            meta.state == RAWSTOR_OBJECT_SYNC_STATE_LOST ||
            meta.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC) {
            return false;
        }
        if (i > 0 && read_file(members.dat(i)) != read_file(members.dat(0))) {
            return false;
        }
    }
    return true;
}

} // namespace

// A writer vanished while this one goes on, and left a copy LOST with a write
// no other copy has. It is repaired under HEALING while the writer goes on,
// retaining its vote until completion clears its own LOST.
TEST(MirrorResyncTest, writer_goes_on_while_a_vanished_writers_copy_is_healed) {
    ScopedLease lease(50, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e1");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    vanished_writer(queue, members, 1, 4096, "unacknowledged");
    ASSERT_NE(read_file(members.dat(1)), read_file(members.dat(0)));

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 3));

    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);
    object_close_clean(queue, object);
}

TEST(MirrorResyncTest, healing_copy_cannot_serve_reads_after_reopen) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000eb");
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const std::string expected = "trusted";
    object_write(queue, writer, expected.data(), expected.size(), 0, 0);
    object_close_clean(queue, writer);
    object_write_single(queue, members.target(0), "damaged", 7, 0);
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    rawstor::tests::Configuration config = meta.config;
    ++config.config.epoch;
    config.roles.resize(2);
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_HEALING;
    config.roles[1] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    config.config.resync_owner = 0x77;
    for (size_t member : {0, 1}) {
        ASSERT_EQ(
            target_set_config(queue, members.target(member), config, member), 0
        );
    }
    RawstorObject* reader = nullptr;
    ASSERT_EQ(
        target_open(queue, members.target_all(), &reader, RAWSTOR_READONLY), 0
    );
    std::string data(expected.size(), '\0');
    object_read(queue, reader, data.data(), data.size(), 0);
    EXPECT_EQ(data, expected);
    object_close_clean(queue, reader);
}

TEST(MirrorResyncTest, a_healing_member_is_not_ready_for_a_membership_change) {
    ScopedLease lease(30000, 30000);
    Queue publisher(16);
    const char* const uuid = "00000000-0000-7000-8000-000000000116";
    Members members(2, uuid);
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(publisher, members.target_all(), spec), 0);
    RawstorObject* seeded = nullptr;
    ASSERT_EQ(target_open(publisher, members.target_all(), &seeded), 0);
    const std::string expected = "trusted";
    object_write(publisher, seeded, expected.data(), expected.size(), 0, 0);
    object_close_clean(publisher, seeded);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(publisher, members.target(1), &meta), 0);
    rawstor::tests::Configuration config = meta.config;
    ++config.config.epoch;
    config.roles = {
        RAWSTOR_OBJECT_MEMBER_HEALING, RAWSTOR_OBJECT_MEMBER_IN_SYNC
    };
    config.config.resync_owner = 0x77;
    auto publish = [&] {
        for (size_t i = 0; i < 2; ++i) {
            EXPECT_EQ(
                target_set_config(publisher, members.target(i), config, i), 0
            );
        }
    };
    publish();

    auto queue = rawio::Queue::create(16);
    auto finish = [&]<typename T>(rawstd::Task<T> task) -> T {
        while (!task.done()) {
            queue->wait();
        }
        return task.get();
    };
    auto locations = rawstd::URI::uriv(members.target_all().c_str());
    for (auto& location : locations) {
        const std::string target = location.str();
        location = rawstd::URI(target.substr(0, target.rfind('/')));
    }
    RawstdUUID id{};
    ASSERT_EQ(rawstd_uuid_from_string(&id, uuid), 0);
    auto open = [&] {
        return finish(
            rawstor::Chunk::create(
                *queue, locations, id, 0, RAWSTOR_READONLY, {}
            )
        );
    };
    auto chunk = open();
    EXPECT_FALSE(chunk->member_in_sync(locations[0]));
    EXPECT_TRUE(chunk->member_in_sync(locations[1]));
    finish(chunk->close());

    ++config.config.epoch;
    config.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    config.config.resync_owner = 0;
    publish();
    chunk = open();
    EXPECT_TRUE(chunk->member_in_sync(locations[0]));
    EXPECT_TRUE(chunk->member_in_sync(locations[1]));
    finish(chunk->close());
}

TEST(MirrorResyncTest, an_unhealed_member_is_not_ready_immediately_after_open) {
    ScopedLease restore(30000, 30000);
    RawstorOpts opts{};
    opts.mirror_probe_interval = 30000;
    opts.mirror_resync_lease = 30000;
    opts.copy_rate = 1024;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    Queue publisher(16);
    const char* const uuid = "00000000-0000-7000-8000-000000000117";
    Members members(2, uuid);
    RawstorObjectSpec spec{};
    spec.size = 1ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(publisher, members.target_all(), spec), 0);
    RawstorObject* seeded = nullptr;
    ASSERT_EQ(target_open(publisher, members.target_all(), &seeded), 0);
    const std::string expected = "trusted";
    object_write(publisher, seeded, expected.data(), expected.size(), 0, 0);
    object_close_clean(publisher, seeded);
    vanished_writer(publisher, members, 0, 4096, "unacknowledged");

    auto queue = rawio::Queue::create(16);
    auto finish = [&]<typename T>(rawstd::Task<T> task) -> T {
        while (!task.done()) {
            queue->wait();
        }
        return task.get();
    };
    auto locations = rawstd::URI::uriv(members.target_all().c_str());
    for (auto& location : locations) {
        const std::string target = location.str();
        location = rawstd::URI(target.substr(0, target.rfind('/')));
    }
    RawstdUUID id{};
    ASSERT_EQ(rawstd_uuid_from_string(&id, uuid), 0);
    auto chunk =
        finish(rawstor::Chunk::create(*queue, locations, id, 0, 0, {}));
    EXPECT_FALSE(chunk->member_in_sync(locations[0]));
    EXPECT_TRUE(chunk->member_in_sync(locations[1]));
    finish(chunk->close(false));
}

TEST(MirrorResyncTest, closing_a_healer_preserves_the_two_member_quorum) {
    ScopedLease restore(50, 300);
    RawstorOpts opts{};
    opts.mirror_probe_interval = 50;
    opts.mirror_resync_lease = 300;
    opts.copy_rate = 1024;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ec");
    RawstorObjectSpec spec{};
    spec.size = 6ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const std::string expected = "acknowledged";
    object_write(queue, writer, expected.data(), expected.size(), 0, 0);
    vanished_writer(queue, members, 1, 4096, "unacknowledged");
    RawstorObjectMeta meta{};
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        rawio_wait_timeout(queue, 10);
        ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    } while (meta.config.role != RAWSTOR_OBJECT_MEMBER_HEALING &&
             std::chrono::steady_clock::now() < until);
    ASSERT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
    object_close_clean(queue, writer);
    ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
    opts.copy_rate = 0;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    object_write(queue, writer, expected.data(), expected.size(), 16, 0);
    const auto recovered =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!healed(queue, members, 2) &&
           std::chrono::steady_clock::now() < recovered) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 2));
    object_close_clean(queue, writer);
}

// A healer that closes cleanly releases its heal: the next open restarts it
// without waiting out the lease.
TEST(MirrorResyncTest, a_heal_released_by_close_restarts_at_the_next_open) {
    ScopedLease restore(50, 30000);
    RawstorOpts opts{};
    opts.mirror_probe_interval = 50;
    opts.mirror_resync_lease = 30000;
    opts.copy_rate = 1024;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ed");
    RawstorObjectSpec spec{};
    spec.size = 6ull << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const std::string expected = "acknowledged";
    object_write(queue, writer, expected.data(), expected.size(), 0, 0);
    vanished_writer(queue, members, 1, 4096, "unacknowledged");
    RawstorObjectMeta meta{};
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        rawio_wait_timeout(queue, 10);
        ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    } while (meta.config.role != RAWSTOR_OBJECT_MEMBER_HEALING &&
             std::chrono::steady_clock::now() < until);
    ASSERT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
    EXPECT_NE(meta.config.resync_owner, 0u);
    object_close_clean(queue, writer);
    ASSERT_EQ(target_meta(queue, members.target(1), &meta), 0);
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
    EXPECT_EQ(meta.config.resync_owner, 0u);

    opts.copy_rate = 0;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const auto recovered =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!healed(queue, members, 2) &&
           std::chrono::steady_clock::now() < recovered) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 2));
    object_close_clean(queue, writer);
}

TEST(MirrorResyncTest, healing_preserves_the_two_member_write_quorum) {
    ScopedLease lease(50, 30000);
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ea");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    vanished_writer(queue, members, 1, 4096, "unacknowledged");
    ASSERT_NE(read_file(members.dat(1)), read_file(members.dat(0)));

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!healed(queue, members, 2) &&
           std::chrono::steady_clock::now() < until) {
        object_write(queue, object, first.data(), first.size(), 16, 0);
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 2));
    RawstorObjectMeta after{};
    ASSERT_EQ(target_meta(queue, members.target(1), &after), 0);
    EXPECT_EQ(after.config.sync_history[0], before.config.sync_history[0]);
    EXPECT_GE(after.config.epoch, before.config.epoch + 2);

    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);
    object_close_clean(queue, object);
}

// The writer wrote every copy before it vanished: all are LOST. They are
// healed one at a time, so that two of the three stay in the set, and the
// first one last.
TEST(MirrorResyncTest, every_copy_of_a_vanished_writer_is_healed_in_turn) {
    ScopedLease lease(50, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e2");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    vanished_writer(queue, members, 0, 4096, "from the first");
    vanished_writer(queue, members, 1, 8192, "from the second");
    vanished_writer(queue, members, 2, 12288, "from the third");

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 3));
    object_close_clean(queue, object);
}

// Two writers find the same LOST copy: the other one excluded it first. This
// writer takes the decision over and does not exclude it again.
TEST(
    MirrorResyncTest, a_lost_copy_another_writer_excluded_is_not_excluded_twice
) {
    ScopedLease lease(300, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e3");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    vanished_writer(queue, members, 1, 4096, "unacknowledged");

    // The other writer's decision: the LOST copy is out. The two members
    // that stay take it.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.config.sync_history[1] = decided.config.sync_history[0];
    decided.config.sync_history[0] = 0x6161616161616161ull;
    ASSERT_EQ(decided.roles.size(), 3u);
    decided.roles[1] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    ASSERT_EQ(target_set_config(queue, members.target(0), decided), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), decided), 0);

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 3));

    // The decision, the start of the resync, the rejoin: nothing else moved
    // the register.
    RawstorObjectMeta after{};
    ASSERT_EQ(target_meta(queue, members.target(0), &after), 0);
    EXPECT_GE(after.config.epoch, decided.config.epoch + 2);
    object_close_clean(queue, object);
}

// A writer finds a LOST copy while the other writer has taken another copy
// out: excluding this one too would leave one copy of three. It waits, and
// the copies are healed one after the other, never two out at once.
TEST(MirrorResyncTest, heal_waits_while_another_copy_is_out) {
    ScopedLease lease(100, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e4");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    vanished_writer(queue, members, 1, 4096, "unacknowledged");

    // The other writer's decision: the last copy is out.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.config.sync_history[1] = decided.config.sync_history[0];
    decided.config.sync_history[0] = 0x6262626262626262ull;
    decided.roles[2] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    ASSERT_EQ(target_set_config(queue, members.target(0), decided), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), decided), 0);

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
        // Acknowledged writes require the data quorum throughout recovery.
        object_write(queue, object, first.data(), first.size(), 0, 0);
    }
    EXPECT_TRUE(healed(queue, members, 3));

    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);
    object_close_clean(queue, object);
}

// A writer that runs no resync takes another writer's over at its first
// write: the dirty gate it passes on top of the decision keeps the owner the
// register names.
TEST(MirrorResyncTest, dirty_gate_keeps_the_owner_of_another_writers_resync) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e5");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.roles[2] = RAWSTOR_OBJECT_MEMBER_SYNCING;
    decided.config.resync_owner = 0x77;
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }

    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    for (size_t i : {0, 1}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_GE(meta.config.epoch, decided.config.epoch) << i;
        EXPECT_EQ(
            meta.config.role, i == 2 ? RAWSTOR_OBJECT_MEMBER_SYNCING
                                     : RAWSTOR_OBJECT_MEMBER_IN_SYNC
        ) << i;
        EXPECT_EQ(meta.config.resync_owner, 0x77u) << i;
    }
    object_close_clean(queue, object);
}

void open_during_foreign_resync(bool renew_after_open) {
    SCOPED_TRACE(renew_after_open);
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000df");
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* seeded = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &seeded), 0);
    const std::string first = "first";
    object_write(queue, seeded, first.data(), first.size(), 0, 0);
    object_close_clean(queue, seeded);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration copying = before.config;
    ++copying.config.epoch;
    copying.config.resync_owner = 0x77;
    copying.config.resync_renewal = 3;
    copying.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_IN_SYNC,
        RAWSTOR_OBJECT_MEMBER_SYNCING
    };
    for (size_t i = 0; i < 3; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(i), copying, i), 0);
    }

    RawstorObject* follower = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &follower), 0);
    if (renew_after_open) {
        ++copying.config.resync_renewal;
        // Renew on the sources while the target retains its earlier ballot.
        for (size_t i : {0, 1}) {
            ASSERT_EQ(
                target_set_config(queue, members.target(i), copying, i), 0
            );
        }
    }
    const std::string second = "second";
    object_write(queue, follower, second.data(), second.size(), 16, 0);
    for (size_t i = 0; i < 3; ++i) {
        RawstorObjectMeta after{};
        ASSERT_EQ(target_meta(queue, members.target(i), &after), 0);
        EXPECT_EQ(after.config.resync_owner, copying.config.resync_owner) << i;
        EXPECT_EQ(after.config.resync_renewal, copying.config.resync_renewal)
            << i;
        EXPECT_EQ(after.config.role, copying.roles[i]) << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
    object_close_clean(queue, follower);
}

TEST(MirrorResyncTest, an_open_during_a_foreign_resync_keeps_its_owner) {
    open_during_foreign_resync(false);
}

TEST(MirrorResyncTest, an_unrelated_decision_preserves_a_newer_owner_renewal) {
    open_during_foreign_resync(true);
}

void follow_newer_foreign_resync(bool renew_sources) {
    SCOPED_TRACE(renew_sources);
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000df");
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 3;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* follower = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &follower), 0);
    const std::string first = "first";
    object_write(queue, follower, first.data(), first.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration copying = before.config;
    ++copying.config.epoch;
    copying.config.resync_owner = 0x77;
    copying.config.resync_renewal = 3;
    copying.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_IN_SYNC,
        RAWSTOR_OBJECT_MEMBER_SYNCING
    };
    for (size_t i = 0; i < 3; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(i), copying, i), 0);
    }
    if (renew_sources) {
        ++copying.config.resync_renewal;
    }
    for (size_t i : {0, 1}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), copying, i), 0);
    }

    const std::string second = "second";
    object_write(queue, follower, second.data(), second.size(), 16, 0);
    for (size_t i = 0; i < 3; ++i) {
        RawstorObjectMeta after{};
        ASSERT_EQ(target_meta(queue, members.target(i), &after), 0);
        EXPECT_EQ(after.config.resync_owner, copying.config.resync_owner) << i;
        EXPECT_EQ(after.config.resync_renewal, copying.config.resync_renewal)
            << i;
        EXPECT_EQ(after.config.role, copying.roles[i]) << i;
        EXPECT_EQ(read_file(members.dat(i)).substr(16, second.size()), second)
            << i;
    }
    object_close_clean(queue, follower);
}

TEST(
    MirrorResyncTest, a_newer_foreign_resync_keeps_a_target_on_an_older_ballot
) {
    follow_newer_foreign_resync(false);
}

TEST(
    MirrorResyncTest, a_newer_foreign_resync_keeps_a_target_on_an_older_renewal
) {
    follow_newer_foreign_resync(true);
}

TEST(MirrorResyncTest, a_new_writer_restarts_a_silent_foreign_resync) {
    ScopedLease lease(20, 200);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-00000000010d");
    RawstorObjectSpec spec{};
    spec.size = 1 << 20;
    spec.width = 2;
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* seeded = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &seeded), 0);
    const std::string first = "first";
    object_write(queue, seeded, first.data(), first.size(), 0, 0);
    object_close_clean(queue, seeded);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration copying = before.config;
    ++copying.config.epoch;
    copying.config.resync_owner = 0x77;
    copying.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_SYNCING,
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    };
    for (size_t i = 0; i < 3; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(i), copying, i), 0);
    }

    RawstorObject* follower = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &follower), 0);
    const std::string second = "second";
    object_write(queue, follower, second.data(), second.size(), 16, 0);
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    RawstorObjectMeta rejoined{};
    do {
        ASSERT_EQ(target_meta(queue, members.target(1), &rejoined), 0);
        if (rejoined.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
            rejoined.config.resync_owner == 0) {
            break;
        }
        rawio_wait_timeout(queue, 20);
    } while (std::chrono::steady_clock::now() < until);
    EXPECT_EQ(rejoined.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(rejoined.config.resync_owner, 0u);
    EXPECT_EQ(read_file(members.dat(1)).substr(16, second.size()), second);
    object_close_clean(queue, follower);
}

void short_lived_writers(bool renew, bool immediate_close = false) {
    SCOPED_TRACE(renew);
    SCOPED_TRACE(immediate_close);
    // Every session ends before the first periodic probe.
    ScopedLease lease(10000, 300);
    ForeignResync f(
        immediate_close ? (renew ? "00000000-0000-7000-8000-000000000113"
                                 : "00000000-0000-7000-8000-000000000112")
                        : (renew ? "00000000-0000-7000-8000-000000000111"
                                 : "00000000-0000-7000-8000-000000000110")
    );
    f.start();
    object_close_clean(f.queue, f.object);
    bool rejoined = false;
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < until) {
        if (renew) {
            RawstorObjectMeta current{};
            ASSERT_EQ(target_meta(f.queue, f.members.target(0), &current), 0);
            ASSERT_EQ(
                current.config.resync_owner, f.decided.config.resync_owner
            );
            auto heartbeat = f.decided;
            heartbeat.config = current.config;
            ++heartbeat.config.resync_renewal;
            for (size_t i = 0; i < 3; ++i) {
                ASSERT_EQ(
                    target_set_config(
                        f.queue, f.members.target(i), heartbeat, i
                    ),
                    0
                );
            }
        }
        ASSERT_EQ(target_open(f.queue, f.members.target_all(), &f.object), 0);
        if (!immediate_close) {
            const std::string data = "after";
            object_write(f.queue, f.object, data.data(), data.size(), 32, 0);
            const auto close_at = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(80);
            while (std::chrono::steady_clock::now() < close_at) {
                rawio_wait_timeout(f.queue, 10);
            }
        }
        object_close_clean(f.queue, f.object);
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(f.queue, f.members.target(2), &meta), 0);
        if (meta.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
            meta.config.resync_owner == 0) {
            rejoined = true;
            break;
        }
    }
    EXPECT_EQ(rejoined, !renew);
    if (rejoined) {
        EXPECT_EQ(
            read_file(f.members.dat(2))
                .substr(immediate_close ? 16 : 32, immediate_close ? 6 : 5),
            immediate_close ? "second" : "after"
        );
    }
}

TEST(MirrorResyncTest, short_lived_writers_share_a_foreign_resync_observation) {
    short_lived_writers(false);
}

TEST(MirrorResyncTest, short_lived_writers_do_not_expire_an_owner_that_renews) {
    short_lived_writers(true);
}

TEST(
    MirrorResyncTest, immediate_close_does_not_discard_every_lease_observation
) {
    short_lived_writers(false, true);
}

TEST(MirrorResyncTest, immediate_close_preserves_an_owner_that_renews) {
    short_lived_writers(true, true);
}

// The writer that heals a LOST copy vanishes in the middle: the copy is
// syncing under its name and nobody sweeps. Another writer that goes on
// restarts the heal once the lease is over, keeping the copy in the quorum.
TEST(MirrorResyncTest, a_vanished_healer_is_replaced_by_a_writer_that_goes_on) {
    ScopedLease lease(2000, 300);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e6");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    vanished_writer(queue, members, 1, 4096, "unacknowledged");

    // The healer got as far as the start of the resync, under its name, and
    // is gone.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.roles[1] = RAWSTOR_OBJECT_MEMBER_HEALING;
    decided.config.resync_owner = 0x77;
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }
    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 3));
    RawstorObjectMeta after{};
    ASSERT_EQ(target_meta(queue, members.target(0), &after), 0);
    EXPECT_EQ(after.config.resync_owner, 0u);
    object_close_clean(queue, object);
}

// Another writer's decision to repair a copy has reached that copy alone,
// while the third copy is out of the set. The copy left behind holds every
// acknowledged write: the writer goes on with it.
// `same_epoch`: the other copy took an earlier proposal of the epoch. `behind`:
// how many epochs the recorded heal is ahead of the other copy.
void write_beside_a_half_recorded_heal(
    bool same_epoch, unsigned int behind, int expected_error
) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f7");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    if (same_epoch) {
        // The first copy takes its value once more, so that the heal it
        // records next goes under a ballot above the other copy's.
        ASSERT_EQ(target_set_config(queue, members.target(0), decided, 0), 0);
    }
    decided.config.epoch += behind;
    if (same_epoch) {
        decided.config.resync_owner = 0x66;
        ASSERT_EQ(target_set_config(queue, members.target(1), decided, 1), 0);
    }
    decided.roles[0] = RAWSTOR_OBJECT_MEMBER_HEALING;
    decided.config.resync_owner = 0x77;
    ASSERT_EQ(target_set_config(queue, members.target(0), decided, 0), 0);

    std::string second = "second";
    object_write(
        queue, object, second.data(), second.size(), 16, expected_error
    );
    object_close(queue, object);
}

TEST(MirrorResyncTest, a_heal_half_recorded_leaves_the_writer_a_copy) {
    write_beside_a_half_recorded_heal(false, 1, 0);
}

TEST(MirrorResyncTest, two_values_of_one_epoch_leave_the_writer_a_copy) {
    write_beside_a_half_recorded_heal(true, 1, 0);
}

// A copy that took a later round of the sync set alone, under a lower ballot
// than the value the writer reads, is ahead of that value and stays in the set.
TEST(MirrorResyncTest, a_copy_ahead_of_the_value_read_is_kept) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f8");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(1), &before), 0);
    rawstor::tests::Configuration next = before.config;
    next.roles.assign(3, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    next.config.epoch += 2;
    ASSERT_EQ(target_set_config(queue, members.target(1), next, 1), 0);
    --next.config.epoch;
    for (int i = 0; i < 6; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(0), next, 0), 0);
        ASSERT_EQ(target_set_config(queue, members.target(2), next, 2), 0);
    }

    object_write(queue, object, data.data(), data.size(), 16, 0);
    for (size_t i = 0; i < 3; ++i) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.config.sync_history[0], before.config.sync_history[0])
            << i;
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
    }
    EXPECT_EQ(object_close(queue, object), 0);
}

// A copy that alone took the start of a new sync set, under a lower ballot
// than the value the writer reads, stays in the set: beside a copy being healed
// it is the only one to read from.
TEST(MirrorResyncTest, a_copy_alone_on_the_next_sync_set_is_kept) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000fc");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration healing = before.config;
    healing.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_HEALING,
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    };
    ++healing.config.epoch;
    // Member 0 alone starts the next sync set, then members 1 and 2 take the
    // value of the current one under higher ballots.
    rawstor::tests::Configuration next = before.config;
    next.roles.assign(3, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    next.config.epoch += 2;
    memmove(
        &next.config.sync_history[1], &next.config.sync_history[0],
        (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
    );
    next.config.sync_history[0] = 0x5151515151515151ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), next, 0), 0);
    for (int i = 0; i < 6; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(1), healing, 1), 0);
        ASSERT_EQ(target_set_config(queue, members.target(2), healing, 2), 0);
    }

    object_write(queue, object, data.data(), data.size(), 16, 0);
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(read_file(members.dat(0)).substr(16, data.size()), data);
    EXPECT_EQ(object_close(queue, object), 0);
}

// Two writers each start a new sync set from the same one: a copy took the
// start of one, the witness the start of the other, and neither was decided.
// The copy that is in the set the new ones start from holds every
// acknowledged write, and the other set's start does not change that.
TEST(MirrorResyncTest, a_copy_on_a_sibling_sync_set_is_kept) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000fb");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    auto starts_set = [&](uint64_t sync_id, uint64_t epoch_step) {
        rawstor::tests::Configuration ret = before.config;
        ret.roles.assign(3, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
        ret.config.epoch += epoch_step;
        memmove(
            &ret.config.sync_history[1], &ret.config.sync_history[0],
            (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
        );
        ret.config.sync_history[0] = sync_id;
        return ret;
    };
    rawstor::tests::Configuration healing = before.config;
    healing.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_HEALING,
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    };
    ++healing.config.epoch;
    const auto first = starts_set(0x5151515151515151ull, 2);
    const auto second = starts_set(0x5252525252525252ull, 3);
    // The members' ballots rise in this order, so the register reads the
    // start of the second set as its latest value.
    for (int i = 0; i < 2; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(1), healing, 1), 0);
    }
    ASSERT_EQ(target_set_config(queue, members.target(0), first, 0), 0);
    for (int i = 0; i < 3; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(2), second, 2), 0);
    }

    object_write(queue, object, data.data(), data.size(), 16, 0);
    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);
    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(read_file(members.dat(0)).substr(16, data.size()), data);
    EXPECT_EQ(object_close(queue, object), 0);
}

// A writer started a new sync set and only one copy took it. The other copies
// are in the set it starts from, which is the last one decided, and hold every
// acknowledged write: they stay.
TEST(
    MirrorResyncTest, copies_on_the_set_an_undecided_one_starts_from_are_kept
) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000fa");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration next = before.config;
    next.roles.assign(3, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    next.config.epoch += 2;
    memmove(
        &next.config.sync_history[1], &next.config.sync_history[0],
        (RAWSTOR_OBJECT_SYNC_HISTORY - 1) * sizeof(uint64_t)
    );
    next.config.sync_history[0] = 0x5151515151515151ull;
    // Member 0 alone takes the start of the next set, under the highest
    // ballot, so the register reads it as its latest value.
    for (int i = 0; i < 4; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(0), next, 0), 0);
    }

    object_write(queue, object, data.data(), data.size(), 16, 0);
    for (size_t i : {1, 2}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    }
    // The third location is the witness: it holds no data.
    EXPECT_EQ(read_file(members.dat(1)).substr(16, data.size()), data);
    EXPECT_EQ(object_close(queue, object), 0);
}

// A copy that missed a whole configuration may have been left out of it, and
// is not taken back.
TEST(MirrorResyncTest, a_copy_two_epochs_behind_is_not_taken_back) {
    write_beside_a_half_recorded_heal(false, 2, EIO);
}

// Another writer's decision to leave the member a resync copies onto out of
// the set is taken over: the resync is given up, and the writer goes on.
TEST(MirrorResyncTest, a_resync_of_a_member_excluded_by_another_is_given_up) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f8");
    RawstorObjectSpec spec{
        .size = 6ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // The third copy is behind, and its resync slow enough to be met.
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), fresh), 0);
    RawstorOpts opts{};
    opts.copy_rate = 1u << 20;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    RawstorObjectMeta syncing{};
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        rawio_wait_timeout(queue, 10);
        ASSERT_EQ(target_meta(queue, members.target(0), &syncing), 0);
    } while (syncing.config.resync_owner == 0 &&
             std::chrono::steady_clock::now() < until);
    ASSERT_NE(syncing.config.resync_owner, 0u);

    rawstor::tests::Configuration decided = syncing.config;
    decided.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_IN_SYNC,
        RAWSTOR_OBJECT_MEMBER_EXCLUDED
    };
    ++decided.config.epoch;
    decided.config.resync_owner = 0;
    for (size_t i : {0, 1}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }

    std::string data = "after";
    object_write(queue, object, data.data(), data.size(), 0, 0);
    object_close_clean(queue, object);
}

// An open writer meets a decision that left a copy out under the sync id that
// copy still records: the set it writes to from then on gets an id of its own.
TEST(MirrorResyncTest, a_copy_left_out_by_a_recovery_gets_behind_in_sync_id) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f9");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_IN_SYNC,
        RAWSTOR_OBJECT_MEMBER_EXCLUDED
    };
    ++decided.config.epoch;
    decided.config.resync_owner = 0;
    for (size_t i : {0, 1}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }

    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);

    RawstorObjectMeta kept{};
    ASSERT_EQ(target_meta(queue, members.target(0), &kept), 0);
    EXPECT_NE(kept.config.sync_history[0], before.config.sync_history[0]);
    EXPECT_EQ(kept.config.sync_history[1], before.config.sync_history[0]);
    object_close(queue, object);
}

// A new configuration can fence the source between two regions of the same
// resync. The copy continues after taking the register's decision over.
TEST(
    MirrorResyncTest, a_resync_adopts_a_source_epoch_changed_by_another_writer
) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Queue other(16);
    Members members(3, "00000000-0000-7000-8000-0000000000f9");
    const size_t size = 4u << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    for (size_t i : {0, 1}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), fresh), 0);
    }
    const std::string content(size, 'a');
    object_write_single(
        queue, members.target(0), content.data(), content.size(), 0
    );
    object_write_single(
        queue, members.target(1), content.data(), content.size(), 0
    );
    RawstorOpts opts{};
    opts.copy_rate = 4u << 20;
    opts.mirror_probe_interval = 60000;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;
    rawstor::tests::ScopedStderrCapture capture;
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    RawstorObjectMeta copying{};
    const auto started =
        std::chrono::steady_clock::now() + std::chrono::seconds(2);
    do {
        rawio_wait_timeout(queue, 5);
        ASSERT_EQ(target_meta(queue, members.target(2), &copying), 0);
    } while ((copying.config.role != RAWSTOR_OBJECT_MEMBER_SYNCING ||
              read_file(members.dat(2)).substr(0, 1u << 20) !=
                  content.substr(0, 1u << 20)) &&
             std::chrono::steady_clock::now() < started);
    ASSERT_EQ(copying.config.role, RAWSTOR_OBJECT_MEMBER_SYNCING);
    ASSERT_TRUE(
        read_file(members.dat(2)).substr(0, 1u << 20) ==
        content.substr(0, 1u << 20)
    );
    // A client write to the copied region waits until its copy releases it.
    object_write(queue, object, content.data(), 1u << 20, 0, 0);
    rawstor::tests::Configuration decided = copying.config;
    decided.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_IN_SYNC,
        RAWSTOR_OBJECT_MEMBER_SYNCING
    };
    ++decided.config.epoch;
    // The first region has reached the target. Publish while the resync's
    // queue is paused, before it reads the next region.
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_set_config(other, members.target(i), decided, i), 0);
    }
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(4);
    do {
        rawio_wait_timeout(queue, 10);
        ASSERT_EQ(target_meta(queue, members.target(2), &copying), 0);
    } while (copying.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC &&
             std::chrono::steady_clock::now() < until);
    EXPECT_EQ(copying.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    object_close_clean(queue, object);
    const std::string log = capture.take();
    EXPECT_EQ(log.find("source read failed"), std::string::npos) << log;
    EXPECT_TRUE(read_file(members.dat(2)) == content) << log;
}

// A resync whose SYNCING mark met another writer's decision retries without
// waiting for a probe or a client write to start another attempt.
TEST(MirrorResyncTest, a_resync_refused_as_stale_is_started_again) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Queue other(16);
    Members members(3, "00000000-0000-7000-8000-0000000000fa");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // The third copy is behind.
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), fresh), 0);
    RawstorOpts opts{};
    // No background probe can rescue a discarded start within the deadline.
    opts.mirror_probe_interval = 60000;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    // Decided before the resync the open has started goes any further: its
    // queue is not driven meanwhile.
    rawstor::tests::Configuration decided = fresh;
    decided.roles = {
        RAWSTOR_OBJECT_MEMBER_IN_SYNC, RAWSTOR_OBJECT_MEMBER_IN_SYNC,
        RAWSTOR_OBJECT_MEMBER_EXCLUDED
    };
    ++decided.config.epoch;
    for (size_t i : {0, 1}) {
        ASSERT_EQ(target_set_config(other, members.target(i), decided, i), 0);
    }

    RawstorObjectMeta joined{};
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    do {
        rawio_wait_timeout(queue, 10);
        ASSERT_EQ(target_meta(other, members.target(2), &joined), 0);
    } while ((joined.config.role != RAWSTOR_OBJECT_MEMBER_IN_SYNC ||
              joined.config.epoch <= decided.config.epoch) &&
             std::chrono::steady_clock::now() < until);
    EXPECT_GT(joined.config.epoch, decided.config.epoch);
    EXPECT_EQ(joined.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    object_close_clean(queue, object);
}

// A record of a file:// copy is replaced whole: a reader that has it open keeps
// the one it opened, and a leftover of an interrupted rewrite goes with the
// copy.
TEST(FileMetaTest, a_record_is_never_rewritten_in_place) {
    Queue queue(16);
    Members members(1, "00000000-0000-7000-8000-0000000000fb");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    const std::string before = read_file(members.meta(0));
    std::ifstream opened(members.meta(0), std::ios::binary);
    ASSERT_TRUE(opened);
    rawstor::tests::Configuration config{};
    config.config.epoch = 7;
    config.config.sync_history[0] = 0x1111111111111111ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), config), 0);

    std::ostringstream held;
    held << opened.rdbuf();
    EXPECT_EQ(held.str(), before);
    EXPECT_NE(read_file(members.meta(0)), before);

    const fs::path chunk = members.meta(0).parent_path();
    std::ofstream(chunk / "meta.partial.1.0") << "torn";
    ASSERT_EQ(target_remove(queue, members.target_all()), 0);
    EXPECT_FALSE(fs::exists(chunk));
}

// A process gets the pid of an earlier one that was killed while rewriting a
// record: the files that one left do not fail the next rewrite.
TEST(FileMetaTest, a_leftover_of_an_earlier_process_does_not_fail_a_rewrite) {
    Queue queue(16);
    Members members(1, "00000000-0000-7000-8000-0000000000fc");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // More of them than this process has published records.
    const std::string prefix =
        members.meta(0).string() + ".partial." + std::to_string(getpid()) + ".";
    for (int i = 0; i < 20000; ++i) {
        std::ofstream(prefix + std::to_string(i));
    }
    rawstor::tests::Configuration config{};
    config.config.epoch = 7;
    config.config.sync_history[0] = 0x1111111111111111ull;
    EXPECT_EQ(target_set_config(queue, members.target(0), config), 0);
    ASSERT_EQ(target_remove(queue, members.target_all()), 0);
}

// Another writer's round that reached one copy only was not decided, although
// a fourth copy does not answer: the copies it did not reach stay in the set,
// and the writer goes on with them.
TEST(MirrorResyncTest, a_round_that_cannot_have_been_decided_keeps_the_copies) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(4, "00000000-0000-7000-8000-0000000000fd");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 4,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration base{};
    base.config.epoch = 2;
    base.config.sync_history[0] = 0x1111111111111111ull;
    for (size_t i = 0; i < 4; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(i), base), 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    rawstor::tests::Configuration partial = base;
    ++partial.config.epoch;
    ASSERT_EQ(target_set_config(queue, members.target(0), partial), 0);
    std::ofstream(members.meta(3), std::ios::trunc) << "torn";

    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    for (size_t i : {0, 1, 2}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
    }
    object_close(queue, object);
}

// A round that may have been decided, with a member out of reach, keeps the
// copy it missed all the same when the value without it could be accepted by no
// quorum: the sync set is the same, so that copy holds every acknowledged
// write.
TEST(MirrorResyncTest, a_round_leaving_no_quorum_keeps_the_copies_of_its_set) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-000000000101");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration base{};
    base.config.epoch = 2;
    base.config.sync_history[0] = 0x1111111111111111ull;
    for (size_t i = 0; i < 3; ++i) {
        ASSERT_EQ(target_set_config(queue, members.target(i), base), 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    rawstor::tests::Configuration partial = base;
    ++partial.config.epoch;
    ASSERT_EQ(target_set_config(queue, members.target(0), partial), 0);
    std::ofstream(members.meta(2), std::ios::trunc) << "torn";

    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    for (size_t i : {0, 1}) {
        RawstorObjectMeta meta{};
        ASSERT_EQ(target_meta(queue, members.target(i), &meta), 0);
        EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC) << i;
    }
    object_close(queue, object);
}

// A failed conditional deletion leaves its debt for a fresh cleanup pass.
TEST(FileMetaTest, a_failed_release_leaves_the_copy_for_the_next_cleanup) {
    Queue setup(16);
    Members members(1, "00000000-0000-7000-8000-00000000010b");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(setup, members.target_all(), spec), 0);
    // A directory at the data pathname makes unlink fail without changing
    // the metadata needed by another session's configuration round.
    fs::remove(members.dat(0));
    fs::create_directory(members.dat(0));
    RawstorOpts opts{};
    opts.io_attempts = 2;
    opts.io_retry_backoff_base = 1;
    opts.io_retry_backoff_max = 1;
    ASSERT_EQ(rawstor_opts_initialize(&opts), 0);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;
    auto queue = rawio::Queue::create(16);
    auto finish = [&]<typename T>(rawstd::Task<T> task) -> T {
        while (!task.done()) {
            queue->wait();
        }
        return task.get();
    };
    const std::string target = members.target(0);
    rawstd::URI location(target.substr(0, target.rfind('/')));
    auto slot = finish(rawstor::Slot::create(*queue, location));
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-00000000010b"), 0
    );
    auto writer = finish(rawstor::Slot::create(*queue, location));
    const auto before = finish(writer->meta(id, 0)).front();
    const RawstorObjectBallot ballot{
        std::max(before.promised.counter, before.accepted.counter) + 1, 7
    };
    RawstorObjectMeta promised{};
    std::unique_ptr<rawstd::Task<bool>> prepare;
    unsigned checks = 0;
    auto owed = [&]() -> rawstd::Task<bool> {
        if (++checks == 1) {
            // This round waits on the removal attempt's record lock.
            prepare = std::make_unique<rawstd::Task<bool>>(
                writer->sync_prepare(id, 0, ballot, promised)
            );
            co_return true;
        }
        co_return false;
    };
    rawstor::tests::ScopedStderrCapture capture;
    try {
        finish(slot->remove_owed(id, 0, owed));
        ADD_FAILURE() << "removal unexpectedly succeeded";
    } catch (const std::system_error& e) {
        EXPECT_TRUE(e.code().value() == EISDIR || e.code().value() == EPERM);
    }
    EXPECT_EQ(checks, 1u);
    EXPECT_EQ(capture.take().find("retrying..."), std::string::npos);
    ASSERT_NE(prepare, nullptr);
    EXPECT_TRUE(finish(std::move(*prepare)));
    EXPECT_TRUE(fs::exists(members.meta(0)));
    EXPECT_FALSE(finish(slot->remove_owed(id, 0, owed)));
    EXPECT_EQ(checks, 2u);
    fs::remove(members.dat(0));
    std::ofstream(members.dat(0)) << "data";
    auto still_owed = []() -> rawstd::Task<bool> { co_return true; };
    EXPECT_TRUE(finish(slot->remove_owed(id, 0, still_owed)));
    EXPECT_FALSE(fs::exists(members.meta(0)));
    finish(writer->close());
    finish(slot->close());
}

// A copy created where a removed one was starts clean: the epoch of the old
// one, which a session still holds, does not fence the new one.
TEST(FileMetaTest, a_new_copy_does_not_inherit_the_epoch_of_the_old_one) {
    Queue queue(16);
    Members members(1, "00000000-0000-7000-8000-0000000000fe");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration config{};
    config.config.epoch = 5;
    config.config.sync_history[0] = 0x1111111111111111ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), config), 0);

    RawstorObject* old = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &old), 0);

    ASSERT_EQ(target_remove(queue, members.target_all()), 0);
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string data = "data";
    object_write(queue, object, data.data(), data.size(), 0, 0);

    object_close(queue, object);
    object_close(queue, old);
}

// A session of a removed copy leaves the one created in its place alone: its
// writes are refused, and its clean departure does not mark that one CLEAN
// while it is written.
TEST(FileMetaTest, a_session_of_a_removed_copy_leaves_the_new_one_alone) {
    Queue queue(16);
    Members members(1, "00000000-0000-7000-8000-0000000000ff");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    std::string data = "data";
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* old = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &old), 0);
    object_write(queue, old, data.data(), data.size(), 0, 0);

    ASSERT_EQ(target_remove(queue, members.target_all()), 0);
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_write(queue, object, data.data(), data.size(), 0, 0);

    object_write(queue, old, data.data(), data.size(), 0, EIO);
    object_close(queue, old);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);
    EXPECT_EQ(meta.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    object_close(queue, object);
}

TEST(MirrorResyncTest, a_released_heal_is_taken_over_by_a_writer_that_goes_on) {
    ScopedLease lease(2000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000ee");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string first = "first";
    object_write(queue, object, first.data(), first.size(), 0, 0);

    vanished_writer(queue, members, 1, 4096, "unacknowledged");

    // The healer got as far as the start of the resync, and released it.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.roles[1] = RAWSTOR_OBJECT_MEMBER_HEALING;
    decided.config.resync_owner = 0;
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }
    std::string second = "second";
    object_write(queue, object, second.data(), second.size(), 16, 0);

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 3));
    RawstorObjectMeta after{};
    ASSERT_EQ(target_meta(queue, members.target(0), &after), 0);
    EXPECT_EQ(after.config.resync_owner, 0u);
    object_close_clean(queue, object);
}

TEST(MirrorResyncTest, a_released_heal_restarts_at_an_open_beside_a_writer) {
    ScopedLease lease(30000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000ef");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    vanished_writer(queue, members, 1, 4096, "unacknowledged");

    // The healer got as far as the start of the resync, and released it.
    RawstorObjectMeta before{};
    ASSERT_EQ(target_meta(queue, members.target(0), &before), 0);
    rawstor::tests::Configuration decided = before.config;
    decided.roles.resize(3);
    std::fill(
        decided.roles.begin(), decided.roles.end(),
        RAWSTOR_OBJECT_MEMBER_IN_SYNC
    );
    ++decided.config.epoch;
    decided.roles[1] = RAWSTOR_OBJECT_MEMBER_HEALING;
    decided.config.resync_owner = 0;
    for (size_t i : {0, 1, 2}) {
        ASSERT_EQ(target_set_config(queue, members.target(i), decided, i), 0);
    }
    // A session open for writing on a copy, as one that left without LEAVE
    // still is for a moment.
    RawstorObject* other = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &other), 0);
    std::string second = "second";
    object_write(queue, other, second.data(), second.size(), 16, 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (!healed(queue, members, 3) &&
           std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    EXPECT_TRUE(healed(queue, members, 3));
    RawstorObjectMeta after{};
    ASSERT_EQ(target_meta(queue, members.target(0), &after), 0);
    EXPECT_EQ(after.config.resync_owner, 0u);
    object_close_clean(queue, object);
    object_close_clean(queue, other);
}

// The writer closes while the member it brings back takes the decision that
// brings it back: the rejoin was decided, and releasing the resync does not
// undo it.
TEST(MirrorResyncTest, closing_during_the_rejoin_keeps_the_member) {
    ScopedLease lease(60000, 30000);
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e7");
    RawstorObjectSpec spec{
        .size = 4096,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);
    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), fresh), 0);

    // The third member is the one brought back, and scripted: it is slow to
    // answer the decision that brings it back.
    rawstor::tests::Server server(8817, 256);
    RawstorFrameMetaPayload stale = {
        .account_id = {},
        .size = spec.size,
        .state = RAWSTOR_OBJECT_SYNC_STATE_CLEAN,
        .chunk_shift = 0,
        .width = 3,
        .member_role = RAWSTOR_MEMBER_DATA,

        .writers = 0,
        .config =
            {
                .epoch = 1,
                .sync_history = {0x2222222222222222ull},
                .resync_owner = 0,
                .role = RAWSTOR_OBJECT_MEMBER_IN_SYNC,
                .phase = RAWSTOR_OBJECT_PHASE_SETTLED,
                .reserved = {},
                .resync_renewal = 0,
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
    RawstorFrameMetaPayload syncing = stale;
    syncing.config.role = RAWSTOR_OBJECT_MEMBER_SYNCING;

    std::atomic<bool> rejoining(false);
    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, stale);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, stale);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, stale);
        s.cmd_meta(RAWSTOR_MAGIC, 5, 0, stale);
        s.cmd_sync_accept_request();
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 6, 0, true, syncing
        );
        s.cmd_write_zeroes(RAWSTOR_MAGIC, 7, spec.size);
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 9, 0, stale);
        server.read(
            "rejoin SYNC_ACCEPT <<<", sizeof(RawstorFrameSyncPropose),
            [&rejoining](const void*) {
                rejoining = true;
                usleep(400 * 1000);
            }
        );
        s.cmd_sync_response(
            RAWSTOR_CMD_SYNC_ACCEPT, RAWSTOR_MAGIC, 10, 0, true, stale
        );
    }

    std::string target = members.target(0) + "," + members.target(1) +
                         ("," + rawstor::tests::loc("ost", 8817) +
                          "/00000000-0000-7000-8000-0000000000e7");
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    for (int i = 0; i < 500 && !rejoining; ++i) {
        rawio_wait_timeout(queue, 10);
    }
    ASSERT_TRUE(rejoining);
    EXPECT_EQ(object_close(queue, object), 0);

    RawstorObjectMeta meta{};
    ASSERT_EQ(target_meta(queue, members.target(0), &meta), 0);

    EXPECT_EQ(meta.config.role, RAWSTOR_OBJECT_MEMBER_IN_SYNC);
    EXPECT_EQ(meta.config.resync_owner, 0u);
}

TEST(MirrorResyncTest, resync_under_concurrent_writes) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000a7");

    const uint64_t size = 8ull << 20;
    RawstorObjectSpec spec{
        .size = size,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    // An unclean writer left the stale copy LOST. A full resync must
    // remove that state after restoring its data.
    RawstorObject* stale_writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &stale_writer), 0);
    const std::string obsolete = "obsolete";
    object_write(queue, stale_writer, obsolete.data(), obsolete.size(), 0, 0);
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_object_abandon(stale_writer, cb, data);
            }
        ),
        0
    );
    RawstorObjectMeta behind{};
    ASSERT_EQ(target_meta(queue, members.target(1), &behind), 0);
    ASSERT_EQ(behind.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);

    /* Pre-existing content on the fresh member across every chunk. */
    for (uint64_t off = 0; off < size; off += 1ull << 20) {
        std::string block(4096, 'S');
        object_write_single(
            queue, members.target(0), block.data(), block.size(), off
        );
        object_write_single(
            queue, members.target(2), block.data(), block.size(), off
        );
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    /* Client writes race the sweeper across the whole object. */
    for (int k = 0; k < 16; ++k) {
        std::string block(4096, (char)('A' + k));
        object_write(
            queue, object, block.data(), block.size(),
            (uint64_t)k * (size / 16) + 512, 0
        );
    }

    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );

    ASSERT_EQ(target_meta(queue, members.target(1), &behind), 0);
    EXPECT_EQ(behind.state, RAWSTOR_OBJECT_SYNC_STATE_DIRTY);
    object_close_clean(queue, object);

    /* Byte-for-byte identity after the rejoin. */
    EXPECT_EQ(read_file(members.dat(0)), read_file(members.dat(1)));

    RawstorObjectMeta a{};
    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_EQ(a.config.sync_history[0], b.config.sync_history[0]);
    EXPECT_EQ(a.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

// A writer that vanished leaves the copies LOST and possibly different.
// The next open keeps both in the set, so writes go on at once, and heals
// the second copy from the first; LOST goes away only afterwards.
TEST(MirrorResyncTest, vanished_writer_copies_healed_in_the_set) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000b0");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const std::string acked = "acked";
    object_write(queue, writer, acked.data(), acked.size(), 0, 0);
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_object_abandon(writer, cb, data);
            }
        ),
        0
    );

    /* A write the vanished writer left on the second copy only. */
    const std::string unacked = "unacked";
    object_write_single(
        queue, members.target(1), unacked.data(), unacked.size(), 8192
    );
    ASSERT_NE(read_file(members.dat(0)), read_file(members.dat(1)));
    for (size_t i = 0; i < 2; ++i) {
        RawstorObjectMeta m{};
        ASSERT_EQ(target_meta(queue, members.target(i), &m), 0);
        ASSERT_EQ(m.state, RAWSTOR_OBJECT_SYNC_STATE_LOST) << "member " << i;
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    const std::string next = "next";
    object_write(queue, object, next.data(), next.size(), 4096, 0);

    bool healed = false;
    for (int i = 0; i < 3000 && !healed; ++i) {
        rawio_wait_timeout(queue, 10);
        healed = true;
        for (size_t k = 0; k < 2; ++k) {
            RawstorObjectMeta m{};
            healed &= target_meta(queue, members.target(k), &m) == 0 &&
                      m.state != RAWSTOR_OBJECT_SYNC_STATE_LOST;
        }
    }
    ASSERT_TRUE(healed);
    object_close_clean(queue, object);

    EXPECT_EQ(read_file(members.dat(0)), read_file(members.dat(1)));

    RawstorObjectMeta a{};
    RawstorObjectMeta b{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &b), 0);
    EXPECT_EQ(a.config.sync_history[0], b.config.sync_history[0]);
    EXPECT_EQ(a.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_EQ(b.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

// Several copies to heal are healed one after another; LOST goes away
// only once all of them are equal to the first.
TEST(MirrorResyncTest, vanished_writer_all_other_copies_healed) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000b1");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const std::string acked = "acked";
    object_write(queue, writer, acked.data(), acked.size(), 0, 0);
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_object_abandon(writer, cb, data);
            }
        ),
        0
    );

    for (size_t i = 1; i < 3; ++i) {
        const std::string unacked = "unacked" + std::to_string(i);
        object_write_single(
            queue, members.target(i), unacked.data(), unacked.size(), 4096 * i
        );
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    bool healed = false;
    for (int i = 0; i < 3000 && !healed; ++i) {
        rawio_wait_timeout(queue, 10);
        healed = true;
        for (size_t k = 0; k < 3; ++k) {
            RawstorObjectMeta m{};
            healed &= target_meta(queue, members.target(k), &m) == 0 &&
                      m.state != RAWSTOR_OBJECT_SYNC_STATE_LOST &&
                      m.config.role == RAWSTOR_OBJECT_MEMBER_IN_SYNC;
        }
        // The copies start DIRTY rather than LOST, so a non-LOST state alone
        // is true before the heal has even begun; wait for the data too. The
        // data can converge before the heal's final metadata update, which
        // the IN_SYNC role above marks.
        healed = healed &&
                 read_file(members.dat(0)) == read_file(members.dat(1)) &&
                 read_file(members.dat(0)) == read_file(members.dat(2));
    }
    ASSERT_TRUE(healed);
    object_close_clean(queue, object);

    EXPECT_EQ(read_file(members.dat(0)), read_file(members.dat(1)));
    EXPECT_EQ(read_file(members.dat(0)), read_file(members.dat(2)));
    for (size_t k = 0; k < 3; ++k) {
        RawstorObjectMeta m{};
        ASSERT_EQ(target_meta(queue, members.target(k), &m), 0);
        EXPECT_EQ(m.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN) << "member " << k;
    }
}

// The copy healed from is the first CLEAN one, not simply the first in
// the list: a LOST first copy is overwritten by the CLEAN second.
TEST(MirrorResyncTest, vanished_writer_heals_from_first_clean_copy) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000b2");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    const std::string acked = "acked";
    object_write(queue, writer, acked.data(), acked.size(), 0, 0);
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_object_abandon(writer, cb, data);
            }
        ),
        0
    );

    /* The second copy is made consistent by hand, the first is not. */
    RawstorObjectMeta second{};
    ASSERT_EQ(target_meta(queue, members.target(1), &second), 0);
    rawstor::tests::Configuration begin, end;
    rawstor::tests::heal_configs(second.config, 0, begin, end);
    ASSERT_EQ(target_set_config(queue, members.target(1), begin), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), end), 0);
    // Record the shared epoch on the first copy without clearing its LOST.
    ASSERT_EQ(target_set_config(queue, members.target(0), end), 0);
    const std::string unacked = "unacked";
    object_write_single(
        queue, members.target(0), unacked.data(), unacked.size(), 8192
    );
    RawstorObjectMeta first{};
    ASSERT_EQ(target_meta(queue, members.target(0), &first), 0);
    ASSERT_EQ(first.state, RAWSTOR_OBJECT_SYNC_STATE_LOST);
    ASSERT_EQ(target_meta(queue, members.target(1), &second), 0);
    ASSERT_EQ(second.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    ASSERT_NE(read_file(members.dat(0)), read_file(members.dat(1)));

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    bool healed = false;
    for (int i = 0; i < 3000 && !healed; ++i) {
        rawio_wait_timeout(queue, 10);
        healed = target_meta(queue, members.target(0), &first) == 0 &&
                 first.state != RAWSTOR_OBJECT_SYNC_STATE_LOST;
    }
    ASSERT_TRUE(healed);
    object_close_clean(queue, object);

    EXPECT_EQ(read_file(members.dat(0)), read_file(members.dat(1)));
    std::string at_8192 = read_file(members.dat(0)).substr(8192, 7);
    EXPECT_NE(at_8192, unacked);
}

TEST(MirrorResyncTest, probe_rejoins_recreated_arm) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000a8");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    /* The third member is lost entirely (disk gone). */
    members.drop(2);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);

    /* The member is reprovisioned empty; the probe picks it up and resyncs. */
    RawstorObjectSpec member_spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target(2), member_spec), 0);

    EXPECT_TRUE(wait_member_config_synced(
        queue, members.target(0), members.target(2), 2
    ));

    object_close_clean(queue, object);

    RawstorObjectMeta a{};
    RawstorObjectMeta c{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(2), &c), 0);
    EXPECT_EQ(a.config.sync_history[0], c.config.sync_history[0]);

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(2), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

// F10 (docs/mirroring.md): one member's copy is missing from a location
// that's still there -- with the other two a majority on their own,
// open() recreates it blank from a survivor's own spec, and online
// resync fills it back in.
TEST(MirrorQuorumTest, missing_copy_recreated_and_resynced) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000aa");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    std::string ping = "ping";
    object_write(queue, writer, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, writer);

    members.drop_copy(2);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    EXPECT_TRUE(wait_member_config_synced(
        queue, members.target(0), members.target(2), 2
    ));
    object_close_clean(queue, object);

    RawstorObjectMeta a{};
    RawstorObjectMeta c{};
    ASSERT_EQ(target_meta(queue, members.target(0), &a), 0);
    ASSERT_EQ(target_meta(queue, members.target(2), &c), 0);
    EXPECT_EQ(a.config.sync_history[0], c.config.sync_history[0]);
    EXPECT_EQ(c.spec.size, spec.size);

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(2), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

// A recreated blank copy never counts toward the quorum: with one copy
// missing and another unreachable, the lone survivor is not a majority,
// so nothing is recreated and the open fails -- the unreachable copy may
// hold writes the survivor never saw.
TEST(MirrorQuorumTest, recreated_copy_does_not_make_quorum) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000ad");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop_copy(1);
    members.drop(2);

    RawstorObject* object = nullptr;
    ssize_t res = target_open(queue, members.target_all(), &object);
    EXPECT_EQ(res, -ENOTCONN);
    EXPECT_EQ(object, nullptr);
    EXPECT_FALSE(fs::exists(members.dat(1)));
}

// Two copies, one missing: the survivor alone is not a majority, so the
// missing copy is not recreated automatically and the open fails. Once
// the copy is recreated by hand, the next open resyncs it from the
// survivor.
TEST(MirrorQuorumTest, two_way_missing_copy_recreated_by_hand) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ae");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* writer = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &writer), 0);
    std::string ping = "ping";
    object_write(queue, writer, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, writer);

    members.drop_copy(1);

    RawstorObject* object = nullptr;
    EXPECT_EQ(target_open(queue, members.target_all(), &object), -ENOTCONN);
    EXPECT_EQ(object, nullptr);
    EXPECT_FALSE(fs::exists(members.dat(1)));

    ASSERT_EQ(target_create(queue, members.target(1), spec), 0);

    // An operator must choose the survivor and record that choice on
    // both members before automatic recovery may use the new copy.
    RawstorObjectMeta survivor{};
    ASSERT_EQ(target_meta(queue, members.target(0), &survivor), 0);
    rawstor::tests::Configuration resolved = survivor.config;
    ++resolved.config.epoch;
    resolved.roles.resize(2);
    resolved.roles[0] = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    resolved.roles[1] = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    ASSERT_EQ(target_set_config(queue, members.target(0), resolved), 0);
    ASSERT_EQ(target_set_config(queue, members.target(1), resolved, 1), 0);

    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );
    object_close_clean(queue, object);

    RawstorObject* member = nullptr;
    ASSERT_EQ(target_open(queue, members.target(1), &member), 0);
    std::string data(4, '\0');
    object_read(queue, member, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    EXPECT_EQ(object_close(queue, member), 0);
}

// Every copy missing: nothing survives to vouch the chunk never held
// data, so nothing is recreated -- reported as missing (ENOENT), not as
// unreachable.
TEST(MirrorQuorumTest, all_copies_missing_not_recreated) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ab");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop_copy(0);
    members.drop_copy(1);

    RawstorObject* object = nullptr;
    ssize_t res = target_open(queue, members.target_all(), &object);
    EXPECT_EQ(res, -ENOENT);
    EXPECT_EQ(object, nullptr);
    EXPECT_FALSE(fs::exists(members.dat(0)));
    EXPECT_FALSE(fs::exists(members.dat(1)));
}

// A read-only open writes nothing, so a missing copy stays missing: the
// open itself still succeeds off the survivor alone (no quorum needed).
TEST(MirrorQuorumTest, readonly_open_does_not_recreate_missing_copy) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000ac");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    members.drop_copy(1);

    RawstorObject* object = nullptr;
    ASSERT_EQ(
        target_open(
            queue, members.target_all(), &object,
            RAWSTOR_FORCE | RAWSTOR_READONLY
        ),
        0
    );
    EXPECT_EQ(object_close(queue, object), 0);
    EXPECT_FALSE(fs::exists(members.dat(1)));
}

TEST(MirrorQuorumTest, clean_close_stable_identity) {
    Queue queue(16);
    Members members(2, "00000000-0000-7000-8000-0000000000a6");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 2,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    /* First session establishes the sync set. */
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta first{};
    ASSERT_EQ(target_meta(queue, members.target(0), &first), 0);
    EXPECT_NE(first.config.sync_history[0], 0u);
    EXPECT_EQ(first.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);

    /* A healthy second session must not churn the identity. */
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_write(queue, object, ping.data(), ping.size(), 8, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta second{};
    ASSERT_EQ(target_meta(queue, members.target(0), &second), 0);
    EXPECT_EQ(second.config.sync_history[0], first.config.sync_history[0]);
    EXPECT_EQ(second.config.epoch, first.config.epoch);
    EXPECT_EQ(second.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
}

/*
 * A stale member whose own ancestor sync_id already records its exclusion
 * does not change the membership: the first write keeps the identity.
 * Its rejoin does, exactly once.
 */
TEST(MirrorQuorumTest, stale_member_bumps_identity_on_rejoin_only) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000af");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    rawstor::tests::Configuration fresh{};
    fresh.config.epoch = 2;
    fresh.config.sync_history[0] = 0x1111111111111111ull;
    fresh.config.sync_history[1] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(0), fresh), 0);
    ASSERT_EQ(target_set_config(queue, members.target(2), fresh), 0);

    rawstor::tests::Configuration stale{};
    stale.config.epoch = 1;
    stale.config.sync_history[0] = 0x2222222222222222ull;
    ASSERT_EQ(target_set_config(queue, members.target(1), stale), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);

    EXPECT_TRUE(
        wait_member_config_synced(queue, members.target(0), members.target(1))
    );
    object_close_clean(queue, object);

    RawstorObjectMeta am{};
    RawstorObjectMeta bm{};
    ASSERT_EQ(target_meta(queue, members.target(0), &am), 0);
    ASSERT_EQ(target_meta(queue, members.target(1), &bm), 0);
    EXPECT_EQ(am.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN);
    EXPECT_NE(am.config.sync_history[0], fresh.config.sync_history[0]);
    EXPECT_EQ(am.config.sync_history[1], fresh.config.sync_history[0]);
    EXPECT_GT(am.config.epoch, fresh.config.epoch);
    EXPECT_EQ(bm.config.sync_history[0], am.config.sync_history[0]);
    EXPECT_EQ(bm.config.epoch, am.config.epoch);
}

/*
 * An unreachable member may still carry the current sync_id: a degraded
 * open changes the membership, and the first write records it with a new
 * one.
 */
TEST(MirrorQuorumTest, degraded_open_changes_identity) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000b1");

    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta first{};
    ASSERT_EQ(target_meta(queue, members.target(0), &first), 0);
    ASSERT_NE(first.config.sync_history[0], 0u);

    members.drop(2);

    ASSERT_EQ(target_open(queue, members.target_all(), &object), 0);
    object_write(queue, object, ping.data(), ping.size(), 8, 0);
    object_close_clean(queue, object);

    RawstorObjectMeta second{};
    ASSERT_EQ(target_meta(queue, members.target(0), &second), 0);
    EXPECT_NE(second.config.sync_history[0], first.config.sync_history[0]);
    EXPECT_EQ(second.config.sync_history[1], first.config.sync_history[0]);
    EXPECT_EQ(second.config.epoch, first.config.epoch + 1);
}

/*
 * OST mirror over two scripted servers: the first member fails the read with
 * a payload error, the second serves the data; the client then repairs the
 * region on the first member (dirty gate on both members + rewrite).
 */
TEST(MirrorOstTest, read_failover_and_repair) {
    Queue queue(16);
    rawstor::tests::Server server1(8753, 256);
    rawstor::tests::Server server2(8754, 256);
    std::string target = (rawstor::tests::loc("ost", 8753) +
                          "/00000000-0000-7000-8000-0000000000b0,") +
                         (rawstor::tests::loc("ost", 8754) +
                          "/00000000-0000-7000-8000-0000000000b0");

    RawstorFrameMetaPayload legacy = {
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
                .resync_renewal = 0,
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

    /*
     * The object is CLEAN, so the connection layer still retries reads
     * transparently: the member serves the error on the initial session and
     * on two reopened ones before the read fails over to the second member.
     * An I/O error is no payload error, so nothing is repaired; the clean
     * close then leaves both members.
     */
    // Both members go through Slot::open()'s own combined SET_OBJECT+META
    // step (see its own comment), concurrently, on their first session --
    // Chunk::create()'s own overall spec comes straight out of that same
    // META answer (see its own comment), no separate round trip. Every
    // later low-level reconnect (_reconnect()) goes through
    // Backend::set_object() only, but it always folds its own META fetch
    // in on success too, so each reopened session below still gets its
    // own SET_OBJECT+META pair.
    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read_error(RAWSTOR_MAGIC, 2, -EIO);
    }
    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read_error(RAWSTOR_MAGIC, 2, -EIO);
    }
    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read_error(RAWSTOR_MAGIC, 2, -EIO);
        s.cmd_leave(RAWSTOR_MAGIC, 3, 0);
    }

    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read(RAWSTOR_MAGIC, 2, "pong", 4);
        s.cmd_leave(RAWSTOR_MAGIC, 3, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string data(4, '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "pong");

    EXPECT_EQ(object_close(queue, object), 0);
}

/*
 * Losing one of two members freezes writes without acknowledging the
 * partial write; a subsequent write fails without touching the wire.
 */
TEST(MirrorOstTest, two_members_freeze_below_majority) {
    Queue queue(16);
    rawstor::tests::Server server1(8753, 256);
    rawstor::tests::Server server2(8754, 256);
    std::string target = (rawstor::tests::loc("ost", 8753) +
                          "/00000000-0000-7000-8000-0000000000b1,") +
                         (rawstor::tests::loc("ost", 8754) +
                          "/00000000-0000-7000-8000-0000000000b1");

    RawstorFrameMetaPayload legacy = {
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
                .resync_renewal = 0,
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
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 6, -EIO);
    }
    // The write is repeated on replacement sessions for the whole retry
    // budget, and fails every time.
    for (int attempt = 2; attempt <= 3; ++attempt) {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, -EIO);
    }

    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 6, 4);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, EIO);
    object_write(queue, object, ping.data(), ping.size(), 8, EIO);

    EXPECT_EQ(object_close(queue, object), 0);
}

namespace {

RawstorFrameMetaPayload clean_legacy_meta() {
    return RawstorFrameMetaPayload{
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
                .resync_renewal = 0,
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
}

} // namespace

/*
 * F3 (docs/mirroring.md): every member fails a write for its whole retry
 * budget after an earlier write left the object unflushed. The members
 * leave the set and the chunk freezes without contacting them again, so
 * close() reports the failed flush without spending another budget on
 * each: nothing below is scripted after the failed write, and a flush
 * reaching the wire would wait for a session no one accepts.
 */
TEST(MirrorOstTest, close_after_every_member_failed_does_not_retry_them) {
    Queue queue(16);
    rawstor::tests::Server server1(8759, 256);
    rawstor::tests::Server server2(8760, 256);
    std::string target = (rawstor::tests::loc("ost", 8759) +
                          "/00000000-0000-7000-8000-0000000000b4,") +
                         (rawstor::tests::loc("ost", 8760) +
                          "/00000000-0000-7000-8000-0000000000b4");

    const RawstorFrameMetaPayload legacy = clean_legacy_meta();

    for (rawstor::tests::Server* server : {&server1, &server2}) {
        {
            rawstor::tests::Session s(*server);
            s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
            s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
            s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
            s.cmd_write(RAWSTOR_MAGIC, 6, 4);
            s.cmd_write_request(4);
            s.cmd_write_response(RAWSTOR_MAGIC, 7, -EIO);
        }
        // The write is repeated on replacement sessions for the whole
        // retry budget, and fails every time.
        for (int attempt = 2; attempt <= 3; ++attempt) {
            rawstor::tests::Session s(*server);
            s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
            s.cmd_write_request(4);
            s.cmd_write_response(RAWSTOR_MAGIC, 2, -EIO);
        }
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_write(queue, object, ping.data(), ping.size(), 8, EIO);

    EXPECT_EQ(object_close(queue, object), -EIO);
}

/*
 * Every member answers a write with a refusal of the request itself (no
 * space): they are alive, so they stay in the set and the chunk does not
 * freeze. Once they take writes again, the next one is acknowledged.
 */
TEST(MirrorOstTest, refusal_by_every_member_does_not_freeze_the_chunk) {
    Queue queue(16);
    rawstor::tests::Server server1(8761, 256);
    rawstor::tests::Server server2(8762, 256);
    std::string target = (rawstor::tests::loc("ost", 8761) +
                          "/00000000-0000-7000-8000-0000000000b5,") +
                         (rawstor::tests::loc("ost", 8762) +
                          "/00000000-0000-7000-8000-0000000000b5");

    const RawstorFrameMetaPayload legacy = clean_legacy_meta();

    for (rawstor::tests::Server* server : {&server1, &server2}) {
        rawstor::tests::Session s(*server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        // A refusal is not retried, and the session stays.
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 6, -ENOSPC);
        s.cmd_write(RAWSTOR_MAGIC, 7, 4);
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, EIO);
    object_write(queue, object, ping.data(), ping.size(), 8, 0);

    EXPECT_EQ(object_close(queue, object), 0);
}

/*
 * F3 (docs/mirroring.md): open() succeeds while every member is still
 * reachable, but the first write's dirty barrier fans SET_SYNC_STATE out
 * to an empty set once both have already gone stale -- see
 * Chunk::_run_dirty_barrier()'s own `survivors == 0` check. The write
 * reports -EIO, matching the doc's own summary line ("writes ... with no
 * member left fail with -EIO") rather than F3's row (which conflates this
 * with the open()-time case -- see MirrorQuorumTest.
 * all_mirrors_down_at_open_refused above). A second write fails the same
 * way without even touching the wire: Chunk::_run_meta_fan_out() throws
 * -EIO immediately once it finds no IN_SYNC member to fan out to at all.
 *
 * The dirty-barrier failure is scripted as -EINVAL rather than -EIO:
 * Slot::_with_retry() treats -EIO as a transient, retryable failure
 * (reconnect + up to rawstor_opts_io_attempts() attempts, 3 under this
 * suite's own test override -- see tests/main.cpp), which would need 3
 * scripted reconnect sessions per member just to reach the same end
 * state. is_permanent_backend_error() (src/slot.cpp) treats
 * -EINVAL as non-retryable instead, so a single scripted response is
 * enough to reach "member excluded" -- the class of error is what this
 * test cares about, not this specific one.
 */
TEST(MirrorOstTest, all_mirrors_stale_write_reports_eio) {
    Queue queue(16);
    rawstor::tests::Server server1(8755, 256);
    rawstor::tests::Server server2(8756, 256);
    std::string target = (rawstor::tests::loc("ost", 8755) +
                          "/00000000-0000-7000-8000-0000000000b2,") +
                         (rawstor::tests::loc("ost", 8756) +
                          "/00000000-0000-7000-8000-0000000000b2");

    RawstorFrameMetaPayload legacy = {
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
                .resync_renewal = 0,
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
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        /* Both members reject the first write's dirty-barrier update. */
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, -EINVAL, legacy);
    }
    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, -EINVAL, legacy);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, EIO);
    /* Both members are now STALE in memory: the retry never reaches the
     * wire at all. */
    object_write(queue, object, ping.data(), ping.size(), 8, EIO);

    EXPECT_EQ(object_close(queue, object), 0);
}

/*
 * F6 (docs/mirroring.md): while DIRTY, a lost session might hide a
 * restarted backend that lost acknowledged writes from its page cache --
 * undetectable from metadata alone, so the conservative rule is to treat
 * any such member as STALE, even though this test's member0 answers every
 * attempt with a plain transport-class error (-EIO) rather than actually
 * restarting; Chunk::_read()'s own comment (case F6) draws the same
 * distinction this test exercises: an EIO (transport-class) failure while
 * DIRTY degrades the member durably, unlike an EPROTO (payload) failure,
 * which only triggers a read-repair of that one region.
 *
 * The member is replaced and the read repeated for Slot::_with_retry()'s
 * whole retry budget, as for a CLEAN object (MirrorOstTest.
 * read_failover_and_repair): only when that is exhausted does it leave the
 * set. A server restarted meanwhile does not go unnoticed by the
 * replacement: the first writer to open its copy marks it LOST (case F6).
 */
TEST(MirrorOstTest, session_loss_while_dirty_excludes_member) {
    Queue queue(16);
    rawstor::tests::Server server1(8757, 256);
    rawstor::tests::Server server2(8758, 256);
    std::string target = (rawstor::tests::loc("ost", 8757) +
                          "/00000000-0000-7000-8000-0000000000b3,") +
                         (rawstor::tests::loc("ost", 8758) +
                          "/00000000-0000-7000-8000-0000000000b3");

    RawstorFrameMetaPayload legacy = {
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
                .resync_renewal = 0,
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
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 6, 4);
        /* member0's session is "lost" (a transport-class error, not a
         * payload one) right while the object is DIRTY. */
        s.cmd_read_error(RAWSTOR_MAGIC, 7, -EIO);
    }
    /* The read is repeated on replacement sessions for the whole retry
     * budget, and fails every time: _read() then moves on to member1. */
    for (int attempt = 2; attempt <= 3; ++attempt) {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read_error(RAWSTOR_MAGIC, 2, -EIO);
    }
    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 6, 4);
        s.cmd_read(RAWSTOR_MAGIC, 7, "ping", 4);
        /* A single survivor cannot record a majority transition. */
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);

    std::string data(4, '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");

    // No manual drain before closing: _degrade_detached() above started
    // eagerly and (unlike a plain transport hiccup) synchronously reaches
    // _meta_gate.begin() before _read() itself returns, so close()'s own
    // co_await _meta_gate.settle() already waits for its degrade barrier
    // to land -- an explicit drain here would only widen the window for
    // RAWSTOR_OPTS_MIRROR_PROBE_INTERVAL's reconnect probe (200ms under
    // this suite, tests/main.cpp) to race in and reconnect the now-STALE
    // member0, which nothing here has scripted for.
    EXPECT_EQ(object_close(queue, object), -EIO);
}

/*
 * Two of three copies are out of reach while the object is DIRTY: a read is
 * served by the live copy, and the dead ones leave the set at once. Below
 * the write quorum the chunk is frozen, so the next write fails with EIO
 * without spending a retry budget on the dead members again.
 */
TEST(MirrorOstTest, read_below_quorum_freezes_writes_without_new_budgets) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000e1");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // The first two members are scripted OSTs that answer as the copies
    // they replace, then lose their sessions when read from.
    RawstorObjectMeta replaced{};
    ASSERT_EQ(target_meta(queue, members.target(0), &replaced), 0);
    RawstorFrameMetaPayload meta{};
    ASSERT_EQ(rawstor_frame_meta_encode(&meta, &replaced), 0);

    rawstor::tests::Server server1(8870, 256);
    rawstor::tests::Server server2(8871, 256);
    for (rawstor::tests::Server* server : {&server1, &server2}) {
        {
            rawstor::tests::Session s(*server);
            s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
            s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
            // The first write's dirty gate: a prepare and an accept.
            s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, meta);
            s.cmd_sync_accept(RAWSTOR_MAGIC, 5, 0, meta);
            s.cmd_write(RAWSTOR_MAGIC, 7, 4);
            s.cmd_read_error(RAWSTOR_MAGIC, 8, -EIO);
        }
        // The read is repeated on replacement sessions for the whole retry
        // budget, and fails every time.
        for (int attempt = 2; attempt <= 3; ++attempt) {
            rawstor::tests::Session s(*server);
            s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 1, 0, meta);
            s.cmd_read_error(RAWSTOR_MAGIC, 2, -EIO);
        }
    }

    std::string target = (rawstor::tests::loc("ost", 8870) +
                          "/00000000-0000-7000-8000-0000000000e1,") +
                         (rawstor::tests::loc("ost", 8871) +
                          "/00000000-0000-7000-8000-0000000000e1,") +
                         members.target(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);

    std::string data(4, '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");

    // The degrade started by the read froze the chunk before it returned:
    // nothing is scripted for this write, and a request reaching either
    // scripted member would wait for a session no one accepts.
    object_write(queue, object, ping.data(), ping.size(), 8, EIO);

    object_close(queue, object);
}

/*
 * A copy that cannot leave cleanly is not clean: LEAVE fails on one data
 * member, and the close touches nothing else on it. The other members left
 * on their own and are CLEAN, so the next open has a reference to heal the
 * member from (MirrorResyncTest.vanished_writer_heals_from_first_clean_copy);
 * that a session ending without LEAVE leaves its copy LOST is the copy's own
 * doing (MemberStateTest.abandoned_writer_loses_the_copy).
 */
TEST(MirrorOstTest, failed_leave_on_a_data_member_leaves_the_others_clean) {
    Queue queue(16);
    Members members(3, "00000000-0000-7000-8000-0000000000b4");
    RawstorObjectSpec spec{
        .size = 1ull << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    ASSERT_EQ(target_create(queue, members.target_all(), spec), 0);

    // The middle member is a scripted OST that answers as the copy it
    // replaces, so nothing sets it apart from the others.
    RawstorObjectMeta replaced{};
    ASSERT_EQ(target_meta(queue, members.target(1), &replaced), 0);
    RawstorFrameMetaPayload meta{};
    ASSERT_EQ(rawstor_frame_meta_encode(&meta, &replaced), 0);

    rawstor::tests::Server server(8759, 256);
    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
        s.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
        // The first write's dirty gate: a prepare and an accept.
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 3, 0, meta);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 5, 0, meta);
        s.cmd_write(RAWSTOR_MAGIC, 7, 4);
        // The close: a flush, then the departure that fails. Nothing
        // follows it.
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 9, -EIO);
    }

    std::string target = members.target(0) +
                         ("," + rawstor::tests::loc("ost", 8759) +
                          "/00000000-0000-7000-8000-0000000000b4,") +
                         members.target(2);
    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);
    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, object);

    for (size_t i : {0, 2}) {
        RawstorObjectMeta left{};
        ASSERT_EQ(target_meta(queue, members.target(i), &left), 0);
        EXPECT_EQ(left.state, RAWSTOR_OBJECT_SYNC_STATE_CLEAN) << i;
        EXPECT_EQ(left.writers, 0u) << i;
    }
}

/*
 * A DIRTY member that fails once is not given up: its session is replaced
 * and the request repeated, so a live server that merely dropped one
 * connection stays in the set, as for a CLEAN one. The write below fails on
 * the first session and succeeds on the replacement.
 */
TEST(MirrorOstTest, a_dirty_member_that_fails_once_is_replaced) {
    Queue queue(16);
    rawstor::tests::Server server1(8840, 256);
    rawstor::tests::Server server2(8841, 256);
    std::string target = (rawstor::tests::loc("ost", 8840) +
                          "/00000000-0000-7000-8000-0000000000c1,") +
                         (rawstor::tests::loc("ost", 8841) +
                          "/00000000-0000-7000-8000-0000000000c1");
    const RawstorFrameMetaPayload legacy = clean_legacy_meta();

    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 6, -EIO);
    }
    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 2, 4);
        s.cmd_flush(RAWSTOR_MAGIC, 3, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 4, 0);
    }
    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 6, 4);
        s.cmd_flush(RAWSTOR_MAGIC, 7, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 8, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    rawstor::tests::ScopedStderrCapture capture;
    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    object_close_clean(queue, object);
    std::string log = capture.take();
    EXPECT_EQ(log.find("Mirror member degraded"), std::string::npos) << log;
}

/*
 * A member whose session was replaced while the chunk is DIRTY may belong to
 * a server that restarted and lost writes it acknowledged: its copy is LOST
 * (Slot::open()). Reads go to the other member until the heal has dealt with
 * it. The first member below fails its write once, is reconnected, and says
 * LOST when asked for its state; the read is served by the second.
 */
TEST(MirrorOstTest, a_reconnected_member_found_lost_is_not_read_first) {
    Queue queue(16);
    rawstor::tests::Server server1(8842, 256);
    rawstor::tests::Server server2(8843, 256);
    std::string target = (rawstor::tests::loc("ost", 8842) +
                          "/00000000-0000-7000-8000-0000000000c2,") +
                         (rawstor::tests::loc("ost", 8843) +
                          "/00000000-0000-7000-8000-0000000000c2");
    const RawstorFrameMetaPayload legacy = clean_legacy_meta();
    RawstorFrameMetaPayload lost = legacy;
    lost.state = RAWSTOR_OBJECT_SYNC_STATE_LOST;

    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 6, -EIO);
    }
    {
        // The replacement session takes the write, and then reports LOST.
        // Nothing is read from it.
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 2, 4);
        s.cmd_meta(RAWSTOR_MAGIC, 3, 0, lost);
        s.cmd_flush(RAWSTOR_MAGIC, 4, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 5, 0);
    }
    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 6, 4);
        s.cmd_read(RAWSTOR_MAGIC, 7, "ping", 4);
        s.cmd_flush(RAWSTOR_MAGIC, 8, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 9, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);
    std::string data(4, '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "ping");
    object_close_clean(queue, object);
}

/*
 * A member found LOST after its session was replaced is not a fallback for
 * the member that was trusted: when that one fails the read, the read
 * fails, instead of returning what a restarted server may have lost.
 */
TEST(
    MirrorOstTest, a_reconnected_member_found_lost_does_not_serve_in_its_place
) {
    Queue queue(16);
    rawstor::tests::Server server1(8844, 256);
    rawstor::tests::Server server2(8845, 256);
    std::string target = (rawstor::tests::loc("ost", 8844) +
                          "/00000000-0000-7000-8000-0000000000c3,") +
                         (rawstor::tests::loc("ost", 8845) +
                          "/00000000-0000-7000-8000-0000000000c3");
    const RawstorFrameMetaPayload legacy = clean_legacy_meta();
    RawstorFrameMetaPayload lost = legacy;
    lost.state = RAWSTOR_OBJECT_SYNC_STATE_LOST;

    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 6, -EIO);
    }
    {
        // After the write it reports LOST; nothing is read from it.
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 2, 4);
        s.cmd_meta(RAWSTOR_MAGIC, 3, 0, lost);
        s.cmd_flush(RAWSTOR_MAGIC, 4, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 5, 0);
    }
    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_sync_prepare(RAWSTOR_MAGIC, 2, 0, legacy);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 4, 0, legacy);
        s.cmd_write(RAWSTOR_MAGIC, 6, 4);
        s.cmd_read_error(RAWSTOR_MAGIC, 7, -EIO);
    }
    // The read is repeated on replacement sessions for the whole retry
    // budget, and fails every time.
    for (int attempt = 2; attempt <= 3; ++attempt) {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read_error(RAWSTOR_MAGIC, 2, -EIO);
    }
    {
        // The close finds the session gone, and replaces it.
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_flush(RAWSTOR_MAGIC, 2, 0);
        s.cmd_leave(RAWSTOR_MAGIC, 3, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string ping = "ping";
    object_write(queue, object, ping.data(), ping.size(), 0, 0);

    bool completed = false;
    int error = 0;
    std::string data(4, '\0');
    auto cb = std::make_unique<std::function<void(size_t, int)>>(
        [&completed, &error](size_t, int e) {
            error = e;
            completed = true;
        }
    );
    ASSERT_EQ(
        rawstor_object_pread(
            object, data.data(), data.size(), 0, callback, cb.get()
        ),
        0
    );
    cb.release();
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(20);
    while (!completed && std::chrono::steady_clock::now() < until) {
        rawio_wait_timeout(queue, 10);
    }
    ASSERT_TRUE(completed);
    EXPECT_NE(error, 0);
    object_close(queue, object);
}

/*
 * When multiple copies are in sync and no reference copy is pinned,
 * consecutive reads rotate across them so load spreads across mirrors.
 */
TEST(MirrorOstTest, reads_round_robin_across_in_sync_copies) {
    Queue queue(16);
    rawstor::tests::Server server1(8846, 256);
    rawstor::tests::Server server2(8847, 256);
    std::string target = rawstor::tests::loc("ost", 8846) +
                         "/00000000-0000-7000-8000-0000000000c4," +
                         rawstor::tests::loc("ost", 8847) +
                         "/00000000-0000-7000-8000-0000000000c4";
    const RawstorFrameMetaPayload legacy = clean_legacy_meta();

    {
        rawstor::tests::Session s(server1);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read(RAWSTOR_MAGIC, 2, "aaa1", 4);
        s.cmd_read(RAWSTOR_MAGIC, 3, "aaa2", 4);
        s.cmd_leave(RAWSTOR_MAGIC, 4, 0);
    }
    {
        rawstor::tests::Session s(server2);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, legacy);
        s.cmd_read(RAWSTOR_MAGIC, 2, "bbb1", 4);
        s.cmd_read(RAWSTOR_MAGIC, 3, "bbb2", 4);
        s.cmd_leave(RAWSTOR_MAGIC, 4, 0);
    }

    RawstorObject* object = nullptr;
    ASSERT_EQ(target_open(queue, target, &object), 0);

    std::string data(4, '\0');
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "aaa1");
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "bbb1");
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "aaa2");
    object_read(queue, object, data.data(), data.size(), 0);
    EXPECT_EQ(data, "bbb2");

    object_close_clean(queue, object);
}

} // unnamed namespace
