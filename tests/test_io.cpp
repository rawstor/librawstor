#include "backend.hpp"
#include "opts.h"
#include "ost_server.hpp"
#include "ports.hpp"
#include "rawio_sync.hpp"
#include "server.hpp"
#include "session.hpp"
#include "slot.hpp"
#include "tmp_dir.hpp"

#include <rawio/awaitable.hpp>
#include <rawio/queue.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/hash.h>
#include <rawstd/logging.h>
#include <rawstd/socket.h>
#include <rawstd/uri.hpp>

#include <rawstor/object.h>
#include <rawstor/protocol.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <system_error>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {

// A freshly-created, clean object's META answer -- used by every
// OstIOTest that opens an object via the local Object class below:
// Target::open() fetches this from the META Slot::open() sends right
// after SET_OBJECT (see its own comment), for every reachable
// member -- Chunk::create()'s own overall spec comes straight out of
// that same answer, no separate round trip.
const RawstorFrameMetaPayload clean_meta_1mb = {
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

// Used by Object's close (in _close()): rawstor_object_close()'s
// ssize_t result callback shape (negative -> -errno, zero -> success)
// has nothing else to report.
struct Result {
    int error = 0;
    bool done = false;
};

int result_cb(ssize_t result, void* data) {
    Result* r = static_cast<Result*>(data);
    r->error = result < 0 ? static_cast<int>(-result) : 0;
    r->done = true;
    return 0;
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

class Object {
private:
    Queue& _queue;
    std::string _target;
    RawstorObject* _object;

    void _close() {
        if (_object != nullptr) {
            Result result;
            int res = rawstor_object_close(_object, result_cb, &result);
            if (res < 0) {
                rawstd_error("%s\n", strerror(-res));
            } else {
                try {
                    while (!result.done) {
                        _queue.wait();
                    }
                } catch (const std::exception& e) {
                    rawstd_error("%s\n", e.what());
                }
                if (result.error) {
                    rawstd_error("%s\n", strerror(result.error));
                }
            }
            _object = nullptr;
        }
    }

public:
    Object(Queue& queue, const std::string& target, size_t size) :
        _queue(queue),
        _target(target),
        _object(nullptr) {
        RawstorObjectSpec spec{
            .size = size,
            .width = 1,
            .chunk_size = 0,
            .stripe_width = 0,
            .failure_domain = 0,
        };
        ssize_t res =
            rawstor::tests::sync_run(_queue, [&](auto cb, void* data) {
                return rawstor_target_create(
                    _queue, target.c_str(), &spec, cb, data
                );
            });
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR((int)-res);
        }

        try {
            ssize_t ores =
                rawstor::tests::sync_run(_queue, [&](auto cb, void* data) {
                    return rawstor_target_open(
                        _queue, _target.c_str(), 0, &_object, cb, data
                    );
                });
            if (ores < 0) {
                RAWSTD_THROW_SYSTEM_ERROR((int)-ores);
            }
        } catch (...) {
            _close();
            throw;
        }
    }

    Object(const Object&) = delete;
    Object(Object&&) = delete;
    ~Object() {
        _close();
        try {
            rawstor::tests::sync_run(_queue, [&](auto cb, void* data) {
                return rawstor_target_remove(_queue, _target.c_str(), cb, data);
            });
        } catch (const std::exception& e) {
            rawstd_error("%s\n", e.what());
        }
    }

    Object& operator=(const Object&) = delete;
    Object& operator=(Object&&) = delete;

    inline const std::string& target() const noexcept { return _target; }

    inline RawstorObject* raw() const noexcept { return _object; }

    void read(void* buf, size_t size) {
        bool completed = false;
        auto cb = std::make_unique<std::function<void(size_t, int)>>(
            [&completed, &size](size_t result, int error) {
                if (error) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
                if (result != size) {
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }
                completed = true;
            }
        );
        int res =
            rawstor_object_pread(_object, buf, size, 0, callback, cb.get());
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
        cb.release();

        while (!completed) {
            try {
                _queue.wait();
            } catch (...) {
                if (!completed) {
                    throw;
                }
            }
        }
    }

    void write(const void* buf, size_t size) {
        bool completed = false;
        auto cb = std::make_unique<std::function<void(size_t, int)>>(
            [&completed, &size](size_t result, int error) {
                if (error) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
                if (result != size) {
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }
                completed = true;
            }
        );
        int res = rawstor_object_pwrite(
            _object, buf, size, 0, false, callback, cb.get()
        );
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
        cb.release();

        while (!completed) {
            try {
                _queue.wait();
            } catch (...) {
                if (!completed) {
                    throw;
                }
            }
        }
    }

    void flush() {
        ssize_t res =
            rawstor::tests::sync_run(_queue, [&](auto cb, void* data) {
                return rawstor_object_flush(_object, cb, data);
            });
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR((int)-res);
        }
    }

    void discard(size_t size) {
        bool completed = false;
        auto cb = std::make_unique<std::function<void(size_t, int)>>(
            [&completed, &size](size_t result, int error) {
                if (error) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
                if (result != size) {
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }
                completed = true;
            }
        );
        int res = rawstor_object_discard(_object, size, 0, callback, cb.get());
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
        cb.release();

        while (!completed) {
            try {
                _queue.wait();
            } catch (...) {
                if (!completed) {
                    throw;
                }
            }
        }
    }

    void write_zeroes(size_t size, bool unmap, bool sync) {
        bool completed = false;
        auto cb = std::make_unique<std::function<void(size_t, int)>>(
            [&completed, &size](size_t result, int error) {
                if (error) {
                    RAWSTD_THROW_SYSTEM_ERROR(error);
                }
                if (result != size) {
                    RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
                }
                completed = true;
            }
        );
        int res = rawstor_object_write_zeroes(
            _object, size, 0, unmap, sync, callback, cb.get()
        );
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
        cb.release();

        while (!completed) {
            try {
                _queue.wait();
            } catch (...) {
                if (!completed) {
                    throw;
                }
            }
        }
    }
};

TEST(FileIOTest, basics) {
    rawstor::tests::TmpDir dir;
    std::filesystem::path path =
        dir.path() / "00000000-0000-7000-8000-000000000000";
    std::ostringstream oss;
    oss << "file://" << path.string();
    std::string target = oss.str();

    Queue queue(16);

    Object object(queue, target, 1ull << 20);

    std::string write_data = "ping";
    EXPECT_NO_THROW(object.write(write_data.data(), write_data.length()));

    EXPECT_NO_THROW(object.flush());

    std::string read_data(4, '\0');
    EXPECT_NO_THROW(object.read(read_data.data(), read_data.length()));

    EXPECT_EQ(read_data, "ping");
}

TEST(FileIOTest, flush) {
    rawstor::tests::TmpDir dir;
    std::filesystem::path path =
        dir.path() / "00000000-0000-7000-8000-000000000001";
    std::ostringstream oss;
    oss << "file://" << path.string();
    std::string target = oss.str();

    Queue queue(16);

    Object object(queue, target, 1ull << 20);

    std::string write_data = "ping";
    EXPECT_NO_THROW(object.write(write_data.data(), write_data.length()));
    EXPECT_NO_THROW(object.flush());
}

TEST(OstIOTest, basics) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write(RAWSTOR_MAGIC, 2, 4);
        // Explicit flush() below, then read() -- Object's destructor
        // closes afterward with nothing left unflushed, so close() itself
        // doesn't dispatch another flush (see Object::close()'s own doc
        // comment).
        s.cmd_flush(RAWSTOR_MAGIC, 3, 0);
        s.cmd_read(RAWSTOR_MAGIC, 4, "pong", 4);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_NO_THROW(object.write(ping.data(), ping.length()));

    EXPECT_NO_THROW(object.flush());

    std::string pong(4, '\0');
    EXPECT_NO_THROW(object.read(pong.data(), pong.length()));
    EXPECT_EQ(pong, "pong");
}

TEST(OstIOTest, discard_and_write_zeroes) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_discard(RAWSTOR_MAGIC, 2, 4);
        s.cmd_write_zeroes(RAWSTOR_MAGIC, 3, 4);
        // Object's destructor closes -- close() now flushes first (see
        // Object::close()'s own doc comment); write_zeroes() left it dirty
        // the same way pwrite() does.
        s.cmd_flush(RAWSTOR_MAGIC, 4, 0);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    EXPECT_NO_THROW(object.discard(4));
    EXPECT_NO_THROW(object.write_zeroes(4, /*unmap=*/false, /*sync=*/false));
}

TEST(OstIOTest, flush) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write(RAWSTOR_MAGIC, 2, 4);
        s.cmd_flush(RAWSTOR_MAGIC, 3, 0);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_NO_THROW(object.write(ping.data(), ping.length()));
    EXPECT_NO_THROW(object.flush());
}

TEST(OstIOTest, set_object_fail) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // set_object() itself is just SET_OBJECT (see Backend::set_object()'s
    // own comment) -- META only ever goes out after a successful
    // SET_OBJECT (Slot::open()'s own gather()), so a SET_OBJECT that
    // always fails, as here, never gets that far. Every attempt is the
    // same single failing SET_OBJECT: Slot::open()'s own first attempt
    // (against the backend create() already connected) plus
    // _reconnect()'s own internal retry (rawstor_opts_io_attempts()
    // attempts) -- one more than io_attempts total sessions, every one
    // starting with a fresh SET_OBJECT (cid 0).
    for (unsigned int i = 0; i < rawstor_opts_io_attempts() + 1; ++i) {
        rawstor::tests::Session s(server);
        s.cmd_set_object(0, 0, 0);
    }

    EXPECT_THROW(
        { Object object(queue, target, 1ull << 20); }, std::system_error
    );
}

TEST(OstIOTest, set_object_error) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // Unlike set_object_fail above, a SET_OBJECT the server answers with
    // ENOENT means its copy is missing (docs/mirroring.md, case F10), not
    // a connectivity problem: Slot::open() doesn't reconnect and retry it,
    // so there's exactly one session. With no other member to recreate it
    // from, the open fails ENOENT itself.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, -ENOENT);
    }

    try {
        Object object(queue, target, 1ull << 20);
        ADD_FAILURE() << "expected the open to fail";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ENOENT);
    }
}

TEST(OstIOTest, set_object_disconnect) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // Unlike set_object_fail/set_object_error above, nothing here ever
    // responds at all -- not even to SET_OBJECT, which Slot::open()
    // sends first (see its own comment): every session is just accepted
    // and closed, with no read or response of its own scripted. Same
    // count as set_object_fail/set_object_error above, and for the same
    // reason -- Slot::open()'s own first attempt (against the backend
    // create() already connected) plus _reconnect()'s own
    // internal retry (rawstor_opts_io_attempts() attempts).
    for (unsigned int i = 0; i < rawstor_opts_io_attempts() + 1; ++i) {
        rawstor::tests::Session s(server);
    }

    EXPECT_THROW(
        { Object object(queue, target, 1ull << 20); }, std::system_error
    );
}

TEST(OstIOTest, write_fail) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // The first session is the one Target::open() itself drives:
    // Slot::open() sends SET_OBJECT (Backend::set_object()) and then META
    // (Backend::meta()). Every session after it is a lower-level
    // reconnect from the write retry below via Slot::_reconnect(),
    // which sends the same SET_OBJECT, META pair.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write(0, 2, 4);
    }

    for (unsigned int i = 1; i < rawstor_opts_io_attempts(); ++i) {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write(0, 2, 4);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_THROW(object.write(ping.data(), ping.length()), std::system_error);
}

TEST(OstIOTest, write_error) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // ENOENT is a permanent backend rejection (see Slot::_with_retry()'s
    // is_permanent_backend_error()): the connection is fine, so this
    // never reconnects, and retrying can never turn ENOENT into success,
    // so it doesn't retry at all -- exactly one session handles
    // SET_OBJECT, META, and the WRITE.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, -ENOENT);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_THROW(object.write(ping.data(), ping.length()), std::system_error);
}

// A refusal for lack of rights is not retried either: one session sees the
// whole of it, as with ENOENT above.
static void expect_write_refused_without_retry(int error) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, -error);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_THROW(object.write(ping.data(), ping.length()), std::system_error);
}

TEST(OstIOTest, write_not_permitted_is_not_retried) {
    expect_write_refused_without_retry(EPERM);
}

TEST(OstIOTest, write_access_denied_is_not_retried) {
    expect_write_refused_without_retry(EACCES);
}

// A full backend stays full: retrying (and reconnecting before each retry)
// only delays the failure.
TEST(OstIOTest, write_no_space_is_not_retried) {
    expect_write_refused_without_retry(ENOSPC);
}

// A Slot told to abandon its retries fails an operation on its first
// failure: the retry on a replacement session that would have succeeded is
// not made. Once told to retry again, the next operation replaces the
// session as usual.
TEST(OstIOTest, abandoned_retries_fail_at_once) {
    rawstor::tests::Server server(8753, 256);
    auto queue = rawio::Queue::create(16);
    auto run = [&queue]<typename T>(rawstd::Task<T> t) -> T {
        while (!t.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        return t.get();
    };
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000000"), 0
    );

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, -EIO, clean_meta_1mb);
    }
    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    std::unique_ptr<rawstor::Slot> slot =
        run(rawstor::Slot::create(
            *queue, rawstd::URI((rawstor::tests::loc("ost", 8753)))
        ));

    slot->abandon_retries(true);
    try {
        run(slot->meta(id, 0));
        ADD_FAILURE() << "meta() succeeded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }

    slot->abandon_retries(false);
    std::vector<RawstorObjectMeta> metas = run(slot->meta(id, 0));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_EQ(metas.front().spec.size, clean_meta_1mb.size);

    run(slot->close());
}

// Abandoning the retries of an operation that waits out its backoff ends
// the wait: the operation fails at once with the error it was retrying.
TEST(OstIOTest, abandoned_retries_end_the_backoff_wait) {
    RawstorOpts opts{};
    opts.io_attempts = 10;
    opts.io_retry_backoff_base = 10000;
    rawstor_opts_initialize(&opts);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    rawstor::tests::Server server(8753, 256);
    auto queue = rawio::Queue::create(16);
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000000"), 0
    );

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, -EIO, clean_meta_1mb);
    }
    // The reconnect succeeds; the retry then waits out its backoff.
    {
        rawstor::tests::Session s(server);
    }

    rawstd::Task<std::unique_ptr<rawstor::Slot>> create = rawstor::Slot::create(
        *queue, rawstd::URI((rawstor::tests::loc("ost", 8753)))
    );
    while (!create.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    std::unique_ptr<rawstor::Slot> slot = create.get();

    rawstd::Task<std::vector<RawstorObjectMeta>> meta = slot->meta(id, 0);
    bool parked = false;
    for (int i = 0; i < 100 && !parked && !meta.done(); ++i) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            parked = e.code().value() == ETIME;
        }
    }
    ASSERT_TRUE(parked);
    ASSERT_FALSE(meta.done());

    slot->abandon_retries(true);
    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!meta.done() && std::chrono::steady_clock::now() < until) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error&) {
        }
    }
    ASSERT_TRUE(meta.done());
    try {
        meta.get();
        ADD_FAILURE() << "meta() succeeded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EIO);
    }

    rawstd::Task<void> close = slot->close();
    while (!close.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    close.get();
}

// A server that could not be reached and is back ends the backoff waits: the
// operation that reconnected and the one still waiting are both repeated at
// once.
TEST(OstIOTest, reconnect_after_an_outage_ends_the_backoff_waits) {
    RawstorOpts opts{};
    opts.io_attempts = 10;
    opts.io_retry_backoff_base = 10000;
    rawstor_opts_initialize(&opts);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    rawstor::tests::Server server(8754, 256);
    auto queue = rawio::Queue::create(16);
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000000"), 0
    );

    // A retried meta() reads its arguments again: they outlive the call here.
    const RawstdUUID no_version{};

    {
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, -EIO, clean_meta_1mb);
    }
    // The first reconnect fails: dropped before its handshake.
    server.accept("refused");
    server.close("refused");

    rawstd::Task<std::unique_ptr<rawstor::Slot>> create = rawstor::Slot::create(
        *queue, rawstd::URI((rawstor::tests::loc("ost", 8754)))
    );
    while (!create.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    std::unique_ptr<rawstor::Slot> slot = create.get();

    rawstd::Task<std::vector<RawstorObjectMeta>> first =
        slot->meta(id, 0, no_version);
    bool parked = false;
    for (int i = 0; i < 100 && !parked && !first.done(); ++i) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error& e) {
            parked = e.code().value() == ETIME;
        }
    }
    ASSERT_TRUE(parked);
    ASSERT_FALSE(first.done());

    {
        // The server is back.
        rawstor::tests::Session s(server);
        s.cmd_meta(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);

        rawstd::Task<std::vector<RawstorObjectMeta>> second =
            slot->meta(id, 0, no_version);
        auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while ((!first.done() || !second.done()) &&
               std::chrono::steady_clock::now() < until) {
            try {
                queue->wait_timeout(100);
            } catch (const std::system_error&) {
            }
        }
        EXPECT_TRUE(first.done());
        EXPECT_TRUE(second.done());
        if (!first.done() || !second.done()) {
            // Nothing may be in flight when the queue goes.
            slot->abandon_retries(true);
            while (!first.done() || !second.done()) {
                queue->wait_timeout(rawstor_opts_tcp_user_timeout());
            }
        }
        EXPECT_EQ(first.get().size(), 1u);
        EXPECT_EQ(second.get().size(), 1u);

        rawstd::Task<void> close = slot->close();
        while (!close.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        close.get();
    }
}

// A live server that rejects a replacement session, at SET_OBJECT or at META,
// is not an outage: the retry after a later replacement waits its backoff as
// usual.
void check_rejected_reconnect(bool at_meta) {
    RawstorOpts opts{};
    opts.io_attempts = 10;
    opts.io_retry_backoff_base = 500;
    rawstor_opts_initialize(&opts);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    rawstor::tests::Server server(8755, 256);
    auto queue = rawio::Queue::create(16);
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000000"), 0
    );
    // A retried meta() reads its arguments again: they outlive the call here.
    const RawstdUUID no_version{};

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_meta(RAWSTOR_MAGIC, 2, -EIO, clean_meta_1mb);
    }
    {
        rawstor::tests::Session s(server);
        if (at_meta) {
            s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
            s.cmd_meta(RAWSTOR_MAGIC, 1, -EIO, clean_meta_1mb);
        } else {
            s.cmd_set_object(RAWSTOR_MAGIC, 0, -EIO);
        }
    }

    rawstd::Task<std::unique_ptr<rawstor::Slot>> create = rawstor::Slot::create(
        *queue, rawstd::URI((rawstor::tests::loc("ost", 8755)))
    );
    while (!create.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    std::unique_ptr<rawstor::Slot> slot = create.get();

    rawstd::Task<RawstorObjectMeta> open =
        slot->open(no_version, id, 0, RAWSTOR_READONLY, no_version);
    while (!open.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    open.get();

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_meta(RAWSTOR_MAGIC, 2, 0, clean_meta_1mb);

        const auto start = std::chrono::steady_clock::now();
        rawstd::Task<std::vector<RawstorObjectMeta>> meta =
            slot->meta(id, 0, no_version);
        while (!meta.done()) {
            try {
                queue->wait_timeout(100);
            } catch (const std::system_error&) {
            }
        }
        EXPECT_EQ(meta.get().size(), 1u);
        // Two waits, of at least half of 500 and 1000 ms.
        EXPECT_GE(
            std::chrono::steady_clock::now() - start,
            std::chrono::milliseconds(700)
        );

        rawstd::Task<void> close = slot->close();
        while (!close.done()) {
            queue->wait_timeout(rawstor_opts_tcp_user_timeout());
        }
        close.get();
    }
}

TEST(OstIOTest, rejected_set_object_keeps_the_backoff_wait) {
    check_rejected_reconnect(false);
}

TEST(OstIOTest, rejected_meta_keeps_the_backoff_wait) {
    check_rejected_reconnect(true);
}

// Retries abandoned while the session is being replaced do not start the
// backoff wait once the replacement is there: the operation fails at once.
TEST(OstIOTest, abandoned_during_reconnect_skips_the_backoff_wait) {
    RawstorOpts opts{};
    opts.io_attempts = 10;
    opts.io_retry_backoff_base = 10000;
    rawstor_opts_initialize(&opts);
    struct Restore {
        ~Restore() { rawstor_opts_initialize(nullptr); }
    } restore;

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_GE(listen_fd, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t addr_len = sizeof(addr);
    ASSERT_EQ(bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), addr_len), 0);
    ASSERT_EQ(
        getsockname(listen_fd, reinterpret_cast<sockaddr*>(&addr), &addr_len), 0
    );
    ASSERT_EQ(listen(listen_fd, 4), 0);

    auto handshake = [](int fd) {
        RawstorFrameHandshake request;
        if (recv(fd, &request, sizeof(request), MSG_WAITALL) !=
            static_cast<ssize_t>(sizeof(request))) {
            return;
        }
        struct {
            RawstorFrameResponse response;
            RawstorFrameHandshakePayload payload;
        } reply = {};
        reply.response.head.magic = RAWSTOR_MAGIC;
        reply.response.head.cmd = RAWSTOR_CMD_HANDSHAKE;
        reply.response.head.cid = request.head.cid;
        reply.response.body.res = sizeof(reply.payload);
        ssize_t ignored = send(fd, &reply, sizeof(reply), RAWSTD_MSG_NOSIGNAL);
        (void)ignored;
    };

    std::mutex mutex;
    std::condition_variable cv;
    bool handshake_requested = false;
    bool release_handshake = false;
    std::thread peer([&]() {
        // The first session: handshake, then dropped on the request.
        int fd = accept(listen_fd, nullptr, nullptr);
        if (fd >= 0) {
            rawstd_socket_set_nosigpipe(fd);
            handshake(fd);
            RawstorFrameBasic request;
            ssize_t ignored = recv(fd, &request, sizeof(request), MSG_WAITALL);
            (void)ignored;
            ::close(fd);
        }
        // The replacement: its handshake is held back.
        int second = accept(listen_fd, nullptr, nullptr);
        if (second >= 0) {
            rawstd_socket_set_nosigpipe(second);
            {
                std::lock_guard<std::mutex> lock(mutex);
                handshake_requested = true;
            }
            cv.notify_all();
            std::unique_lock<std::mutex> lock(mutex);
            cv.wait_for(lock, std::chrono::seconds(5), [&]() {
                return release_handshake;
            });
            lock.unlock();
            handshake(second);
            ::close(second);
        }
    });

    auto queue = rawio::Queue::create(16);
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000000"), 0
    );
    rawstd::Task<std::unique_ptr<rawstor::Slot>> create = rawstor::Slot::create(
        *queue,
        rawstd::URI("ost://127.0.0.1:" + std::to_string(ntohs(addr.sin_port)))
    );
    while (!create.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    std::unique_ptr<rawstor::Slot> slot = create.get();

    rawstd::Task<std::vector<RawstorObjectMeta>> meta = slot->meta(id, 0);
    // The replacement is connected and waits for its handshake.
    auto wait_until =
        std::chrono::steady_clock::now() + std::chrono::seconds(5);
    for (;;) {
        {
            std::lock_guard<std::mutex> lock(mutex);
            if (handshake_requested) {
                break;
            }
        }
        ASSERT_LT(std::chrono::steady_clock::now(), wait_until);
        try {
            queue->wait_timeout(20);
        } catch (const std::system_error&) {
        }
    }
    ASSERT_FALSE(meta.done());

    slot->abandon_retries(true);
    {
        std::lock_guard<std::mutex> lock(mutex);
        release_handshake = true;
    }
    cv.notify_all();

    auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!meta.done() && std::chrono::steady_clock::now() < until) {
        try {
            queue->wait_timeout(100);
        } catch (const std::system_error&) {
        }
    }
    peer.join();
    ::close(listen_fd);
    ASSERT_TRUE(meta.done());
    EXPECT_THROW(meta.get(), std::system_error);

    slot->abandon_retries(false);
    rawstd::Task<void> close = slot->close();
    while (!close.done()) {
        queue->wait_timeout(rawstor_opts_tcp_user_timeout());
    }
    close.get();
}

TEST(OstIOTest, write_busy_retries_without_reconnect) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // A single session handles SET_OBJECT, META, an EBUSY response to
    // the first WRITE, and a second WRITE that succeeds -- all on the SAME
    // connection. If the retry reconnected instead (like it does for
    // every other error), this session would never see that second WRITE
    // and the test would hang waiting for a connection nothing here
    // accepts.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, -EBUSY);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 3, 4);
        // Object's destructor closes -- close() now flushes first since
        // the write above left it dirty.
        s.cmd_flush(RAWSTOR_MAGIC, 4, 0);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_NO_THROW(object.write(ping.data(), ping.length()));
}

// Same shape as write_hash_mismatch_reconnects below, but with a generic
// (non-EBUSY) backend rejection -- EIO here, retryable since it's not
// in Slot::_with_retry()'s is_permanent_backend_error() list.
// Confirms reconnect-before-every-retry is the general behavior now, not
// something special-cased to a hash mismatch/dropped connection alone:
// the first session only ever sees ONE WRITE -- if the retry reused it
// instead of reconnecting, this session would see a second WRITE next
// and the real (never-scripted) one would hang waiting for a connection
// nothing accepts.
TEST(OstIOTest, write_backend_error_retries_with_reconnect) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // The first session is the one Target::open() itself drives:
    // Slot::open() sends SET_OBJECT (Backend::set_object()) and then META
    // (Backend::meta()). The reconnect session below goes through
    // Slot::_reconnect() instead, which sends the same
    // SET_OBJECT, META pair.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, -EIO);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, 4);
        s.cmd_flush(RAWSTOR_MAGIC, 3, 0);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_NO_THROW(object.write(ping.data(), ping.length()));
}

// A hash mismatch is a well-formed response (EBADMSG in body.res, see
// ost/src/client.cpp), but unlike the EBUSY case above it must NOT retry
// on the same session: it means the client and server disagree about the
// payload just sent, so neither side can trust it still knows where the
// next frame header begins. The first session only ever sees
// ONE WRITE -- if the retry reused it instead of reconnecting, this
// session would see a second WRITE next and the real (never-scripted)
// one would hang waiting for a connection nothing accepts.
TEST(OstIOTest, write_hash_mismatch_reconnects) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // The first session is the one Target::open() itself drives:
    // Slot::open() sends SET_OBJECT (Backend::set_object()) and then META
    // (Backend::meta()). The reconnect session below goes through
    // Slot::_reconnect() instead, which sends the same
    // SET_OBJECT, META pair.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, -EBADMSG);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
        s.cmd_write_response(RAWSTOR_MAGIC, 2, 4);
        s.cmd_flush(RAWSTOR_MAGIC, 3, 0);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_NO_THROW(object.write(ping.data(), ping.length()));
}

TEST(OstIOTest, write_disconnect) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // The first session is the one Target::open() itself drives:
    // Slot::open() sends SET_OBJECT (Backend::set_object()) and then META
    // (Backend::meta()). Every lower-level reconnect from the write retry
    // below goes through Slot::_reconnect(), which sends the same
    // SET_OBJECT, META pair.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
    }

    for (unsigned int i = 1; i < rawstor_opts_io_attempts(); ++i) {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
        s.cmd_write_request(4);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    std::string ping = "ping";
    EXPECT_THROW(object.write(ping.data(), ping.length()), std::system_error);
}

TEST(OstIOTest, write_disconnect_concurrent) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // The object-open backend answers SET_OBJECT and then META (both sent
    // by Slot::open(), see its own comment) and *then* disconnects -- before
    // either concurrent write further down is even attempted on it -- same as
    // every one of its retries below. Both rawstor_object_pwrite() calls below
    // are issued back to back with no rawio_wait_timeout() in between, so
    // Backend::_add_op() runs for both before the client's event loop has had
    // any chance to deliver either op's own request send completion. This is
    // the window a stranded op used to fall into: registered in Backend::_ops,
    // but not yet "in flight" by BackendOp::in_flight()'s old (now removed)
    // definition.
    {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
    }
    for (unsigned int i = 1; i < rawstor_opts_io_attempts(); ++i) {
        rawstor::tests::Session s(server);
        s.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
        s.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
    }

    {
        rawstor::tests::Session s(server);
        s.cmd_release(RAWSTOR_MAGIC, 0, 0);
    }

    Object object(queue, target, 1ull << 20);

    bool done1 = false;
    bool done2 = false;
    int err1 = 0;
    int err2 = 0;
    auto cb1 = std::make_unique<std::function<void(size_t, int)>>(
        [&done1, &err1](size_t, int error) {
            done1 = true;
            err1 = error;
        }
    );
    auto cb2 = std::make_unique<std::function<void(size_t, int)>>(
        [&done2, &err2](size_t, int error) {
            done2 = true;
            err2 = error;
        }
    );

    std::string ping = "ping";
    std::string pong = "pong";

    int res = rawstor_object_pwrite(
        object.raw(), ping.data(), ping.length(), 0, false, callback, cb1.get()
    );
    ASSERT_GE(res, 0);
    cb1.release();

    res = rawstor_object_pwrite(
        object.raw(), pong.data(), pong.length(), 4, false, callback, cb2.get()
    );
    ASSERT_GE(res, 0);
    cb2.release();

    // A bounded, timeout-based pump rather than the blocking
    // Object::write() helper: an orphaned op would otherwise hang this
    // loop -- and the whole test binary -- forever instead of failing
    // the test. A write whose send() happens to succeed against an
    // already-dead connection (a real possibility: the RST from the
    // server closing early can still be in flight when the client's own
    // send() call goes out, so the kernel briefly accepts the data) has
    // no way to fail until TCP_USER_TIMEOUT gives up on it -- so this
    // budget must comfortably exceed rawstor_opts_tcp_user_timeout(), or
    // this loop can lose that race and fail the test even though the op
    // would have completed a moment later.
    unsigned int budget_ms = rawstor_opts_tcp_user_timeout() + 5000;
    for (unsigned int elapsed_ms = 0;
         elapsed_ms < budget_ms && !(done1 && done2); elapsed_ms += 100) {
        int wres = rawio_wait_timeout(queue, 100);
        if (wres < 0 && wres != -ETIME) {
            break;
        }
    }

    EXPECT_TRUE(done1) << "first write orphaned (never completed)";
    EXPECT_TRUE(done2) << "second write orphaned (never completed)";
    EXPECT_NE(err1, 0);
    EXPECT_NE(err2, 0);
}

// Answers whatever WRITE frames actually arrive next on `server` (echoing
// each one's own cid, since a retried write's cid isn't something a test
// can predict up front). This reacts to each frame's own header instead
// of pre-committing to a fixed count of reads: a fixed script of N
// pre-queued Server::read() calls leaves their N-1'th response enqueued
// only from inside the (N-1)'th read's own callback, which lands *behind*
// whichever of the other N-1 pre-queued reads are still sitting
// unconsumed in front of it -- and Server::read() has no timeout, so a
// read nothing ever satisfies (because fewer than N writes actually
// showed up) blocks the fake server's command thread forever, along with
// everything scripted after it.
//
// Every write left dirty (rawstor_object_pwrite() is called with
// sync=false below) makes Object::close() issue one real FLUSH over this
// same connection before closing it -- answered here once it arrives.
// Object::close() itself never sends a wire-level RELEASE (Backend::close()
// is a local socket close, not a protocol op); that only happens
// afterwards, when ~Object() calls rawstor_target_remove(), which opens
// its own brand new single-backend Slot to send it -- so once the
// object's connection is closed from this side too (mirroring the real
// client, which does the same right after flush() returns), this scripts
// a fresh accept() and answers that RELEASE on the new connection.
void auto_respond_writes_then_flush_and_release(
    rawstor::tests::Server& server, size_t write_payload_size,
    int32_t write_res, int32_t flush_res, int32_t release_res
) {
    server.read(
        "OST frame head <<<", sizeof(RawstorFrameHead),
        [&server, write_payload_size, write_res, flush_res,
         release_res](const void* buf) {
            RawstorFrameHead head = *static_cast<const RawstorFrameHead*>(buf);
            if (head.cmd == RAWSTOR_CMD_WRITE) {
                size_t rest_size = sizeof(RawstorFrameIO) -
                                   sizeof(RawstorFrameHead) +
                                   write_payload_size;
                server.read(
                    "RAWSTOR_CMD_WRITE (rest) <<<", rest_size,
                    [&server, head, write_res, write_payload_size, flush_res,
                     release_res](const void*) {
                        RawstorFrameResponse response = {
                            .head{
                                .magic = RAWSTOR_MAGIC,
                                .cmd = RAWSTOR_CMD_WRITE,
                                .cid = head.cid,
                            },
                            .body = {.hash = 0, .res = write_res},
                        };
                        server.write(
                            "RAWSTOR_CMD_WRITE >>>", &response, sizeof(response)
                        );
                        auto_respond_writes_then_flush_and_release(
                            server, write_payload_size, write_res, flush_res,
                            release_res
                        );
                    }
                );
            } else if (head.cmd == RAWSTOR_CMD_FLUSH) {
                size_t rest_size =
                    sizeof(RawstorFrameBasic) - sizeof(RawstorFrameHead);
                server.read(
                    "RAWSTOR_CMD_FLUSH (rest) <<<", rest_size,
                    [&server, head, flush_res, release_res](const void*) {
                        RawstorFrameResponse response = {
                            .head{
                                .magic = RAWSTOR_MAGIC,
                                .cmd = RAWSTOR_CMD_FLUSH,
                                .cid = head.cid,
                            },
                            .body = {.hash = 0, .res = flush_res},
                        };
                        server.write(
                            "RAWSTOR_CMD_FLUSH >>>", &response, sizeof(response)
                        );
                        server.close("SESSION >>> (after flush)");
                        server.accept("SESSION <<< (target remove)");
                        rawstor::tests::serve_handshake(server);
                        server.read(
                            "RAWSTOR_CMD_RELEASE <<<",
                            sizeof(RawstorFrameBasic), [](const void*) {}
                        );
                        RawstorFrameResponse release_response = {
                            .head{
                                .magic = RAWSTOR_MAGIC,
                                .cmd = RAWSTOR_CMD_RELEASE,
                                .cid = 0,
                            },
                            .body = {.hash = 0, .res = release_res},
                        };
                        server.write(
                            "RAWSTOR_CMD_RELEASE >>>", &release_response,
                            sizeof(release_response)
                        );
                    }
                );
            } else {
                throw std::runtime_error(
                    "auto_respond_writes_then_flush_and_release: unexpected "
                    "command magic=" +
                    std::to_string(head.magic) +
                    " cmd=" + std::to_string(head.cmd) +
                    " cid=" + std::to_string(head.cid)
                );
            }
        }
    );
}

// Regression: two writes share one backend. The first gets a well-formed
// response carrying an unexpected cmd (a plain std::system_error, not a
// dropped connection: nothing about the wire ever looks broken, no
// FIN/RST at any point), which Slot::_with_retry() reacts to by
// calling _reconnect(): swap in a fresh backend, then
// Backend::close() the old one. The second write is already sitting in
// that same old backend's _ops, purely waiting on a response of its own,
// when this happens -- _recv_pump has nothing of its own to ever notice
// here (the connection was never actually broken), so it can't be what
// rescues it. Backend::close() must fail whatever is still in _ops
// itself, or the second write has nothing left watching it and hangs
// forever.
//
// This is deliberately built around a same-backend *framing* error
// rather than a dropped connection: on a real loopback socket, closing
// the connection also sends the second write's own recv_pump a FIN it
// can (and, empirically, reliably does) notice on its own first, via the
// *pre-existing* correct handling of a genuine transport error --
// resolving the second write correctly regardless of the fix under test
// and making that version of this scenario nondeterministic. Answering
// with a well-formed-but-wrong-cmd response instead means nothing on the
// wire ever looks wrong at the socket level, so there's nothing for
// recv_pump to independently detect; the only thing that can ever tear
// this backend down is the explicit _reconnect() -> Backend::
// close() path this test exists to cover.
TEST(OstIOTest, write_orphaned_by_sibling_error_response) {
    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // Scripted with the raw Server API instead of Session: Session's
    // destructor unconditionally queues an actual close() of the
    // connection, which would send a FIN -- exactly what this test needs
    // to avoid (see the TEST's own doc comment above). This backend is
    // instead left to the client's own _reconnect() to tear
    // down; the server side only ever forget()s its bookkeeping of it
    // (see forget()'s own doc comment in server.hpp).
    server.accept("SESSION <<<");
    rawstor::tests::serve_handshake(server);
    // Slot::open() sends SET_OBJECT then META (see its own comment) --
    // replicated by hand here since this test can't use Session (see the
    // comment above), matching
    // Session::cmd_set_object_response()/cmd_meta_response()'s own wire shape.
    server.read(
        "RAWSTOR_CMD_SET_OBJECT <<<", sizeof(RawstorFrameSetObject),
        [](const void*) {}
    );
    RawstorFrameResponse set_object_response = {
        .head{
            .magic = RAWSTOR_MAGIC,
            .cmd = RAWSTOR_CMD_SET_OBJECT,
            .cid = 0,
        },
        .body = {.hash = 0, .res = 0},
    };
    server.write(
        "RAWSTOR_CMD_SET_OBJECT >>>", &set_object_response,
        sizeof(set_object_response)
    );
    server.read(
        "RAWSTOR_CMD_META <<<", sizeof(RawstorFrameBasic), [](const void*) {}
    );
    RawstorFrameResponse meta_response = {
        .head{
            .magic = RAWSTOR_MAGIC,
            .cmd = RAWSTOR_CMD_META,
            .cid = 1,
        },
        .body = {
            .hash = rawstd_hash_scalar(&clean_meta_1mb, sizeof(clean_meta_1mb)),
            .res = static_cast<int32_t>(sizeof(clean_meta_1mb)),
        },
    };
    iovec meta_iov[2] = {
        {.iov_base = &meta_response, .iov_len = sizeof(meta_response)},
        {
            .iov_base = const_cast<RawstorFrameMetaPayload*>(&clean_meta_1mb),
            .iov_len = sizeof(clean_meta_1mb),
        },
    };
    server.writev(
        "RAWSTOR_CMD_META >>>", meta_iov, sizeof(meta_iov) / sizeof(meta_iov[0])
    );
    server.read(
        "RAWSTOR_CMD_WRITE <<<", sizeof(RawstorFrameIO) + 4,
        [&server](const void* buf) {
            uint16_t cid = static_cast<const RawstorFrameIO*>(buf)->head.cid;
            // A well-formed response with the wrong cmd -- validate_cmd()
            // rejects it as EPROTO, a same-backend *framing* error rather
            // than a dropped connection (see this TEST's own doc comment
            // for why that distinction matters here).
            RawstorFrameResponse wrong_cmd_response = {
                .head{
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_FLUSH,
                    .cid = cid,
                },
                .body = {.hash = 0, .res = 0},
            };
            server.write(
                "RAWSTOR_CMD_WRITE >>> (wrong cmd)", &wrong_cmd_response,
                sizeof(wrong_cmd_response)
            );

            // Only scripted now, from inside this callback, instead of
            // up front alongside the session above: queued upfront,
            // this would already be sitting in the fake server's command
            // queue *before* the write-request read callback here ever
            // runs, so the server would work through this retry
            // session's accept()/etc. commands first and never actually
            // reach the error response above at all. Scripted here,
            // after that response is already queued to go out, it's
            // guaranteed to sit behind it.
            server.forget("SESSION (forgotten, connection left for the OS)");
            server.accept("SESSION <<< (retry target)");
            rawstor::tests::serve_handshake(server);
            server.read(
                "RAWSTOR_CMD_SET_OBJECT <<<", sizeof(RawstorFrameSetObject),
                [](const void*) {}
            );
            RawstorFrameResponse retry_set_object_response = {
                .head{
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_SET_OBJECT,
                    .cid = 0,
                },
                .body = {.hash = 0, .res = 0},
            };
            server.write(
                "RAWSTOR_CMD_SET_OBJECT >>>", &retry_set_object_response,
                sizeof(retry_set_object_response)
            );
            // _reconnect() reconnects via Backend::create() +
            // set_object() same as Target::open() itself, so this retry
            // target also gets a META round trip.
            server.read(
                "RAWSTOR_CMD_META <<<", sizeof(RawstorFrameBasic),
                [](const void*) {}
            );
            RawstorFrameResponse retry_meta_response = {
                .head{
                    .magic = RAWSTOR_MAGIC,
                    .cmd = RAWSTOR_CMD_META,
                    .cid = 1,
                },
                .body = {
                    .hash = rawstd_hash_scalar(
                        &clean_meta_1mb, sizeof(clean_meta_1mb)
                    ),
                    .res = static_cast<int32_t>(sizeof(clean_meta_1mb)),
                },
            };
            iovec retry_meta_iov[2] = {
                {.iov_base = &retry_meta_response,
                 .iov_len = sizeof(retry_meta_response)},
                {
                    .iov_base =
                        const_cast<RawstorFrameMetaPayload*>(&clean_meta_1mb),
                    .iov_len = sizeof(clean_meta_1mb),
                },
            };
            server.writev(
                "RAWSTOR_CMD_META >>>", retry_meta_iov,
                sizeof(retry_meta_iov) / sizeof(retry_meta_iov[0])
            );
            // Answers every WRITE that actually arrives (the retried
            // first write and the second write, in whatever order they
            // land) with its own cid echoed back, then the one FLUSH and
            // RELEASE the Object destructor and rawstor_target_remove()
            // send at the very end of this test, the latter on its own
            // fresh connection.
            auto_respond_writes_then_flush_and_release(server, 4, 4, 0, 0);
        }
    );

    Object object(queue, target, 1ull << 20);

    bool done1 = false;
    int err1 = 0;
    auto cb1 = std::make_unique<std::function<void(size_t, int)>>(
        [&done1, &err1](size_t, int error) {
            done1 = true;
            err1 = error;
        }
    );
    bool done2 = false;
    int err2 = 0;
    auto cb2 = std::make_unique<std::function<void(size_t, int)>>(
        [&done2, &err2](size_t, int error) {
            done2 = true;
            err2 = error;
        }
    );

    std::string ping = "ping";
    std::string pong = "pong";

    // Issued back to back, with no rawio_wait_timeout() in between:
    // Backend::_add_op() registers both into _ops before either's own
    // send is even submitted (io_uring only actually submits inside
    // Queue::wait()), so the second write is guaranteed to already be
    // sitting in _ops, on the one backend both share, well before the
    // first write's own round trip -- send, the server's error response,
    // Slot::_with_retry() reacting to it -- can possibly run.
    int res = rawstor_object_pwrite(
        object.raw(), ping.data(), ping.length(), 0, false, callback, cb1.get()
    );
    ASSERT_GE(res, 0);
    cb1.release();

    res = rawstor_object_pwrite(
        object.raw(), pong.data(), pong.length(), 4, false, callback, cb2.get()
    );
    ASSERT_GE(res, 0);
    cb2.release();

    // Bounded pump, same reasoning as write_disconnect_concurrent above:
    // an orphaned write would otherwise hang this loop -- and the whole
    // test binary -- forever.
    unsigned int budget_ms = rawstor_opts_tcp_user_timeout() + 5000;
    for (unsigned int elapsed_ms = 0;
         elapsed_ms < budget_ms && !(done1 && done2); elapsed_ms += 100) {
        int wres = rawio_wait_timeout(queue, 100);
        if (wres < 0 && wres != -ETIME) {
            break;
        }
    }

    EXPECT_TRUE(done1) << "first write orphaned (never completed)";
    EXPECT_TRUE(done2) << "second write orphaned (never completed)";
    EXPECT_EQ(err1, 0);
    EXPECT_EQ(err2, 0);
}

// Regression: many writes share one backend, all lose it at once (a
// genuine close, matching a real dropped connection). Backend::
// _fail_in_flight() force-fails every one of them synchronously, in a
// single loop, so their Slot::_with_retry() coroutines all resume
// in a tight burst -- each one's own _reconnect(be) call races
// the very same `be`: exactly one wins Slot::_reconnecting's dedup
// and actually reconnects, the rest return immediately and fall straight
// into their own backoff wait (Queue::timeout()), submitted back to back
// against the same io_uring ring before any of them has had a chance to
// pump a completion. This is the exact concurrency shape a real host
// under load produces (many in-flight guest writes, one dropped OST
// connection) -- and the shape this test exists to stress, since nothing
// above exercises more than two concurrent ops at once.
//
// Genuinely requires RAWSTOR_OPTS_IO_RETRY_BACKOFF_BASE to be nonzero,
// not just to "mean more" -- at the harness default (0, see tests/
// main.cpp's own doc comment for why) every deduped op's retry is
// immediate, so most of them retry before the
// winning reconnect above has actually installed the replacement,
// collide with the still-stale backend again, and burn through
// io_attempts on a single scripted reconnect this test never meant to
// need more than once. Skipped rather than run meaninglessly
// (or flakily) at 0 -- run with e.g.
// `RAWSTOR_OPTS_IO_RETRY_BACKOFF_BASE=20` to actually exercise it.
TEST(OstIOTest, write_many_concurrent_wire_errors_with_backoff) {
    if (rawstor_opts_io_retry_backoff_base() == 0) {
        GTEST_SKIP() << "needs a nonzero RAWSTOR_OPTS_IO_RETRY_BACKOFF_BASE "
                        "-- see this TEST's own doc comment";
    }

    constexpr int kWrites = 15;

    Queue queue(16);
    rawstor::tests::Server server(8753, 256);
    std::string target =
        (rawstor::tests::loc("ost", 8753) +
         "/00000000-0000-7000-8000-000000000000");

    {
        rawstor::tests::Session s(server);
        s.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
    }

    // A one-member target records its register like any other.
    {
        rawstor::tests::Session s(server);
        s.cmd_sync_accept(RAWSTOR_MAGIC, 0, 0, clean_meta_1mb);
    }

    // Raw Server API, same reasoning as write_orphaned_by_sibling_error_
    // response above: this session's own close() is scripted explicitly,
    // from inside the last write's own read callback, instead of via
    // Session's destructor (which would queue it too early, before any
    // of these kWrites requests has actually arrived).
    server.accept("SESSION <<<");
    rawstor::tests::serve_handshake(server);
    // Slot::open() sends SET_OBJECT then META (see its own comment) --
    // replicated by hand here since this test can't use Session (see the
    // comment above), matching
    // Session::cmd_set_object_response()/cmd_meta_response()'s own wire shape.
    server.read(
        "RAWSTOR_CMD_SET_OBJECT <<<", sizeof(RawstorFrameSetObject),
        [](const void*) {}
    );
    RawstorFrameResponse set_object_response = {
        .head{
            .magic = RAWSTOR_MAGIC,
            .cmd = RAWSTOR_CMD_SET_OBJECT,
            .cid = 0,
        },
        .body = {.hash = 0, .res = 0},
    };
    server.write(
        "RAWSTOR_CMD_SET_OBJECT >>>", &set_object_response,
        sizeof(set_object_response)
    );
    server.read(
        "RAWSTOR_CMD_META <<<", sizeof(RawstorFrameBasic), [](const void*) {}
    );
    RawstorFrameResponse meta_response = {
        .head{
            .magic = RAWSTOR_MAGIC,
            .cmd = RAWSTOR_CMD_META,
            .cid = 1,
        },
        .body = {
            .hash = rawstd_hash_scalar(&clean_meta_1mb, sizeof(clean_meta_1mb)),
            .res = static_cast<int32_t>(sizeof(clean_meta_1mb)),
        },
    };
    iovec meta_iov[2] = {
        {.iov_base = &meta_response, .iov_len = sizeof(meta_response)},
        {
            .iov_base = const_cast<RawstorFrameMetaPayload*>(&clean_meta_1mb),
            .iov_len = sizeof(clean_meta_1mb),
        },
    };
    server.writev(
        "RAWSTOR_CMD_META >>>", meta_iov, sizeof(meta_iov) / sizeof(meta_iov[0])
    );
    // Reads every one of the kWrites requests -- none of them ever gets
    // a response -- then closes on the last one, guaranteeing all
    // kWrites were fully sent (and are sitting in _ops) before the
    // connection dies out from under all of them at once.
    auto remaining = std::make_shared<int>(kWrites);
    for (int i = 0; i < kWrites; ++i) {
        server.read(
            "RAWSTOR_CMD_WRITE <<<", sizeof(RawstorFrameIO) + 4,
            [&server, remaining](const void*) {
                if (--*remaining == 0) {
                    server.close("SESSION >>> (after all writes, unanswered)");

                    server.accept("SESSION <<< (retry target)");
                    rawstor::tests::serve_handshake(server);
                    server.read(
                        "RAWSTOR_CMD_SET_OBJECT <<<",
                        sizeof(RawstorFrameSetObject), [](const void*) {}
                    );
                    RawstorFrameResponse retry_set_object_response = {
                        .head{
                            .magic = RAWSTOR_MAGIC,
                            .cmd = RAWSTOR_CMD_SET_OBJECT,
                            .cid = 0,
                        },
                        .body = {.hash = 0, .res = 0},
                    };
                    server.write(
                        "RAWSTOR_CMD_SET_OBJECT >>>",
                        &retry_set_object_response,
                        sizeof(retry_set_object_response)
                    );
                    // _reconnect() reconnects via Backend::create()
                    // + set_object() same as Target::open() itself, so
                    // this retry target also gets a META round trip.
                    server.read(
                        "RAWSTOR_CMD_META <<<", sizeof(RawstorFrameBasic),
                        [](const void*) {}
                    );
                    RawstorFrameResponse retry_meta_response = {
                        .head{
                            .magic = RAWSTOR_MAGIC,
                            .cmd = RAWSTOR_CMD_META,
                            .cid = 1,
                        },
                        .body = {
                            .hash = rawstd_hash_scalar(
                                &clean_meta_1mb, sizeof(clean_meta_1mb)
                            ),
                            .res = static_cast<int32_t>(sizeof(clean_meta_1mb)),
                        },
                    };
                    iovec retry_meta_iov[2] = {
                        {.iov_base = &retry_meta_response,
                         .iov_len = sizeof(retry_meta_response)},
                        {
                            .iov_base = const_cast<RawstorFrameMetaPayload*>(
                                &clean_meta_1mb
                            ),
                            .iov_len = sizeof(clean_meta_1mb),
                        },
                    };
                    server.writev(
                        "RAWSTOR_CMD_META >>>", retry_meta_iov,
                        sizeof(retry_meta_iov) / sizeof(retry_meta_iov[0])
                    );
                    // Answers every retried WRITE (in whatever order they
                    // land) with its own cid echoed back, then the one
                    // FLUSH and RELEASE the Object destructor and
                    // rawstor_target_remove() send at the very end of
                    // this test, the latter on its own fresh connection.
                    auto_respond_writes_then_flush_and_release(
                        server, 4, 4, 0, 0
                    );
                }
            }
        );
    }

    Object object(queue, target, 1ull << 20);

    bool done[kWrites] = {};
    int err[kWrites] = {};
    std::string payload = "ping";

    // Issued back to back, with no rawio_wait_timeout() in between --
    // same reasoning as write_orphaned_by_sibling_error_response above,
    // just kWrites-wide instead of two: every one of them is sitting in
    // _ops, on the one backend they all share, before any of their sends
    // -- let alone the connection dying -- has had a chance to run.
    for (int i = 0; i < kWrites; ++i) {
        auto cb = std::make_unique<std::function<void(size_t, int)>>(
            [&done, &err, i](size_t, int error) {
                done[i] = true;
                err[i] = error;
            }
        );
        int res = rawstor_object_pwrite(
            object.raw(), payload.data(), payload.length(), i * 4, false,
            callback, cb.get()
        );
        ASSERT_GE(res, 0);
        cb.release();
    }

    // Bounded pump, same reasoning as every other test above: an
    // orphaned write -- or a lost Queue::timeout() completion stranding
    // a backoff wait forever -- would otherwise hang this loop, and the
    // whole test binary, forever.
    unsigned int budget_ms = rawstor_opts_tcp_user_timeout() + 5000;
    auto all_done = [&done] {
        for (bool d : done) {
            if (!d) {
                return false;
            }
        }
        return true;
    };
    for (unsigned int elapsed_ms = 0; elapsed_ms < budget_ms && !all_done();
         elapsed_ms += 100) {
        int wres = rawio_wait_timeout(queue, 100);
        if (wres < 0 && wres != -ETIME) {
            break;
        }
    }

    for (int i = 0; i < kWrites; ++i) {
        EXPECT_TRUE(done[i]) << "write " << i << " orphaned (never completed)";
        EXPECT_EQ(err[i], 0) << "write " << i;
    }
}

rawstd::Task<void> read_then_read_again(
    rawstor::Backend& backend, int* first_error, int* second_error
) {
    char buf[4096];
    try {
        co_await backend.pread(buf, sizeof(buf), 0, 0);
    } catch (const std::system_error& e) {
        *first_error = e.code().value();
    }
    // Still inside the failure of the first read: the connection is gone,
    // so this read has nobody left to answer it.
    try {
        co_await backend.pread(buf, sizeof(buf), 0, 0);
    } catch (const std::system_error& e) {
        *second_error = e.code().value();
    }
}

TEST(OstIOTest, closing_metadata_connection_drains_an_unanswered_meta) {
    rawstor::tests::Server server(8892, 256);
    std::atomic<bool> requested(false);
    server.accept("metadata connection");
    rawstor::tests::serve_handshake(server);
    server.read("unanswered META", sizeof(RawstorFrameBasic), [&](const void*) {
        requested = true;
    });
    server.wait_close("metadata connection closed");

    const std::string written = "unrelated connection remains writable";
    rawstor::tests::Server data_server(8893, 256);
    rawstor::tests::Session data_session(data_server);
    data_session.cmd_write(RAWSTOR_MAGIC, 0, written.size());
    data_session.cmd_read(RAWSTOR_MAGIC, 1, written.data(), written.size());
    auto queue = rawio::Queue::create(32);
    auto finish = [&]<typename T>(rawstd::Task<T> task) -> T {
        while (!task.done()) {
            queue->wait_timeout(100);
        }
        return task.get();
    };
    auto data = finish(
        rawstor::Backend::create(
            *queue, rawstd::URI(rawstor::tests::loc("ost", 8893)), false
        )
    );
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-00000000010b"), 0
    );
    auto observer = finish(
        rawstor::Backend::create(
            *queue, rawstd::URI(rawstor::tests::loc("ost", 8892)), false
        )
    );
    const RawstdUUID version_id{};
    auto pending = observer->meta(id, 0, version_id);
    const auto until =
        std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!requested && std::chrono::steady_clock::now() < until) {
        try {
            queue->wait_timeout(20);
        } catch (const std::system_error& e) {
            if (e.code().value() != ETIME) {
                throw;
            }
        }
    }
    EXPECT_TRUE(requested);
    EXPECT_FALSE(pending.done());
    finish(observer->close());
    try {
        finish(std::move(pending));
        ADD_FAILURE() << "unanswered META succeeded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), ECONNABORTED);
    }
    EXPECT_EQ(
        finish(data->pwrite(written.data(), written.size(), 0, false, 0)),
        written.size()
    );
    std::string read(written.size(), '\0');
    EXPECT_EQ(finish(data->pread(read.data(), read.size(), 0, 0)), read.size());
    EXPECT_EQ(read, written);
    finish(data->close());
}

// Cancelling the queue under a pending OST read fails it with ECANCELED;
// a read its caller issues in response must fail too rather than wait
// forever on a receive pump that has already stopped.
TEST(OstIOTest, read_issued_from_a_cancelled_read_fails) {
    rawstor::tests::Server server(8820, 256);
    rawstor::tests::Session s(server);
    s.cmd_read_request();

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    rawstd::Task<std::shared_ptr<rawstor::Backend>> create =
        rawstor::Backend::create(
            *queue, rawstd::URI((rawstor::tests::loc("ost", 8820)))
        );
    while (!create.done()) {
        queue->wait_timeout(100);
    }
    std::shared_ptr<rawstor::Backend> backend = create.get();

    int first_error = 0;
    int second_error = 0;
    rawstd::Task<void> t =
        read_then_read_again(*backend, &first_error, &second_error);
    for (int i = 0; i < 5; ++i) {
        try {
            queue->wait_timeout(20);
        } catch (const std::system_error&) {
        }
    }
    ASSERT_FALSE(t.done());

    queue->cancel_all();
    for (int i = 0; i < 100 && !t.done(); ++i) {
        try {
            queue->wait_timeout(20);
        } catch (const std::system_error&) {
        }
    }
    ASSERT_TRUE(t.done());
    EXPECT_EQ(first_error, ECANCELED);
    EXPECT_NE(second_error, 0);
    rawstd::Task<void> close = backend->close();
    while (!close.done()) {
        queue->wait_timeout(100);
    }
}

// Both sides use a 512KiB receive BufferRing (32KiB x 16) and drain larger
// payloads incrementally via next_some(), so a 4MiB WRITE + READ/READV must
// round-trip without ENOBUFS.
TEST(OstIOTest, large_io_exceeding_receive_ring) {
    rawstor::tests::OstServer server(8821);
    std::string target =
        server.location() + "/00000000-0000-7000-8000-000000000042";

    Queue queue(64);
    constexpr size_t kSize = 4ull << 20;
    Object object(queue, target, kSize);

    std::vector<unsigned char> write_buf(kSize);
    for (size_t i = 0; i < kSize; ++i) {
        write_buf[i] =
            static_cast<unsigned char>((i * 131u + (i >> 12)) & 0xff);
    }
    ASSERT_NO_THROW(object.write(write_buf.data(), write_buf.size()));

    std::vector<unsigned char> read_buf(kSize, 0);
    ASSERT_NO_THROW(object.read(read_buf.data(), read_buf.size()));
    EXPECT_EQ(read_buf, write_buf);

    // Also exercise BackendOpReadV's iovec scatter path.
    std::vector<unsigned char> readv_buf(kSize, 0);
    iovec iov[4] = {
        {.iov_base = readv_buf.data(), .iov_len = kSize / 4},
        {.iov_base = readv_buf.data() + kSize / 4, .iov_len = kSize / 4},
        {.iov_base = readv_buf.data() + kSize / 2, .iov_len = kSize / 4},
        {.iov_base = readv_buf.data() + 3 * (kSize / 4), .iov_len = kSize / 4},
    };
    bool readv_done = false;
    auto cb = std::make_unique<std::function<void(size_t, int)>>(
        [&readv_done](size_t result, int error) {
            if (error) {
                RAWSTD_THROW_SYSTEM_ERROR(error);
            }
            if (result != kSize) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            readv_done = true;
        }
    );
    int res = rawstor_object_preadv(
        object.raw(), iov, 4, kSize, 0, callback, cb.get()
    );
    ASSERT_GE(res, 0);
    cb.release();
    while (!readv_done) {
        queue.wait();
    }
    EXPECT_EQ(readv_buf, write_buf);

    // Overlapping destination iovecs must still validate wire hash cleanly
    // because BackendOpReadV hashes received bytes before scattering.
    unsigned char overlap_buf[2] = {};
    iovec overlap_iov[2] = {
        {.iov_base = overlap_buf, .iov_len = sizeof(overlap_buf)},
        {.iov_base = overlap_buf, .iov_len = sizeof(overlap_buf)},
    };
    bool overlap_done = false;
    auto overlap_cb = std::make_unique<std::function<void(size_t, int)>>(
        [&overlap_done](size_t result, int error) {
            if (error) {
                RAWSTD_THROW_SYSTEM_ERROR(error);
            }
            if (result != 4) {
                RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
            }
            overlap_done = true;
        }
    );
    res = rawstor_object_preadv(
        object.raw(), overlap_iov, 2, 4, 0, callback, overlap_cb.get()
    );
    ASSERT_GE(res, 0);
    overlap_cb.release();
    while (!overlap_done) {
        queue.wait();
    }
    EXPECT_EQ(overlap_buf[0], write_buf[2]);
    EXPECT_EQ(overlap_buf[1], write_buf[3]);
}

// A peer declaring a META body larger than RawstorFrameMetaPayload must be
// rejected with EPROTO before any body buffer is allocated.
TEST(OstIOTest, meta_oversize_response_rejected) {
    rawstor::tests::Server server(8822, 256);
    rawstor::tests::Session s(server);
    s.cmd_meta_request();
    RawstorFrameResponse bad_resp = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_META,
                .cid = 0,
            },
        .body = {
            .hash = 0,
            .res = static_cast<int32_t>(sizeof(RawstorFrameMetaPayload) + 1),
        },
    };
    server.write("META oversize >>>", &bad_resp, sizeof(bad_resp));

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    rawstd::Task<std::shared_ptr<rawstor::Backend>> create =
        rawstor::Backend::create(
            *queue, rawstd::URI(rawstor::tests::loc("ost", 8822))
        );
    while (!create.done()) {
        queue->wait_timeout(100);
    }
    std::shared_ptr<rawstor::Backend> backend = create.get();

    RawstdUUID id = {};
    id.bytes[15] = 1;
    rawstd::Task<std::vector<RawstorObjectMeta>> meta = backend->meta(id, 0);
    while (!meta.done()) {
        queue->wait_timeout(100);
    }
    try {
        (void)meta.get();
        FAIL() << "expected EPROTO for oversized META response";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EPROTO);
    }

    rawstd::Task<void> close = backend->close();
    while (!close.done()) {
        queue->wait_timeout(100);
    }
}

// A fragmented non-streaming response (LIST) larger than the 512KiB receive
// ring must release its first item before awaiting subsequent chunks so it
// never deadlocks on ring exhaustion.
TEST(OstIOTest, fragmented_list_response_exceeding_ring) {
    constexpr size_t kEntries = 12000;
    constexpr size_t kBodyBytes = kEntries * sizeof(RawstorFrameListEntry);
    static_assert(kBodyBytes > (512u << 10));

    rawstor::tests::Server server(8823, 256);
    rawstor::tests::Session s(server);
    server.read(
        "RAWSTOR_CMD_LIST <<<", sizeof(RawstorFrameList), [](const void*) {}
    );

    RawstorFrameResponse resp = {
        .head =
            {
                .magic = RAWSTOR_MAGIC,
                .cmd = RAWSTOR_CMD_LIST,
                .cid = 0,
            },
        .body = {.hash = 0, .res = static_cast<int32_t>(kBodyBytes)},
    };
    server.write("LIST head >>>", &resp, sizeof(resp));

    std::vector<RawstorFrameListEntry> entries(kEntries);
    for (size_t i = 0; i < kEntries; ++i) {
        entries[i] = {};
        entries[i].type = RAWSTOR_LIST_ENTRY_CHUNK;
        entries[i].id[14] = static_cast<uint8_t>(((i + 1) >> 8) & 0xff);
        entries[i].id[15] = static_cast<uint8_t>((i + 1) & 0xff);
    }
    const unsigned char* ptr =
        reinterpret_cast<const unsigned char*>(entries.data());
    constexpr size_t kFrag = 8192;
    for (size_t off = 0; off < kBodyBytes; off += kFrag) {
        size_t n = std::min(kFrag, kBodyBytes - off);
        server.write("LIST chunk >>>", ptr + off, n);
    }

    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    rawstd::Task<std::shared_ptr<rawstor::Backend>> create =
        rawstor::Backend::create(
            *queue, rawstd::URI(rawstor::tests::loc("ost", 8823))
        );
    while (!create.done()) {
        queue->wait_timeout(100);
    }
    std::shared_ptr<rawstor::Backend> backend = create.get();

    std::vector<rawstor::ChunkGroup> chunks;
    RawstdUUID token = {};
    RawstdUUID nil_id = {};
    rawstd::Task<void> list =
        backend->list_chunks(nil_id, kEntries, chunks, token);
    while (!list.done()) {
        queue->wait_timeout(100);
    }
    ASSERT_NO_THROW(list.get());
    EXPECT_EQ(chunks.size(), kEntries - 1);

    rawstd::Task<void> close = backend->close();
    while (!close.done()) {
        queue->wait_timeout(100);
    }
}

} // unnamed namespace

TEST(OstIOTest, writer_transitions_reuse_one_connection) {
    Queue queue(16);
    rawstor::tests::Server server(19884, 256);
    const auto target = rawstor::tests::loc("ost", 19884) +
                        "/00000000-0000-7000-8000-000000000012";
    // All three binds on one TCP session with a continuous CID sequence.
    {
        rawstor::tests::Session session(server);
        for (uint16_t cid : {0, 3, 6}) {
            session.cmd_set_object(RAWSTOR_MAGIC, cid, 0);
            session.cmd_meta(RAWSTOR_MAGIC, cid + 1, 0, clean_meta_1mb);
            session.cmd_leave(RAWSTOR_MAGIC, cid + 2, 0);
        }
    }
    RawstorObject* object = nullptr;
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_target_open(
                    queue, target.c_str(), RAWSTOR_READONLY, &object, cb, data
                );
            }
        ),
        0
    );
    for (auto fn :
         {rawstor_object_acquire_writer, rawstor_object_release_writer,
          rawstor_object_close}) {
        ASSERT_EQ(
            rawstor::tests::sync_run(
                queue, [&](auto cb, void* data) { return fn(object, cb, data); }
            ),
            0
        );
    }
}

static void check_flush_order(bool write_replies_first) {
    Queue queue(16);
    rawstor::tests::Server server(19887, 256);
    const auto target = rawstor::tests::loc("ost", 19887) +
                        "/00000000-0000-7000-8000-000000000015";
    rawstor::tests::Session session(server);
    session.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
    session.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
    session.cmd_write(RAWSTOR_MAGIC, 2, 4);
    session.cmd_write_request(4);
    session.cmd_flush_request();
    if (write_replies_first) {
        session.cmd_write_response(RAWSTOR_MAGIC, 3, 4);
    }
    session.cmd_flush_response(RAWSTOR_MAGIC, 4, 0);
    RawstorObject* object = nullptr;
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_target_open(
                    queue, target.c_str(),
                    write_replies_first ? RAWSTOR_EXCLUSIVE_WRITER : 0, &object,
                    cb, data
                );
            }
        ),
        0
    );
    const char buf[] = "ping";
    Result earlier, later;
    auto complete = [](size_t n, int error, void* data) {
        EXPECT_EQ(n, 4u);
        return result_cb(-error, data);
    };
    ASSERT_EQ(
        rawstor_object_pwrite(object, buf, 4, 0, false, complete, &earlier), 0
    );
    ASSERT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                int status = rawstor_object_flush(object, cb, data);
                EXPECT_EQ(
                    rawstor_object_pwrite(
                        object, buf, 4, 4, false, complete, &later
                    ),
                    0
                );
                return status;
            }
        ),
        0
    );
    EXPECT_TRUE(earlier.done);
    EXPECT_EQ(earlier.error, 0);
    EXPECT_EQ(later.done, write_replies_first);
    if (!write_replies_first) {
        session.cmd_write_response(RAWSTOR_MAGIC, 3, 4);
    }
    while (!later.done) {
        queue.wait();
    }
    EXPECT_EQ(later.error, 0);
    // Cover the later write with an explicit flush or the one at close.
    if (write_replies_first) {
        Result flushed;
        ASSERT_EQ(rawstor_object_flush(object, result_cb, &flushed), 0);
        ASSERT_FALSE(flushed.done);
        session.cmd_flush(RAWSTOR_MAGIC, 5, 0);
        while (!flushed.done) {
            queue.wait();
        }
        EXPECT_EQ(flushed.error, 0);
    } else {
        session.cmd_flush(RAWSTOR_MAGIC, 5, 0);
    }
    session.cmd_leave(RAWSTOR_MAGIC, 6, 0);
    EXPECT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_object_close(object, cb, data);
            }
        ),
        0
    );
}

TEST(OstIOTest, flush_does_not_wait_for_a_later_write_reply) {
    check_flush_order(false);
}

TEST(OstIOTest, flush_preserves_a_write_completed_before_its_reply) {
    check_flush_order(true);
}

TEST(OstIOTest, busy_recreated_copy_refuses_exclusive_open) {
    Queue queue(16);
    rawstor::tests::Server a(19888, 256), b(19889, 256), c(19890, 256);
    const std::string path = "/00000000-0000-7000-8000-000000000016";
    const auto target = rawstor::tests::loc("ost", 19888) + path + "," +
                        rawstor::tests::loc("ost", 19889) + path + "," +
                        rawstor::tests::loc("ost", 19890) + path;
    auto meta = clean_meta_1mb;
    meta.width = 3;
    for (auto* server : {&a, &b}) {
        rawstor::tests::Session session(*server);
        session.cmd_meta(RAWSTOR_MAGIC, 0, 0, meta);
        session.cmd_set_object(RAWSTOR_MAGIC, 1, 0);
        session.cmd_meta(RAWSTOR_MAGIC, 2, 0, meta);
        session.cmd_leave(RAWSTOR_MAGIC, 3, 0);
        server->wait_close("release partial grant");
    }
    {
        rawstor::tests::Session session(c);
        session.cmd_meta(RAWSTOR_MAGIC, 0, -ENOENT, meta);
        session.cmd_set_object(RAWSTOR_MAGIC, 1, -ENOENT);
    }
    {
        rawstor::tests::Session session(c);
        session.cmd_allocate(RAWSTOR_MAGIC, 0, 0);
        session.cmd_set_object(RAWSTOR_MAGIC, 1, -EBUSY);
    }
    RawstorObject* object = nullptr;
    EXPECT_EQ(
        rawstor::tests::sync_run(
            queue,
            [&](auto cb, void* data) {
                return rawstor_target_open(
                    queue, target.c_str(), RAWSTOR_EXCLUSIVE_WRITER, &object,
                    cb, data
                );
            }
        ),
        -EBUSY
    );
    EXPECT_EQ(object, nullptr);
}

TEST(OstIOTest, failed_writer_transition_leaves_a_closeable_stale_handle) {
    for (bool acquire : {false, true}) {
        SCOPED_TRACE(acquire ? "acquire and restore fail" : "release fails");
        Queue queue(16);
        rawstor::tests::Server server(19885, 256);
        const auto target = rawstor::tests::loc("ost", 19885) +
                            "/00000000-0000-7000-8000-000000000013";
        {
            rawstor::tests::Session session(server);
            session.cmd_set_object(RAWSTOR_MAGIC, 0, 0);
            session.cmd_meta(RAWSTOR_MAGIC, 1, 0, clean_meta_1mb);
            session.cmd_leave(RAWSTOR_MAGIC, 2, 0);
            session.cmd_set_object(RAWSTOR_MAGIC, 3, -EBUSY);
        }
        if (acquire) {
            rawstor::tests::Session session(server);
            session.cmd_set_object(RAWSTOR_MAGIC, 0, -ENOENT);
        }
        RawstorObject* object = nullptr;
        ASSERT_EQ(
            rawstor::tests::sync_run(
                queue,
                [&](auto cb, void* data) {
                    return rawstor_target_open(
                        queue, target.c_str(),
                        acquire ? RAWSTOR_READONLY : RAWSTOR_EXCLUSIVE_WRITER,
                        &object, cb, data
                    );
                }
            ),
            0
        );
        auto change = acquire ? rawstor_object_acquire_writer
                              : rawstor_object_release_writer;
        EXPECT_EQ(
            rawstor::tests::sync_run(
                queue,
                [&](auto cb, void* data) { return change(object, cb, data); }
            ),
            -EBUSY
        );
        char buf[4096]{};
        for (bool write : {false, true}) {
            Result result;
            auto cb = [](size_t n, int error, void* data) {
                EXPECT_EQ(n, 0u);
                return result_cb(-error, data);
            };
            int status =
                write ? rawstor_object_pwrite(
                            object, buf, sizeof(buf), 0, false, cb, &result
                        )
                      : rawstor_object_pread(
                            object, buf, sizeof(buf), 0, cb, &result
                        );
            ASSERT_EQ(status, 0);
            while (!result.done) {
                queue.wait();
            }
            EXPECT_EQ(result.error, ESTALE);
        }
        for (auto fn :
             {rawstor_object_flush, rawstor_object_acquire_writer,
              rawstor_object_release_writer}) {
            EXPECT_EQ(
                rawstor::tests::sync_run(
                    queue,
                    [&](auto cb, void* data) { return fn(object, cb, data); }
                ),
                -ESTALE
            );
        }
        EXPECT_EQ(
            rawstor::tests::sync_run(
                queue,
                [&](auto cb, void* data) {
                    return rawstor_object_close(object, cb, data);
                }
            ),
            0
        );
    }
}
