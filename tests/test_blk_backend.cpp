#include "blk_backend.hpp"
#include "chunk.hpp"
#include "location.hpp"
#include "object_env.hpp"
#include "opts.h"
#include "owner.hpp"
#include "ports.hpp"
#include "revision.hpp"
#include "slot.hpp"
#include "target.hpp"
#include "tmp_dir.hpp"

#include <rawio/queue.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/object.h>
#include <rawstor/rawstor.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

#include <cerrno>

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

// Pumps `q` until every Task in `tasks` has finished. A Task<T> must not be
// destroyed while still suspended (see rawstd/coro.hpp's own doc comment),
// so every caller that fires off more than one concurrently must drain
// them all like this before letting the vector go out of scope.
template <typename T>
void run_all(rawio::Queue& q, std::vector<rawstd::Task<T>>& tasks) {
    bool all_done = false;
    while (!all_done) {
        all_done = true;
        for (const auto& t : tasks) {
            if (!t.done()) {
                all_done = false;
                break;
            }
        }
        if (!all_done) {
            q.wait_timeout(rawstor_opts_tcp_user_timeout());
        }
    }
}

// Overrides rawstor_opts_write_throttle_limit()/write_backlog_capacity()
// for the lifetime of one test -- the real defaults are far too large to
// exercise the caps without pushing an impractical amount of data through
// them. Restores the library's normal opts (env vars/compiled-in
// defaults) on scope exit, same as tests/main.cpp's own initial
// rawstor_initialize(nullptr) set up.
class ThrottleOptsOverride final {
public:
    ThrottleOptsOverride(
        unsigned int write_throttle_limit, unsigned int write_backlog_capacity
    ) {
        RawstorOpts opts{};
        opts.write_throttle_limit = write_throttle_limit;
        opts.write_backlog_capacity = write_backlog_capacity;
        rawstor_opts_initialize(&opts);
    }
    ThrottleOptsOverride(const ThrottleOptsOverride&) = delete;
    ThrottleOptsOverride(ThrottleOptsOverride&&) = delete;

    ~ThrottleOptsOverride() { rawstor_opts_initialize(nullptr); }

    ThrottleOptsOverride& operator=(const ThrottleOptsOverride&) = delete;
    ThrottleOptsOverride& operator=(ThrottleOptsOverride&&) = delete;
};

// Stands up a real file:// object and a spare Backend bound to it
// (independent of the Chunk's own internal one) so the test can drive
// blk::Backend::pwrite() -- and inspect its throttle state -- directly.
rawstor::blk::Backend* open_blk_backend(
    rawio::Queue& queue, const rawstd::URI& location,
    std::unique_ptr<rawstor::Chunk>& object,
    std::shared_ptr<rawstor::Backend>& backend
) {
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

    object =
        run(queue,
            rawstor::Chunk::create(queue, {location}, id, 0, 0, RawstdUUID{}));

    backend = run(queue, rawstor::Backend::create(queue, location));
    run(queue, backend->set_object({}, id, 0, 0));

    return static_cast<rawstor::blk::Backend*>(backend.get());
}

// Backend::list_chunks() filtered by one id, against `location`: a
// one-chunk object created before and after the multi-chunk one under
// test, so the filter really has to drop a smaller and a larger id rather
// than getting lucky with a location holding nothing else.
void expect_chunks_of_multichunk_object(const rawstd::URI& location) {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);
    rawstor::Location loc({location});

    RawstorObjectSpec one_chunk{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    RawstorObjectSpec three_chunks = one_chunk;
    three_chunks.size = 3u << 20;
    three_chunks.chunk_size = 1u << 20;

    run(*queue, loc.create(*queue, one_chunk));
    rawstor::Target target = run(*queue, loc.create(*queue, three_chunks));
    run(*queue, loc.create(*queue, one_chunk));

    std::unique_ptr<rawstor::Slot> slot =
        run(*queue, rawstor::Slot::create(*queue, location));

    std::vector<rawstor::ChunkGroup> groups;
    RawstdUUID token{};
    run(*queue, slot->list_chunks(target.object_id(), 0, groups, token));
    ASSERT_EQ(groups.size(), 1u);
    RawstdUUID target_id = target.object_id();
    EXPECT_EQ(rawstd_uuid_cmp(&groups.front().id, &target_id), 0);
    EXPECT_EQ(
        groups.front().offsets, (std::vector<uint64_t>{0, 1u << 20, 2u << 20})
    );
    EXPECT_TRUE(rawstd_uuid_is_nil(&token));

    // Nothing of it here at all: an empty listing, not an error.
    RawstdUUID missing;
    ASSERT_EQ(rawstd_uuid7_init(&missing), 0);
    run(*queue, slot->list_chunks(missing, 0, groups, token));
    EXPECT_TRUE(groups.empty());

    run(*queue, slot->close());
}

} // namespace

// A backing store slower than the incoming write rate must not let
// rawstor_object_pwrite() dispatch an unbounded number of concurrent
// writes to it -- see blk_backend.hpp's _throttle_acquire(). Firing every
// write back to back, with nothing pumping the queue in between, means
// none of them can have completed yet by the time writes_in_flight() is
// read below: whatever it reports is exactly how many of these writes
// _throttle_acquire() let straight through before making the rest wait.
TEST(BlkBackendTest, write_throttle_limit) {
    constexpr unsigned int limit = 4;
    constexpr unsigned int writes = 20;
    ThrottleOptsOverride opts_override(limit, 1u << 20);

    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object;
    std::shared_ptr<rawstor::Backend> backend_owner;
    rawstor::blk::Backend* backend =
        open_blk_backend(*queue, location, object, backend_owner);

    std::string payload = "throttle-me";
    std::vector<rawstd::Task<size_t>> tasks;
    tasks.reserve(writes);
    for (unsigned int i = 0; i < writes; ++i) {
        tasks.push_back(backend->pwrite(
            payload.data(), payload.size(), i * payload.size(), false, 0
        ));
    }

    // The invariant write-throttle-limit exists for: no matter how many
    // writes came in at once, no more than the configured cap were ever
    // dispatched to storage concurrently.
    EXPECT_EQ(backend->writes_in_flight(), limit);

    run_all(*queue, tasks);

    for (auto& t : tasks) {
        EXPECT_EQ(t.get(), payload.size());
    }
}

// Even with write-throttle-limit in place, a backing store slower than the
// incoming write rate must not let an unbounded number of already-received
// writes queue up waiting for a dispatch slot -- see blk_backend.hpp's
// _throttle_acquire(). A throttle-limit of 1 puts every write from the
// second one onward on the backlog-check path immediately; same as
// write_throttle_limit above, firing every write with nothing pumping the
// queue in between means pending_writes_bytes() below reflects exactly
// what _throttle_acquire() queued before starting to reject outright.
TEST(BlkBackendTest, write_backlog_capacity) {
    constexpr unsigned int throttle_limit = 1;
    const std::string payload(16, 'x');
    constexpr size_t backlog_capacity_multiple = 3;
    const size_t backlog_capacity = payload.size() * backlog_capacity_multiple;
    constexpr unsigned int writes = 50;
    ThrottleOptsOverride opts_override(
        throttle_limit, static_cast<unsigned int>(backlog_capacity)
    );

    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object;
    std::shared_ptr<rawstor::Backend> backend_owner;
    rawstor::blk::Backend* backend =
        open_blk_backend(*queue, location, object, backend_owner);

    std::vector<rawstd::Task<size_t>> tasks;
    tasks.reserve(writes);
    for (unsigned int i = 0; i < writes; ++i) {
        tasks.push_back(backend->pwrite(
            payload.data(), payload.size(), i * payload.size(), false, 0
        ));
    }

    // The invariant write-backlog-capacity exists for: the backlog never
    // grows past the configured cap.
    EXPECT_EQ(backend->pending_writes_bytes(), backlog_capacity);

    run_all(*queue, tasks);

    unsigned int accepted = 0;
    unsigned int rejected = 0;
    for (auto& t : tasks) {
        try {
            EXPECT_EQ(t.get(), payload.size());
            ++accepted;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EBUSY);
            ++rejected;
        }
    }

    // With 50 writes fired at a backlog that only fits 3 at once, some
    // must have been accepted and some must have been rejected with
    // EBUSY -- otherwise the cap wasn't actually exercised.
    EXPECT_GT(accepted, 0u);
    EXPECT_GT(rejected, 0u);
    EXPECT_EQ(accepted + rejected, writes);
}

// write_zeroes() must guarantee a zeroed range reads back as zero,
// regardless of whether the backing filesystem actually supports
// FALLOC_FL_ZERO_RANGE/FALLOC_FL_PUNCH_HOLE (see blk_backend.cpp's own
// fallocate_not_supported() fallback to a portable zero-fill).
TEST(BlkBackendTest, write_zeroes_zeroes_the_range) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object;
    std::shared_ptr<rawstor::Backend> backend_owner;
    rawstor::blk::Backend* backend =
        open_blk_backend(*queue, location, object, backend_owner);

    const std::string payload(64, 'x');
    EXPECT_EQ(
        run(*queue,
            backend->pwrite(payload.data(), payload.size(), 0, false, 0)),
        payload.size()
    );

    EXPECT_EQ(
        run(*queue, backend->write_zeroes(payload.size(), 0, false, false, 0)),
        payload.size()
    );

    std::vector<unsigned char> readback(payload.size());
    EXPECT_EQ(
        run(*queue, backend->pread(readback.data(), readback.size(), 0, 0)),
        readback.size()
    );
    EXPECT_TRUE(
        std::all_of(readback.begin(), readback.end(), [](unsigned char c) {
            return c == 0;
        })
    );
}

// unmap=true additionally hints the backend may deallocate the zeroed
// range's storage -- same zero-readback guarantee as unmap=false above,
// just via FALLOC_FL_PUNCH_HOLE instead of FALLOC_FL_ZERO_RANGE (see
// blk_backend.cpp's write_zeroes()).
TEST(BlkBackendTest, write_zeroes_unmap_zeroes_the_range) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object;
    std::shared_ptr<rawstor::Backend> backend_owner;
    rawstor::blk::Backend* backend =
        open_blk_backend(*queue, location, object, backend_owner);

    const std::string payload(64, 'x');
    EXPECT_EQ(
        run(*queue,
            backend->pwrite(payload.data(), payload.size(), 0, false, 0)),
        payload.size()
    );

    EXPECT_EQ(
        run(*queue, backend->write_zeroes(payload.size(), 0, true, false, 0)),
        payload.size()
    );

    std::vector<unsigned char> readback(payload.size());
    EXPECT_EQ(
        run(*queue, backend->pread(readback.data(), readback.size(), 0, 0)),
        readback.size()
    );
    EXPECT_TRUE(
        std::all_of(readback.begin(), readback.end(), [](unsigned char c) {
            return c == 0;
        })
    );
}

// sync=true must exercise write_zeroes()'s own fdatasync() path (neither
// fallocate() nor the portable zero-fill loop has a per-call durability
// flag the way pwrite()'s sync does -- see blk_backend.cpp's own comment)
// without changing the result or the zero-readback guarantee.
TEST(BlkBackendTest, write_zeroes_sync_zeroes_the_range) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object;
    std::shared_ptr<rawstor::Backend> backend_owner;
    rawstor::blk::Backend* backend =
        open_blk_backend(*queue, location, object, backend_owner);

    const std::string payload(64, 'x');
    EXPECT_EQ(
        run(*queue,
            backend->pwrite(payload.data(), payload.size(), 0, false, 0)),
        payload.size()
    );

    EXPECT_EQ(
        run(*queue, backend->write_zeroes(payload.size(), 0, false, true, 0)),
        payload.size()
    );

    std::vector<unsigned char> readback(payload.size());
    EXPECT_EQ(
        run(*queue, backend->pread(readback.data(), readback.size(), 0, 0)),
        readback.size()
    );
    EXPECT_TRUE(
        std::all_of(readback.begin(), readback.end(), [](unsigned char c) {
            return c == 0;
        })
    );
}

// discard() is purely advisory -- see rawstor::Backend::discard()'s own
// doc comment -- so this only checks it completes successfully and
// reports the requested size back, not that anything specific happened to
// the underlying storage.
TEST(BlkBackendTest, discard_reports_requested_size) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(256);

    std::unique_ptr<rawstor::Chunk> object;
    std::shared_ptr<rawstor::Backend> backend_owner;
    rawstor::blk::Backend* backend =
        open_blk_backend(*queue, location, object, backend_owner);

    const std::string payload(64, 'x');
    EXPECT_EQ(
        run(*queue,
            backend->pwrite(payload.data(), payload.size(), 0, false, 0)),
        payload.size()
    );

    EXPECT_EQ(
        run(*queue, backend->discard(payload.size(), 0, 0)), payload.size()
    );
}

class MetadataBackend : public rawstor::blk::Backend {
public:
    using rawstor::blk::Backend::meta_commit;
    using rawstor::blk::Backend::meta_decode;
    using rawstor::blk::Backend::meta_encode;
    using rawstor::blk::Backend::META_MAX_SIZE;
};

TEST(BlkBackendTest, meta_encode_decode_round_trip) {
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    state = RAWSTOR_OBJECT_SYNC_STATE_LOST;
    RawstorObjectConfig& c = config;
    c.epoch = 7;
    c.sync_history[0] = 0x1122334455667788ull;
    c.sync_history[1] = 0xaabbccddeeff0011ull;
    c.sync_history[2] = 1;
    c.sync_history[3] = 2;
    c.sync_history[4] = 3;
    c.resync_owner = 0x77;
    c.resync_renewal = 0x89abcdef;

    promised = {0x12, 0x34};
    accepted = {0x56, 0x78};

    rawstor::blk::Backend::ChunkIdentity identity{};
    identity.member_role = RAWSTOR_MEMBER_WITNESS;
    c.role = RAWSTOR_OBJECT_MEMBER_SYNCING;
    identity.width = 3;
    identity.chunk_size = 0x1000;
    identity.size = 0x123456789abcdef0ull;
    identity.failure_domain = RAWSTOR_OBJ_DOMAIN_RACK;
    identity.stripe_width = 0xfedcba9876543210ull;

    std::string encoded = MetadataBackend::meta_encode(
        state, config, promised, accepted, identity
    );

    RawstorObjectSyncStateValue decoded_state{};
    RawstorObjectConfig decoded_config{};
    RawstorObjectBallot decoded_promised{};
    RawstorObjectBallot decoded_accepted{};
    rawstor::blk::Backend::ChunkIdentity decoded_identity;
    MetadataBackend::meta_decode(
        encoded, &decoded_state, &decoded_config, &decoded_promised,
        &decoded_accepted, &decoded_identity
    );
    const RawstorObjectConfig& d = decoded_config;
    EXPECT_EQ(decoded_state, state);
    EXPECT_EQ(d.epoch, c.epoch);
    for (size_t i = 0; i < RAWSTOR_OBJECT_SYNC_HISTORY; ++i) {
        EXPECT_EQ(d.sync_history[i], c.sync_history[i]);
    }
    EXPECT_EQ(d.resync_owner, 0x77u);
    EXPECT_EQ(d.resync_renewal, 0x89abcdefu);
    EXPECT_EQ(decoded_promised.counter, 0x12u);
    EXPECT_EQ(decoded_promised.proposer, 0x34u);
    EXPECT_EQ(decoded_accepted.counter, 0x56u);
    EXPECT_EQ(decoded_accepted.proposer, 0x78u);

    EXPECT_EQ(decoded_config.role, config.role);
    EXPECT_EQ(decoded_identity.member_role, identity.member_role);
    EXPECT_EQ(decoded_identity.width, identity.width);
    EXPECT_EQ(decoded_identity.chunk_size, identity.chunk_size);
    EXPECT_EQ(decoded_identity.size, identity.size);
    EXPECT_EQ(decoded_identity.failure_domain, identity.failure_domain);
    EXPECT_EQ(decoded_identity.stripe_width, identity.stripe_width);
}

TEST(BlkBackendTest, meta_resync_renewal_is_optional_and_follows_version_size) {
    RawstorObjectConfig config{};
    rawstor::blk::Backend::ChunkIdentity identity{};
    identity.member_role = RAWSTOR_MEMBER_DATA;
    identity.width = 1;
    const std::string base = MetadataBackend::meta_encode(
        RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, {}, {}, identity
    );
    EXPECT_EQ(base.find("resync_renewal"), std::string::npos);

    for (uint64_t version_size : {uint64_t{0}, UINT64_MAX}) {
        identity.version_size = version_size;
        const std::string version_suffix =
            version_size == 0 ? "" : ":version_size=ffffffffffffffff";
        struct {
            uint32_t renewal;
            const char* suffix;
        } cases[] = {
            {0, ""},
            {0x89abcdef, ":resync_renewal=89abcdef"},
            {UINT32_MAX, ":resync_renewal=ffffffff"},
        };
        for (const auto& test : cases) {
            config.resync_renewal = test.renewal;
            const std::string encoded = MetadataBackend::meta_encode(
                RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, {}, {}, identity
            );
            EXPECT_EQ(encoded, base + version_suffix + test.suffix);
            EXPECT_EQ(
                MetadataBackend::meta_commit(encoded, UINT64_MAX),
                base + ":version_size=ffffffffffffffff" + test.suffix
            );
            RawstorObjectSyncStateValue state{};
            RawstorObjectConfig decoded{};
            decoded.resync_renewal = UINT32_MAX;
            RawstorObjectBallot promised{}, accepted{};
            rawstor::blk::Backend::ChunkIdentity decoded_identity{};
            MetadataBackend::meta_decode(
                encoded, &state, &decoded, &promised, &accepted,
                &decoded_identity
            );
            EXPECT_EQ(decoded.resync_renewal, test.renewal);
            EXPECT_EQ(decoded_identity.version_size, version_size);
        }
    }
}

TEST(BlkBackendTest, meta_decode_rejects_malformed_resync_renewal_suffix) {
    RawstorObjectConfig config{};
    rawstor::blk::Backend::ChunkIdentity identity{};
    identity.member_role = RAWSTOR_MEMBER_DATA;
    identity.width = 1;
    const std::string base = MetadataBackend::meta_encode(
        RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, {}, {}, identity
    );
    for (const std::string version_suffix : {"", ":version_size=1000"}) {
        for (const std::string suffix : {
                 ":resync_renewal=",
                 ":resync_renewal=g",
                 ":resync_renewal=-1",
                 ":resync_renewal=+1",
                 ":resync_renewal= 1",
                 ":resync_renewal=0x1",
                 ":resync_renewal=100000000",
                 ":resync_renewal=1junk",
                 ":resync_renewal=1:resync_renewal=2",
                 ":resync_renewal=1:version_size=1000",
                 ":resync_renewal=1:unknown=2",
                 ":unknown=2",
             }) {
            SCOPED_TRACE(version_suffix + suffix);
            RawstorObjectSyncStateValue state{};
            RawstorObjectConfig decoded{};
            RawstorObjectBallot promised{}, accepted{};
            rawstor::blk::Backend::ChunkIdentity decoded_identity{};
            try {
                MetadataBackend::meta_decode(
                    base + version_suffix + suffix, &state, &decoded, &promised,
                    &accepted, &decoded_identity
                );
                ADD_FAILURE() << "decoded malformed suffix";
            } catch (const std::system_error& e) {
                EXPECT_EQ(e.code().value(), EILSEQ);
            }
        }
    }
}

// A commit adds the size of the object to the record and changes nothing else.
TEST(BlkBackendTest, meta_commit_adds_the_version_size) {
    RawstorObjectConfig config{};
    rawstor::blk::Backend::ChunkIdentity identity{};
    identity.member_role = RAWSTOR_MEMBER_DATA;
    identity.width = 1;
    identity.size = 0x1000;
    const std::string live = MetadataBackend::meta_encode(
        RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, {}, {}, identity
    );
    EXPECT_EQ(live.find("version_size"), std::string::npos);

    const std::string committed = MetadataBackend::meta_commit(live, 0x2000);
    EXPECT_EQ(committed, live + ":version_size=2000");
    EXPECT_EQ(MetadataBackend::meta_commit(committed, 0x2000), committed);

    RawstorObjectSyncStateValue state{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    MetadataBackend::meta_decode(
        committed, &state, &config, &promised, &accepted, &identity
    );
    EXPECT_EQ(identity.version_size, 0x2000u);
    EXPECT_EQ(identity.size, 0x1000u);
}

// The widest record -- every field at its widest, every member's role --
// still fits a file:// copy's fixed-size record (META_MAX_SIZE).
TEST(BlkBackendTest, meta_encode_fits_the_widest_record) {
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    state = RAWSTOR_OBJECT_SYNC_STATE_LOST;
    RawstorObjectConfig& c = config;
    c.role = RAWSTOR_OBJECT_MEMBER_HEALING;
    c.epoch = ~0ull;
    for (uint64_t& h : c.sync_history) {
        h = ~0ull;
    }
    c.resync_owner = ~0ull;
    c.resync_renewal = UINT32_MAX;
    promised = {~0ull, ~0ull};
    accepted = {~0ull, ~0ull};

    rawstor::blk::Backend::ChunkIdentity identity{
        RAWSTOR_MEMBER_WITNESS, 255, ~0ull, ~0ull, 255, ~0ull, {}, ~0ull
    };

    std::string encoded = MetadataBackend::meta_encode(
        state, config, promised, accepted, identity
    );
    RawstorObjectSyncStateValue decoded_state{};
    RawstorObjectConfig decoded_config{};
    RawstorObjectBallot decoded_promised{};
    RawstorObjectBallot decoded_accepted{};
    rawstor::blk::Backend::ChunkIdentity decoded_identity;
    MetadataBackend::meta_decode(
        encoded, &decoded_state, &decoded_config, &decoded_promised,
        &decoded_accepted, &decoded_identity
    );

    EXPECT_LT(encoded.size(), MetadataBackend::META_MAX_SIZE);
    EXPECT_EQ(decoded_config.role, RAWSTOR_OBJECT_MEMBER_HEALING);
    EXPECT_EQ(decoded_config.resync_renewal, UINT32_MAX);
}

TEST(BlkBackendTest, meta_decode_rejects_empty_string) {
    /* A missing property/tag/record must never be mistaken for a valid
     * one. */
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    rawstor::blk::Backend::ChunkIdentity identity;
    EXPECT_THROW(
        MetadataBackend::meta_decode(
            "", &state, &config, &promised, &accepted, &identity
        ),
        std::system_error
    );
}

TEST(BlkBackendTest, meta_decode_rejects_dash) {
    /* ZFS's own "property never set" marker -- must not be mistaken for a
     * valid record either. */
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    rawstor::blk::Backend::ChunkIdentity identity;
    EXPECT_THROW(
        MetadataBackend::meta_decode(
            "-", &state, &config, &promised, &accepted, &identity
        ),
        std::system_error
    );
}

TEST(BlkBackendTest, meta_decode_rejects_malformed_string) {
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    rawstor::blk::Backend::ChunkIdentity identity;
    EXPECT_THROW(
        MetadataBackend::meta_decode(
            "not the right format", &state, &config, &promised, &accepted,
            &identity
        ),
        std::system_error
    );
}

TEST(BlkBackendTest, meta_decode_rejects_invalid_width) {
    for (unsigned int width : {0u, 256u}) {
        RawstorObjectSyncStateValue state{};
        RawstorObjectConfig config{};
        RawstorObjectBallot promised{};
        RawstorObjectBallot accepted{};
        rawstor::blk::Backend::ChunkIdentity identity;
        std::string encoded =
            "version=1:state=1:epoch=0:h0=0:h1=0:h2=0:h3=0:h4=0:"
            "resync_owner=0:promised=0.0:accepted=0.0:roles=-:member_role=1:"
            "width=" +
            std::to_string(width) + ":chunk_size=0:size=1000";
        try {
            MetadataBackend::meta_decode(
                encoded, &state, &config, &promised, &accepted, &identity
            );
            FAIL() << "Accepted invalid width " << width;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EILSEQ);
        }
    }
}

TEST(BlkBackendTest, meta_decode_rejects_unknown_member_role) {
    for (unsigned int role : {0u, 3u}) {
        RawstorObjectSyncStateValue state{};
        RawstorObjectConfig config{};
        RawstorObjectBallot promised{}, accepted{};
        rawstor::blk::Backend::ChunkIdentity identity{};
        identity.member_role = static_cast<RawstorMemberRole>(role);
        identity.width = 1;
        auto encoded = MetadataBackend::meta_encode(
            RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, promised, accepted,
            identity
        );
        try {
            MetadataBackend::meta_decode(
                encoded, &state, &config, &promised, &accepted, &identity
            );
            FAIL() << "Accepted unknown member role " << role;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EILSEQ);
        }
    }
}

TEST(BlkBackendTest, meta_decode_rejects_wrong_version) {
    /* A record from a format version this build no longer understands (or
     * ever wrote) must not be mistaken for a valid one. */
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    rawstor::blk::Backend::ChunkIdentity identity;
    EXPECT_THROW(
        MetadataBackend::meta_decode(
            "version=999:state=0:epoch=0:h0=0:h1=0:h2=0:h3=0:h4=0:"
            "resync_owner=0:promised=0.0:accepted=0.0:roles=-:member_role=1:"
            "width=1:chunk_size=0:size=0",
            &state, &config, &promised, &accepted, &identity
        ),
        std::system_error
    );
}

namespace {
// A joint value of a change, every membership field at its widest.
RawstorObjectConfig widest_membership() {
    RawstorObjectConfig c{};
    c.epoch = ~0ull;
    for (uint64_t& h : c.sync_history) {
        h = ~0ull;
    }
    c.resync_owner = ~0ull;
    c.resync_renewal = UINT32_MAX;
    c.role = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
    memset(c.revision, 0xff, sizeof(c.revision));
    c.phase = RAWSTOR_OBJECT_PHASE_JOINT;
    memset(c.plan_id, 0xff, sizeof(c.plan_id));
    c.plan_gen = ~0ull;
    c.source = rawstor::tests::voter_set(0xff, 255, 255, 1);
    memset(c.source.revision, 0xff, sizeof(c.source.revision));
    c.target = rawstor::tests::voter_set(0xfe, 255, 255, 0);
    memset(c.target.revision, 0xfe, sizeof(c.target.revision));
    return c;
}
} // namespace

// The membership a copy records comes back as it was written, and the widest
// one still fits a file:// copy's fixed-size record (META_MAX_SIZE).
TEST(BlkBackendTest, meta_encode_decode_round_trips_the_membership) {
    const RawstorObjectConfig c = widest_membership();
    RawstorObjectBallot ballot{~0ull, ~0ull};
    rawstor::blk::Backend::ChunkIdentity identity{
        RAWSTOR_MEMBER_WITNESS, 255, ~0ull, ~0ull, 255, ~0ull, {}, ~0ull
    };
    std::string encoded = MetadataBackend::meta_encode(
        RAWSTOR_OBJECT_SYNC_STATE_LOST, c, ballot, ballot, identity
    );

    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig d{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    rawstor::blk::Backend::ChunkIdentity decoded_identity;
    MetadataBackend::meta_decode(
        encoded, &state, &d, &promised, &accepted, &decoded_identity
    );
    EXPECT_EQ(memcmp(d.revision, c.revision, sizeof(c.revision)), 0);
    EXPECT_EQ(d.phase, c.phase);
    EXPECT_EQ(memcmp(d.plan_id, c.plan_id, sizeof(c.plan_id)), 0);
    EXPECT_EQ(d.plan_gen, c.plan_gen);
    EXPECT_TRUE(rawstor_object_same_membership(&d, &c, 1));
    EXPECT_EQ(d.source.member, 1u);
    EXPECT_EQ(d.target.member, 0u);
    EXPECT_EQ(
        memcmp(d.target.revision, c.target.revision, sizeof(c.target.revision)),
        0
    );
    EXPECT_EQ(d.role, RAWSTOR_OBJECT_MEMBER_EXCLUDED);
    EXPECT_EQ(d.resync_renewal, UINT32_MAX);
    EXPECT_LT(encoded.size(), MetadataBackend::META_MAX_SIZE);
}

// Neither side stores a membership that is not well formed: a settled value
// with a target, a joint value without one, or a revision with no voters.
TEST(BlkBackendTest, meta_rejects_a_malformed_membership) {
    rawstor::blk::Backend::ChunkIdentity identity{
        RAWSTOR_MEMBER_DATA, 1, 0, 0x1000, 0, 0, {}
    };
    RawstorObjectBallot ballot{};
    RawstorObjectConfig settled_with_target = widest_membership();
    settled_with_target.phase = RAWSTOR_OBJECT_PHASE_SETTLED;
    RawstorObjectConfig joint_without_target = widest_membership();
    joint_without_target.target = {};
    RawstorObjectConfig revision_without_voters{};
    rawstor::tests::set_uuid(revision_without_voters.revision, 3);
    RawstorObjectConfig unknown_phase = widest_membership();
    unknown_phase.phase = static_cast<RawstorObjectMembershipPhase>(3);
    for (const RawstorObjectConfig& config :
         {settled_with_target, joint_without_target, revision_without_voters,
          unknown_phase}) {
        try {
            MetadataBackend::meta_encode(
                RAWSTOR_OBJECT_SYNC_STATE_CLEAN, config, ballot, ballot,
                identity
            );
            ADD_FAILURE() << "encoded";
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EINVAL);
        }
    }

    // The same, read from a record: a settled value naming a target.
    std::string encoded = MetadataBackend::meta_encode(
        RAWSTOR_OBJECT_SYNC_STATE_CLEAN, widest_membership(), ballot, ballot,
        identity
    );
    const std::string joint = ":phase=2:";
    size_t at = encoded.find(joint);
    ASSERT_NE(at, std::string::npos);
    encoded.replace(at, joint.size(), ":phase=0:");
    RawstorObjectSyncStateValue state{};
    RawstorObjectConfig config{};
    RawstorObjectBallot promised{};
    RawstorObjectBallot accepted{};
    try {
        MetadataBackend::meta_decode(
            encoded, &state, &config, &promised, &accepted, &identity
        );
        ADD_FAILURE() << "decoded";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EILSEQ);
    }
}

// A witness (docs/mds.md, "Witness (stage 3)") isn't reachable through
// any public API yet -- no placement code anywhere ever passes
// RAWSTOR_MEMBER_WITNESS to Slot::create()/Backend::create() -- so this
// goes straight to Slot::create() itself, the same way Target::create()'s
// own create_one() (target.cpp) would if a witness-attach path existed.
TEST(BlkBackendTest, witness_member_holds_no_data_and_refuses_real_io) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };

    std::unique_ptr<rawstor::Slot> slot =
        run(*queue, rawstor::Slot::create(*queue, location));
    run(*queue,
        slot->create(
            id, 0, spec, RAWSTOR_MEMBER_WITNESS, rawstor::tests::default_owner()
        ));

    // Holds no data: its own "data" file exists (still enumerable --
    // e.g. rawstor-mds's reconstruct scan, which tells it apart from a
    // data chunk by its own meta's member_role, not by whether the file
    // is there at all) but is empty -- no real fallocate()/storage ever
    // happened for it (file_backend.cpp's own create() comment).
    RawstdUUIDString id_string;
    rawstd_uuid_to_string(&id, &id_string);
    std::filesystem::path data_path = dir.path() / id_string / "0" / "data";
    ASSERT_TRUE(std::filesystem::exists(data_path));
    EXPECT_EQ(std::filesystem::file_size(data_path), 0u);

    // Never a valid target for real I/O (same doc comment: "data I/O and
    // resync skip it") -- Slot::open() refuses it outright rather than
    // silently handing back a live fd onto that empty file.
    bool threw = false;
    try {
        run(*queue, slot->open({}, id, 0, 0, RawstdUUID{}));
    } catch (const std::system_error& e) {
        threw = true;
        EXPECT_EQ(e.code().value(), ENOTSUP);
    }
    EXPECT_TRUE(threw);
}

// close() drops the Slot's backend: a later open() must fail cleanly
// instead of dereferencing it.
TEST(BlkBackendTest, open_after_close_throws) {
    rawstor::tests::TmpDir dir;
    rawstd::URI location(dir.uri());
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(4);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);

    std::unique_ptr<rawstor::Slot> slot =
        run(*queue, rawstor::Slot::create(*queue, location));
    run(*queue, slot->close());

    EXPECT_THROW(
        run(*queue, slot->open({}, id, 0, 0, RawstdUUID{})), std::runtime_error
    );
}

TEST(BackendChunksTest, file_reports_every_offset_of_id) {
    rawstor::tests::TmpDir dir;
    expect_chunks_of_multichunk_object(rawstd::URI(dir.uri()));
}

// Same, over ost:// -- the remote rawstor-ost answers through its own
// existing LIST command, no chunks-specific wire command needed.
TEST(BackendChunksTest, ost_reports_every_offset_of_id) {
    rawstor::tests::ObjectEnv env(8792, 8793);
    expect_chunks_of_multichunk_object(
        rawstd::URI((rawstor::tests::loc("ost", 8793)))
    );
}

// F10 (docs/mirroring.md) across the wire: a real rawstor-ost missing
// its own copy reports it as ENOENT (its own local open finds no copy at
// all), not ENOTCONN, so a client opening a file:// + file:// + ost://
// mirror recreates that copy through the OST like any other missing
// member (the two file:// copies being the surviving majority).
TEST(ChunkF10Test, missing_copy_recreated_over_ost) {
    rawstor::tests::ObjectEnv env(8794, 8795);
    rawstor::tests::TmpDir dir;
    rawstor::tests::TmpDir dir2;
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(16);

    RawstdUUID id;
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    RawstdUUIDString uuid_string;
    rawstd_uuid_to_string(&id, &uuid_string);

    rawstd::URI file_location(dir.uri());
    rawstd::URI file_location2(dir2.uri());
    rawstd::URI ost_location((rawstor::tests::loc("ost", 8795)));
    rawstd::URI ost_uri(ost_location, uuid_string);

    RawstorObjectSpec spec{
        .size = 1u << 20,
        .width = 3,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0,
    };
    run(*queue,
        rawstor::Target({rawstd::URI(file_location, uuid_string),
                         rawstd::URI(file_location2, uuid_string), ost_uri})
            .create(*queue, spec));

    run(*queue, rawstor::Target({ost_uri}).remove(*queue));

    std::unique_ptr<rawstor::Chunk> chunk =
        run(*queue, rawstor::Chunk::create(
                        *queue, {file_location, file_location2, ost_location},
                        id, 0, 0, RawstdUUID{}
                    ));
    run(*queue, chunk->close());

    std::vector<RawstorObjectMeta> metas =
        run(*queue, rawstor::Target({ost_uri}).meta(*queue));
    ASSERT_EQ(metas.size(), 1u);
    EXPECT_EQ(metas.front().spec.size, spec.size);
}

TEST(BlkBackendTest, truncated_data_fails_scalar_and_vectored_reads) {
    rawstor::tests::TmpDir dir;
    auto queue = rawio::Queue::create(64);
    rawstor::Location location({rawstd::URI(dir.uri())});
    RawstorObjectSpec spec{
        .size = 8192,
        .width = 1,
        .chunk_size = 0,
        .stripe_width = 0,
        .failure_domain = 0
    };
    auto target = run(*queue, location.create(*queue, spec));
    auto object = run(*queue, target.open(*queue, RAWSTOR_READONLY));
    for (const auto& entry :
         std::filesystem::recursive_directory_iterator(dir.path())) {
        if (entry.path().filename() == "data") {
            std::filesystem::resize_file(entry.path(), 4096);
        }
    }
    char first[16]{}, second[16]{};
    iovec iov[]{{first, sizeof(first)}, {second, sizeof(second)}};
    EXPECT_THROW(
        run(*queue, object->pread(first, sizeof(first), 4096)),
        std::system_error
    );
    EXPECT_THROW(
        run(*queue,
            object->preadv(iov, 2, sizeof(first) + sizeof(second), 4080)),
        std::system_error
    );
    run(*queue, object->close(true));
}
