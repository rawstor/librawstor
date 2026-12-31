#include "ec_chunk.hpp"
#include "object.hpp"
#include "target.hpp"

#include <ost/server.hpp>

#include <rawio/queue.hpp>
#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <future>
#include <netinet/in.h>
#include <random>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

template <typename T>
T run_task(rawio::Queue& q, rawstd::Task<T> task) {
    while (!task.done()) {
        q.wait();
    }
    return task.get();
}

void run_task(rawio::Queue& q, rawstd::Task<void> task) {
    while (!task.done()) {
        q.wait();
    }
    task.get();
}

struct OstNode {
    std::string raw_path;
    uint16_t port = 0;
    int listen_fd = -1;
    int wake_w = -1;
    int wake_r = -1;
    std::thread thread;
    bool running = false;

    explicit OstNode(std::string path) : raw_path(std::move(path)) {}
    ~OstNode() { stop(); }

    OstNode(const OstNode&) = delete;
    OstNode& operator=(const OstNode&) = delete;

    void start(uint16_t bind_port = 0) {
        if (running)
            return;
        std::string ost_loc = "raw://" + raw_path;
        listen_fd =
            rawstor::ostserver::Server::bind_listen("127.0.0.1", bind_port);
        sockaddr_in sin{};
        socklen_t slen = sizeof(sin);
        ASSERT_EQ(
            ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&sin), &slen),
            0
        );
        port = ntohs(sin.sin_port);

        rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
        wake_w = wake.release_write();
        wake_r = wake.release_read();

        auto ready = std::make_shared<std::promise<void>>();
        auto fut = ready->get_future();

        int lfd = listen_fd;
        int wr = wake_r;
        thread = std::thread([lfd, ost_loc, wr, ready]() {
            try {
                rawstor::ostserver::Server s(256, lfd, ost_loc.c_str(), wr);
                ready->set_value();
                s.loop();
            } catch (...) {
                try {
                    ready->set_exception(std::current_exception());
                } catch (...) {
                }
            }
        });
        fut.get();
        running = true;
    }

    void stop() {
        if (!running)
            return;
        char b = 1;
        while (::write(wake_w, &b, 1) < 0 && errno == EINTR) {
        }
        if (thread.joinable())
            thread.join();
        ::close(wake_w);
        ::close(wake_r);
        ::close(listen_fd);
        wake_w = wake_r = listen_fd = -1;
        running = false;
    }

    rawstd::URI uri() const {
        return rawstd::URI("ost://127.0.0.1:" + std::to_string(port));
    }
};

struct ShmDir {
    std::filesystem::path dir;
    ShmDir() {
        std::string tmpl = "/dev/shm/rawstor-ec-test-XXXXXX";
        std::vector<char> buf(tmpl.begin(), tmpl.end());
        buf.push_back('\0');
        char* res = ::mkdtemp(buf.data());
        if (!res)
            throw std::runtime_error("mkdtemp failed");
        dir = res;
    }
    ~ShmDir() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

struct Shards {
    std::vector<std::unique_ptr<OstNode>> nodes;
    std::vector<rawstd::URI> uris;
};

Shards start_shards(const ShmDir& shm, size_t count) {
    Shards shards;
    for (size_t i = 0; i < count; ++i) {
        auto node =
            std::make_unique<OstNode>((shm.dir / std::to_string(i)).string());
        node->start();
        shards.uris.push_back(node->uri());
        shards.nodes.push_back(std::move(node));
    }
    return shards;
}

std::vector<uint8_t> make_pattern(size_t len, uint64_t seed) {
    std::vector<uint8_t> out(len);
    std::mt19937_64 rng(seed);
    for (size_t i = 0; i < len; i += 8) {
        uint64_t v = rng();
        size_t n = std::min<size_t>(8, len - i);
        std::memcpy(out.data() + i, &v, n);
    }
    return out;
}

} // namespace

TEST(EcOstTest, HealthyReadWrite5Plus2) {
    ShmDir shm;
    constexpr uint8_t k = 5, m = 2;
    constexpr uint32_t ssz = 16384;
    constexpr uint64_t stripes = 20; // > rotation_stripes (16)
    rawstor::EcConfig cfg{k, m, ssz, 16, stripes * k * ssz};

    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    std::vector<uint8_t> model(cfg.logical_size, 0);

    // 1. Full-stripe writes (0-pre-read fastpath) across rotation boundary.
    for (uint64_t s : {0ULL, 1ULL, 15ULL, 16ULL, 19ULL}) {
        auto blk = make_pattern(cfg.stripe_bytes(), 100 + s);
        const uint64_t off = s * cfg.stripe_bytes();
        ASSERT_EQ(
            run_task(*q, ec.pwrite(blk.data(), blk.size(), off, true)),
            blk.size()
        );
        std::memcpy(model.data() + off, blk.data(), blk.size());
    }

    // 2. Random 4 KiB overwrites + zero-block writes.
    std::mt19937_64 rng(42);
    const uint64_t total_4k = cfg.logical_size / 4096;
    for (int step = 0; step < 64; ++step) {
        const uint64_t off = (rng() % total_4k) * 4096;
        std::vector<uint8_t> blk = (step % 7 == 0)
                                       ? std::vector<uint8_t>(4096, 0)
                                       : make_pattern(4096, 1000 + step);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(blk.data(), blk.size(), off, true)),
            blk.size()
        );
        std::memcpy(model.data() + off, blk.data(), blk.size());
    }

    // 3. Full read-back verification.
    std::vector<uint8_t> got(cfg.logical_size, 0xAA);
    ASSERT_EQ(
        run_task(*q, ec.pread(got.data(), got.size(), 0)), cfg.logical_size
    );
    EXPECT_EQ(got, model);
    EXPECT_GT(ec.durable_trimmed_seq(), 0u);

    run_task(*q, ec.close());
}

TEST(EcOstTest, DegradedReadWriteAndTwoShardLoss5Plus2) {
    ShmDir shm;
    constexpr uint8_t k = 5, m = 2;
    constexpr uint32_t ssz = 16384;
    constexpr uint64_t stripes = 18;
    rawstor::EcConfig cfg{k, m, ssz, 16, stripes * k * ssz};

    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    std::vector<uint8_t> model(cfg.logical_size, 0);
    for (uint64_t s = 0; s < stripes; ++s) {
        auto blk = make_pattern(cfg.stripe_bytes(), 200 + s);
        const uint64_t off = s * cfg.stripe_bytes();
        ASSERT_EQ(
            run_task(*q, ec.pwrite(blk.data(), blk.size(), off, true)),
            blk.size()
        );
        std::memcpy(model.data() + off, blk.data(), blk.size());
    }

    // Kill OST 0 -> degraded reads and degraded 4K writes must succeed!
    nodes[0]->stop();

    std::vector<uint8_t> got(cfg.logical_size, 0);
    ASSERT_EQ(
        run_task(*q, ec.pread(got.data(), got.size(), 0)), cfg.logical_size
    );
    EXPECT_EQ(got, model);

    // Perform 20 degraded 4K overwrites (including onto shard 0's strips).
    std::mt19937_64 rng(777);
    const uint64_t total_4k = cfg.logical_size / 4096;
    for (int step = 0; step < 20; ++step) {
        const uint64_t off = (rng() % total_4k) * 4096;
        auto blk = make_pattern(4096, 5000 + step);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(blk.data(), blk.size(), off, true)),
            blk.size()
        );
        std::memcpy(model.data() + off, blk.data(), blk.size());
    }

    // Kill a SECOND OST (OST 5, f = 2 = m) -> must still reconstruct all data!
    nodes[5]->stop();

    std::fill(got.begin(), got.end(), 0);
    ASSERT_EQ(
        run_task(*q, ec.pread(got.data(), got.size(), 0)), cfg.logical_size
    );
    EXPECT_EQ(got, model);

    run_task(*q, ec.close());
}

TEST(EcOstTest, OstRebootSessionFencingAndPartialWriteRollback) {
    ShmDir shm;
    constexpr uint8_t k = 5, m = 2;
    constexpr uint32_t ssz = 16384;
    constexpr uint64_t stripes = 4;
    rawstor::EcConfig cfg{k, m, ssz, 16, stripes * k * ssz};

    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    // Write initial clean stripe 0.
    auto initial = make_pattern(cfg.stripe_bytes(), 300);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(initial.data(), initial.size(), 0, true)),
        initial.size()
    );
    const uint32_t epoch_before = ec.epoch();

    // 1. Test Invariant 6: OST reboot session fencing (boot_id changes).
    // Query boot_id of OST 1, reboot OST 1 on same port, verify stale boot_id
    // is rejected with ESTALE.
    uint64_t old_boot_id = 0;
    {
        auto be = run_task(*q, rawstor::Backend::create(*q, uris[1], false));
        RawstdUUID sess{};
        rawstd_uuid7_init(&sess);
        run_task(*q, be->set_object(sess, id, 1, 0));
        auto rep = run_task(*q, be->ec_undo_query(epoch_before));
        old_boot_id = rep.boot_id;
        ASSERT_NE(old_boot_id, 0u);
        run_task(*q, be->close());
    }
    const uint16_t port1 = nodes[1]->port;
    nodes[1]->stop();
    nodes[1]->start(port1);
    {
        auto be = run_task(*q, rawstor::Backend::create(*q, uris[1], false));
        RawstdUUID sess{};
        rawstd_uuid7_init(&sess);
        run_task(*q, be->set_object(sess, id, 1, 0));
        auto junk = make_pattern(4096, 999);
        bool got_stale = false;
        try {
            run_task(
                *q, be->ec_write(
                        junk.data(), 4096, 0, epoch_before, 99, 0x62, 0,
                        old_boot_id, true, false
                    )
            );
        } catch (const std::system_error& e) {
            got_stale = (e.code().value() == ESTALE);
        }
        EXPECT_TRUE(got_stale);
        run_task(*q, be->close());
    }

    // 2. Inject a partial uncommitted write (client crashed after writing D0
    // and P0, BEFORE reaching Q0) directly on shards 0 and 5, with
    // write_set = (1<<0)|(1<<5)|(1<<6).
    const uint64_t partial_seq = ec.durable_trimmed_seq() + 10;
    const uint32_t ws = (1u << 0) | (1u << 5) | (1u << 6);
    auto bogus = make_pattern(4096, 8888);
    for (uint64_t sh : {0ULL, 5ULL}) {
        auto be = run_task(*q, rawstor::Backend::create(*q, uris[sh], false));
        RawstdUUID sess{};
        rawstd_uuid7_init(&sess);
        run_task(*q, be->set_object(sess, id, sh, 0));
        auto rep = run_task(*q, be->ec_undo_query(epoch_before));
        run_task(
            *q, be->ec_write(
                    bogus.data(), 4096, 0, epoch_before, partial_seq, ws, 0,
                    rep.boot_id, true, false
                )
        );
        run_task(*q, be->close());
    }

    // 3. Run barriered recovery -> must roll back partial_seq on shards 0 & 5!
    run_task(*q, ec.recover());
    EXPECT_GT(ec.epoch(), epoch_before);

    // 4. Verify stripe 0 reads back bit-for-bit equal to initial, even after
    // killing 2 shards (proving parity was rolled back cleanly too — 0 write
    // hole!).
    std::vector<uint8_t> got(cfg.stripe_bytes(), 0);
    ASSERT_EQ(run_task(*q, ec.pread(got.data(), got.size(), 0)), got.size());
    EXPECT_EQ(got, initial);

    nodes[0]->stop();
    nodes[1]->stop();
    std::fill(got.begin(), got.end(), 0);
    ASSERT_EQ(run_task(*q, ec.pread(got.data(), got.size(), 0)), got.size());
    EXPECT_EQ(got, initial);

    run_task(*q, ec.close());
}

TEST(EcOstTest, HealthyAndTwoLoss10Plus2) {
    ShmDir shm;
    constexpr uint8_t k = 10, m = 2;
    constexpr uint32_t ssz = 4096;
    constexpr uint64_t stripes = 20;
    rawstor::EcConfig cfg{k, m, ssz, 16, stripes * k * ssz};

    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    std::vector<uint8_t> model(cfg.logical_size, 0);
    for (uint64_t s = 0; s < stripes; ++s) {
        auto blk = make_pattern(cfg.stripe_bytes(), 700 + s);
        const uint64_t off = s * cfg.stripe_bytes();
        ASSERT_EQ(
            run_task(*q, ec.pwrite(blk.data(), blk.size(), off, true)),
            blk.size()
        );
        std::memcpy(model.data() + off, blk.data(), blk.size());
    }

    // 32 random 4K overwrites
    std::mt19937_64 rng(1012);
    const uint64_t total_4k = cfg.logical_size / 4096;
    for (int step = 0; step < 32; ++step) {
        const uint64_t off = (rng() % total_4k) * 4096;
        auto blk = make_pattern(4096, 8000 + step);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(blk.data(), blk.size(), off, true)),
            blk.size()
        );
        std::memcpy(model.data() + off, blk.data(), blk.size());
    }

    // Kill 2 OSTs (shards 3 and 9) -> verify bit-for-bit reconstruction!
    nodes[3]->stop();
    nodes[9]->stop();

    std::vector<uint8_t> got(cfg.logical_size, 0);
    ASSERT_EQ(
        run_task(*q, ec.pread(got.data(), got.size(), 0)), cfg.logical_size
    );
    EXPECT_EQ(got, model);

    run_task(*q, ec.close());
}

TEST(EcOstTest, ZeroCopyFragmentedIovPwritevAndDegradedRead) {
    ShmDir shm;
    constexpr uint8_t k = 4, m = 2;
    constexpr uint32_t ssz = 16384;
    constexpr uint64_t stripes = 20; // crosses 16-stripe rotation boundary
    rawstor::EcConfig cfg{k, m, ssz, 16, stripes * k * ssz};

    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    // Write the entire 20-stripe volume in one pwritev() using 4 KiB scattered
    // pages (mimicking virtio-blk guest memory fragmentation).
    const size_t total = cfg.logical_size;
    auto model = make_pattern(total, 4242);
    const size_t npages = total / 4096;
    std::vector<std::vector<uint8_t>> pages(npages, std::vector<uint8_t>(4096));
    std::vector<iovec> iovs(npages);
    for (size_t i = 0; i < npages; ++i) {
        std::memcpy(pages[i].data(), model.data() + i * 4096, 4096);
        iovs[i] = {pages[i].data(), 4096};
    }

    ASSERT_EQ(
        run_task(*q, ec.pwritev(iovs.data(), npages, total, 0, false)), total
    );
    run_task(*q, ec.flush());

    // Healthy preadv readback.
    std::vector<uint8_t> got(total, 0);
    std::vector<iovec> riovs(npages);
    for (size_t i = 0; i < npages; ++i) {
        riovs[i] = {got.data() + i * 4096, 4096};
    }
    ASSERT_EQ(run_task(*q, ec.preadv(riovs.data(), npages, total, 0)), total);
    EXPECT_EQ(got, model);

    // Kill 2 OSTs -> verify parity encoded by zero-copy pwritev reconstructs
    // bit-for-bit across the rotation boundary!
    nodes[1]->stop();
    nodes[4]->stop();

    std::fill(got.begin(), got.end(), 0);
    ASSERT_EQ(run_task(*q, ec.pread(got.data(), total, 0)), total);
    EXPECT_EQ(got, model);

    run_task(*q, ec.close());
}

TEST(EcOstTest, ReturningDataShardAfterDegradedWrite) {
    ShmDir shm;
    rawstor::EcConfig cfg{2, 1, 4096, 16, 65536};
    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);
    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());
    nodes[0]->stop();
    run_task(*q, ec.disconnect_shard(0));
    auto data = make_pattern(4096, 190);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(data.data(), data.size(), 0, true)), data.size()
    );
    run_task(*q, ec.close());
    nodes[0]->start(nodes[0]->port);
    rawstor::EcChunk reader(*q, uris, id, cfg);
    run_task(*q, reader.open(1, true));
    std::vector<uint8_t> degraded(data.size());
    run_task(*q, reader.pread(degraded.data(), degraded.size(), 0));
    EXPECT_EQ(degraded, data);
    run_task(*q, reader.close());

    rawstor::EcChunk reopened(*q, uris, id, cfg);
    run_task(*q, reopened.open());
    std::vector<uint8_t> out(data.size());
    ASSERT_EQ(
        run_task(*q, reopened.pread(out.data(), out.size(), 0)), out.size()
    );
    EXPECT_EQ(out, data);
    run_task(*q, reopened.close());
}

TEST(EcOstTest, RebuildAfterTrimAndRotation) {
    ShmDir shm;
    rawstor::EcConfig cfg{3, 1, 8192, 1, 4 * 3 * 8192};
    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);
    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());
    auto model = make_pattern(cfg.logical_size, 777);
    run_task(*q, ec.pwrite(model.data(), model.size(), 0));
    nodes[0]->stop();
    run_task(*q, ec.disconnect_shard(0));
    for (size_t i = 0; i < 24; ++i) {
        auto block = make_pattern(16384, 80 + i);
        const auto off = (i % 4) * cfg.stripe_bytes();
        run_task(*q, ec.pwrite(block.data(), block.size(), off));
        std::memcpy(model.data() + off, block.data(), block.size());
    }
    run_task(*q, ec.close(false));
    EXPECT_THROW(run_task(*q, ec.open(1, true)), std::system_error);
    run_task(*q, ec.open());
    run_task(*q, ec.close());
    nodes[0]->start(nodes[0]->port);
    run_task(*q, ec.open());
    run_task(*q, ec.close());
    // Force reads to depend on the rebuilt data and parity after another
    // reopen.
    nodes[1]->stop();
    run_task(*q, ec.open(1, true));
    std::vector<uint8_t> out(model.size());
    run_task(*q, ec.pread(out.data(), out.size(), 0));
    EXPECT_EQ(out, model);
    run_task(*q, ec.close());
}

TEST(EcTargetTest, RejectsAmbiguousLayoutBeforeConnecting) {
    auto q = rawio::Queue::create(16);
    const std::string path = "/00000000-0000-7000-8000-000000000001?";
    for (const std::string query :
         {"ec=2+1&rot=3", "ec=2+1&strip=8192", "ec=2++1", "ec=2+1&strip=3",
          "ec=2+1&rot=4294967296"}) {
        rawstor::Target target(
            {rawstd::URI("ost://127.0.0.1:1" + path + query),
             rawstd::URI("ost://127.0.0.1:2" + path + "strip=4096&rot=2"),
             rawstd::URI("ost://127.0.0.1:3" + path)}
        );
        try {
            run_task(*q, target.spec(*q));
            FAIL() << query;
        } catch (const std::system_error& e) {
            EXPECT_EQ(e.code().value(), EINVAL) << query;
        }
    }
}

TEST(EcTargetTest, UnalignedWriteSurvivesReopen) {
    ShmDir shm;
    auto shards = start_shards(shm, 3);
    std::vector<rawstd::URI> uris;
    for (const auto& location : shards.uris) {
        uris.emplace_back(
            location,
            "00000000-0000-7000-8000-000000000001?ec=2+1&strip=4096&rot=2"
        );
    }
    auto q = rawio::Queue::create(256);
    rawstor::Target target(uris);
    RawstorObjectSpec spec{};
    spec.size = 65536;
    run_task(*q, target.create(*q, spec));
    EXPECT_EQ(run_task(*q, target.spec(*q)).size, spec.size);
    auto object = run_task(*q, target.open(*q, 0));
    auto data = make_pattern(5000, 23);
    iovec vec[] = {{data.data(), 100}, {data.data() + 100, 4900}};
    EXPECT_EQ(
        run_task(*q, object->pwritev(vec, 2, data.size(), 8191, true)),
        data.size()
    );
    run_task(*q, object->close());
    object = run_task(*q, target.open(*q, RAWSTOR_READONLY));
    std::vector<uint8_t> out(data.size());
    iovec dst{out.data(), out.size()};
    EXPECT_EQ(
        run_task(*q, object->preadv(&dst, 1, out.size(), 8191)), out.size()
    );
    EXPECT_EQ(out, data);
    run_task(*q, object->close());
    std::vector<rawstd::URI> version_uris;
    for (const auto& uri : uris) {
        version_uris.emplace_back(uri, "00000000-0000-7000-8000-000000000002");
    }
    rawstor::Target version(version_uris);
    auto wrong = uris;
    for (size_t i = 0; i < wrong.size(); ++i)
        wrong[i] = rawstd::URI(
            shards.uris[i],
            "00000000-0000-7000-8000-000000000001?ec=2+1&strip=4096&rot=3"
        );
    rawstor::Target mismatch(wrong);
    EXPECT_THROW(run_task(*q, mismatch.open(*q, 0)), std::system_error);
    object = run_task(*q, target.open(*q, 0));
    try {
        run_task(*q, version.create_version(*q));
        FAIL() << "snapshot accepted during a write session";
    } catch (const std::system_error& e) {
        EXPECT_EQ(e.code().value(), EBUSY);
    }
    run_task(*q, object->close());
    run_task(*q, version.create_version(*q));
    EXPECT_EQ(run_task(*q, target.versions(*q)).size(), 1u);
    object = run_task(*q, target.open(*q, 0));
    run_task(*q, object->write_zeroes(data.size(), 8191, false, true));
    run_task(*q, object->close());
    object = run_task(*q, version.open(*q, RAWSTOR_READONLY));
    std::fill(out.begin(), out.end(), 0);
    run_task(*q, object->pread(out.data(), out.size(), 8191));
    EXPECT_EQ(out, data);
    run_task(*q, object->close());
    run_task(*q, version.remove(*q));
    run_task(*q, target.remove(*q));
}
