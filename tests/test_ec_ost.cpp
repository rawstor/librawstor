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
#include <numeric>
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

TEST(EcOstTest, RotationVisitsEveryShard) {
    rawstor::EcConfig cfg;
    EXPECT_EQ(cfg.rotation_stripes, 8u);
    EXPECT_EQ(cfg.rotation_step(), 2);
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000001"), 0
    );
    EXPECT_EQ(cfg.rotation_offset(id), 6);
    id.bytes[15] = 2;
    EXPECT_EQ(cfg.rotation_offset(id), 4);

    for (cfg.k = 2; cfg.k < 32; ++cfg.k) {
        for (cfg.m = 1; cfg.m < cfg.k && cfg.k + cfg.m <= 32; ++cfg.m) {
            const auto step = cfg.rotation_step();
            EXPECT_EQ(std::gcd(step, cfg.total_shards()), 1);
            if (std::gcd(cfg.m, cfg.total_shards()) == 1) {
                EXPECT_EQ(step, cfg.m);
            }
        }
    }
}

TEST(EcOstTest, CoalesceAcrossParityRotation) {
    ShmDir shm;
    rawstor::EcConfig cfg;
    cfg.logical_size = 16 * cfg.stripe_bytes();
    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    ASSERT_EQ(
        rawstd_uuid_from_string(&id, "00000000-0000-7000-8000-000000000001"), 0
    );
    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    auto data = make_pattern(cfg.logical_size, 72);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(data.data(), data.size(), 0)), data.size()
    );
    EXPECT_EQ(ec.durable_trimmed_seq(), 1u);
    // The first window starts at 6 and the second at 1. Check the
    // physical data on shard 1 independently of the EC read mapping.
    auto be = run_task(*q, rawstor::Backend::create(*q, uris[1], false));
    RawstdUUID sess{};
    rawstd_uuid7_init(&sess);
    run_task(*q, be->set_object(sess, id, 1, 0));
    auto report = run_task(*q, be->ec_undo_query(ec.epoch()));
    ASSERT_EQ(report.entries.size(), 1u);
    EXPECT_EQ(report.entries.front().len_aus, cfg.shard_size() / 4096);
    std::vector<uint8_t> physical(cfg.shard_size());
    ASSERT_EQ(
        run_task(*q, be->pread(physical.data(), physical.size(), 0, 0)),
        physical.size()
    );
    for (size_t s = 0; s < 16; ++s) {
        const size_t slot = s < 8 ? 2 : 0;
        EXPECT_EQ(
            std::memcmp(
                physical.data() + s * cfg.strip_size,
                data.data() + s * cfg.stripe_bytes() + slot * cfg.strip_size,
                cfg.strip_size
            ),
            0
        );
    }
    run_task(*q, be->close());
    run_task(*q, ec.close(false));
    run_task(*q, ec.open());
    nodes[1]->stop();
    nodes[6]->stop();
    std::vector<uint8_t> out(data.size());
    ASSERT_EQ(run_task(*q, ec.pread(out.data(), out.size(), 0)), out.size());
    EXPECT_EQ(out, data);

    // A degraded full batch must also advance by just one sequence.
    std::fill(data.begin(), data.end(), 0);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(data.data(), data.size(), 0)), data.size()
    );
    EXPECT_EQ(ec.durable_trimmed_seq(), 2u);
    ASSERT_EQ(run_task(*q, ec.pread(out.data(), out.size(), 0)), out.size());
    EXPECT_EQ(out, data);
    run_task(*q, ec.close());
}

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

    const unsigned d = cfg.rotation_offset(id);
    const unsigned d1 = (d + 1) % (k + m);
    const unsigned p = (d + k) % (k + m);
    const unsigned parity_q = (p + 1) % (k + m);
    const uint32_t parity = (1u << p) | (1u << parity_q);
    // Reboot D1 so its stale connection and the subsequent loss of
    // D0 and D1 involve only two physical shards.
    uint64_t old_boot_id = 0;
    {
        auto be = run_task(*q, rawstor::Backend::create(*q, uris[d1], false));
        RawstdUUID sess{};
        rawstd_uuid7_init(&sess);
        run_task(*q, be->set_object(sess, id, d1, 0));
        auto rep = run_task(*q, be->ec_undo_query(epoch_before));
        old_boot_id = rep.boot_id;
        ASSERT_NE(old_boot_id, 0u);
        run_task(*q, be->close());
    }
    const uint16_t port1 = nodes[d1]->port;
    nodes[d1]->stop();
    nodes[d1]->start(port1);
    {
        auto be = run_task(*q, rawstor::Backend::create(*q, uris[d1], false));
        RawstdUUID sess{};
        rawstd_uuid7_init(&sess);
        run_task(*q, be->set_object(sess, id, d1, 0));
        auto junk = make_pattern(4096, 999);
        bool got_stale = false;
        try {
            run_task(
                *q, be->ec_write(
                        junk.data(), 4096, 0, epoch_before, 99,
                        (1u << d1) | parity, 0, old_boot_id, true, false
                    )
            );
        } catch (const std::system_error& e) {
            got_stale = (e.code().value() == ESTALE);
        }
        EXPECT_TRUE(got_stale);
        run_task(*q, be->close());
    }

    // Inject D0 and P without Q on stripe zero.
    const uint64_t partial_seq = ec.durable_trimmed_seq() + 10;
    const uint32_t ws = (1u << d) | parity;
    auto bogus = make_pattern(4096, 8888);
    for (unsigned sh : {d, p}) {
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

    // Run barriered recovery -> must roll back partial_seq on D0 and P.
    run_task(*q, ec.recover());
    EXPECT_GT(ec.epoch(), epoch_before);

    // Verify stripe 0 reads back bit-for-bit equal to initial, even after
    // killing 2 shards (proving parity was rolled back cleanly too — 0 write
    // hole!).
    std::vector<uint8_t> got(cfg.stripe_bytes(), 0);
    ASSERT_EQ(run_task(*q, ec.pread(got.data(), got.size(), 0)), got.size());
    EXPECT_EQ(got, initial);

    nodes[d]->stop();
    nodes[d1]->stop();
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
    constexpr uint64_t stripes = 20;
    rawstor::EcConfig cfg{k, m, ssz, 1, stripes * k * ssz};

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

    // Sixteen stripes plus four, even when roles change every stripe.
    EXPECT_EQ(ec.durable_trimmed_seq(), 2u);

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

    // Non-aligned fragments exceed the transport iovec limit on the first
    // batch. Both parity and data must be packed in physical offset order.
    model = make_pattern(total, 812);
    iovs.clear();
    for (size_t off = 0; off < total; off += 127) {
        iovs.push_back(
            {model.data() + off, std::min<size_t>(127, total - off)}
        );
    }
    ASSERT_EQ(
        run_task(*q, ec.pwritev(iovs.data(), iovs.size(), total, 0, true)),
        total
    );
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
    const auto home = cfg.rotation_offset(id);
    nodes[home]->stop();
    run_task(*q, ec.disconnect_shard(home));
    auto data = make_pattern(4096, 190);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(data.data(), data.size(), 0, true)), data.size()
    );
    run_task(*q, ec.close());
    nodes[home]->start(nodes[home]->port);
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

TEST(EcOstTest, SyncAfterBufferedSurvivesPowerLoss) {
    ShmDir shm;
    rawstor::EcConfig cfg{5, 2, 16384, 8, 2 * 5 * 16384};
    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    std::vector<uint8_t> model(cfg.logical_size, 0);
    auto b0 = make_pattern(4096, 1101);
    auto b1 = make_pattern(4096, 1102);

    // 1. Buffered write to D0 on stripe 0 (seq 1, D0 + P + Q).
    ASSERT_EQ(run_task(*q, ec.pwrite(b0.data(), b0.size(), 0, false)), 4096u);
    std::memcpy(model.data(), b0.data(), b0.size());

    // 2. Sync write to D1 on stripe 0 (seq 2, D1 + P + Q). Must flush D0 in
    // parallel so seq 1 cannot lose its volatile write and cascade-roll-back
    // seq 2 on recovery.
    ASSERT_EQ(
        run_task(*q, ec.pwrite(b1.data(), b1.size(), 16384, true)), 4096u
    );
    std::memcpy(model.data() + 16384, b1.data(), b1.size());
    EXPECT_EQ(ec.durable_trimmed_seq(), 2u);

    // 3. Simulate instant power loss: snapshot every OST backing file while
    // the servers are still running so any unflushed volatile staging state is
    // discarded.
    ShmDir crash_shm;
    for (size_t i = 0; i < cfg.total_shards(); ++i) {
        std::filesystem::copy_file(
            shm.dir / std::to_string(i), crash_shm.dir / std::to_string(i)
        );
    }

    run_task(*q, ec.close(false));
    for (auto& n : nodes)
        n->stop();

    auto [crash_nodes, crash_uris] =
        start_shards(crash_shm, cfg.total_shards());
    const unsigned d0 = cfg.rotation_offset(id);
    const unsigned d1 = (d0 + 1) % cfg.total_shards();

    // First reopen after crash: verify normal read and 2-shard reconstruction.
    {
        rawstor::EcChunk rec(*q, crash_uris, id, cfg);
        run_task(*q, rec.open());

        std::vector<uint8_t> got(cfg.logical_size, 0xCC);
        ASSERT_EQ(
            run_task(*q, rec.pread(got.data(), got.size(), 0)), got.size()
        );
        EXPECT_EQ(got, model);

        const uint16_t p0 = crash_nodes[d0]->port;
        const uint16_t p1 = crash_nodes[d1]->port;
        crash_nodes[d0]->stop();
        crash_nodes[d1]->stop();
        std::fill(got.begin(), got.end(), 0xDD);
        ASSERT_EQ(
            run_task(*q, rec.pread(got.data(), got.size(), 0)), got.size()
        );
        EXPECT_EQ(got, model);

        run_task(*q, rec.close(false));
        crash_nodes[d0]->start(p0);
        crash_nodes[d1]->start(p1);
    }

    // Second reopen: verify both payloads and parity stay intact.
    {
        rawstor::EcChunk rec2(*q, crash_uris, id, cfg);
        run_task(*q, rec2.open());

        std::vector<uint8_t> got(cfg.logical_size, 0xEE);
        ASSERT_EQ(
            run_task(*q, rec2.pread(got.data(), got.size(), 0)), got.size()
        );
        EXPECT_EQ(got, model);

        crash_nodes[d0]->stop();
        crash_nodes[d1]->stop();
        std::fill(got.begin(), got.end(), 0xFF);
        ASSERT_EQ(
            run_task(*q, rec2.pread(got.data(), got.size(), 0)), got.size()
        );
        EXPECT_EQ(got, model);

        run_task(*q, rec2.close(false));
    }
}

TEST(EcOstTest, SyncAfterTransitiveMultiStripeBufferedSurvivesPowerLoss) {
    ShmDir shm;
    rawstor::EcConfig cfg{5, 2, 16384, 8, 4 * 5 * 16384};
    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    rawstor::EcChunk ec(*q, uris, id, cfg);
    run_task(*q, ec.open());

    std::vector<uint8_t> model(cfg.logical_size, 0);
    const uint64_t sb = cfg.stripe_bytes();

    // seq 1: buffered partial write on stripe 0 (D0).
    auto p0 = make_pattern(4096, 2101);
    ASSERT_EQ(run_task(*q, ec.pwrite(p0.data(), p0.size(), 0, false)), 4096u);
    std::memcpy(model.data(), p0.data(), p0.size());

    // seq 2: buffered coalesced 2-stripe write spanning stripes 0..1 (all 7
    // shards), bridging stripe 0 and stripe 1.
    auto two_stripes = make_pattern(2 * sb, 2102);
    ASSERT_EQ(
        run_task(
            *q, ec.pwrite(two_stripes.data(), two_stripes.size(), 0, false)
        ),
        two_stripes.size()
    );
    std::memcpy(model.data(), two_stripes.data(), two_stripes.size());

    // seq 3: buffered partial write on stripe 1 (D1).
    auto p1 = make_pattern(4096, 2103);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(p1.data(), p1.size(), sb + 16384, false)), 4096u
    );
    std::memcpy(model.data() + sb + 16384, p1.data(), p1.size());

    // seq 4: sync partial write on stripe 1 (D2). Must transitively flush all
    // remaining dirty shards from seq 1..3 in parallel.
    auto p2 = make_pattern(4096, 2104);
    ASSERT_EQ(
        run_task(*q, ec.pwrite(p2.data(), p2.size(), sb + 32768, true)), 4096u
    );
    std::memcpy(model.data() + sb + 32768, p2.data(), p2.size());
    EXPECT_EQ(ec.durable_trimmed_seq(), 4u);

    ShmDir crash_shm;
    for (size_t i = 0; i < cfg.total_shards(); ++i) {
        std::filesystem::copy_file(
            shm.dir / std::to_string(i), crash_shm.dir / std::to_string(i)
        );
    }

    run_task(*q, ec.close(false));
    for (auto& n : nodes)
        n->stop();

    auto [crash_nodes, crash_uris] =
        start_shards(crash_shm, cfg.total_shards());
    rawstor::EcChunk rec(*q, crash_uris, id, cfg);
    run_task(*q, rec.open());

    std::vector<uint8_t> got(cfg.logical_size, 0xAA);
    ASSERT_EQ(run_task(*q, rec.pread(got.data(), got.size(), 0)), got.size());
    EXPECT_EQ(got, model);

    const unsigned d1 = (cfg.rotation_offset(id) + 1) % cfg.total_shards();
    const unsigned d2 = (cfg.rotation_offset(id) + 2) % cfg.total_shards();
    crash_nodes[d1]->stop();
    crash_nodes[d2]->stop();
    std::fill(got.begin(), got.end(), 0xBB);
    ASSERT_EQ(run_task(*q, rec.pread(got.data(), got.size(), 0)), got.size());
    EXPECT_EQ(got, model);

    run_task(*q, rec.close(false));
}

TEST(EcOstTest, KnownZeroPartialWriteFastpath) {
    ShmDir shm;
    rawstor::EcConfig cfg{5, 2, 16384, 8, 4 * 5 * 16384};
    auto [nodes, uris] = start_shards(shm, cfg.total_shards());
    auto q = rawio::Queue::create(256);
    RawstdUUID id{};
    rawstd_uuid7_init(&id);

    run_task(*q, rawstor::EcChunk::create(*q, uris, id, cfg));
    std::vector<uint8_t> model(cfg.logical_size, 0);
    const uint64_t sb = cfg.stripe_bytes();

    {
        rawstor::EcChunk ec(*q, uris, id, cfg);
        run_task(*q, ec.open());
        EXPECT_EQ(ec.known_zero_writes(), 0u);

        // 1. Fresh single-strip 4K sync write -> 1-RTT known-zero fastpath.
        auto b0 = make_pattern(4096, 3101);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(b0.data(), b0.size(), 0, true)), 4096u
        );
        std::memcpy(model.data(), b0.data(), b0.size());
        EXPECT_EQ(ec.known_zero_writes(), 1u);

        // 2. Fresh single-strip 4K buffered write -> 1-RTT known-zero fastpath.
        auto b1 = make_pattern(4096, 3102);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(b1.data(), b1.size(), 16384, false)), 4096u
        );
        std::memcpy(model.data() + 16384, b1.data(), b1.size());
        EXPECT_EQ(ec.known_zero_writes(), 2u);
        run_task(*q, ec.flush());

        // 3. Fresh multi-strip 32K write on stripe 1 -> 1-RTT known-zero.
        auto m0 = make_pattern(32768, 3103);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(m0.data(), m0.size(), sb, true)), 32768u
        );
        std::memcpy(model.data() + sb, m0.data(), m0.size());
        EXPECT_EQ(ec.known_zero_writes(), 3u);

        // 4. Overwrite of already written AU -> must use SWAP_DELTA (no hit).
        auto b0_v2 = make_pattern(4096, 3104);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(b0_v2.data(), b0_v2.size(), 0, true)), 4096u
        );
        std::memcpy(model.data(), b0_v2.data(), b0_v2.size());
        EXPECT_EQ(ec.known_zero_writes(), 3u);

        // 5. Mixed multi-strip write (partially written + partially fresh) ->
        // must use SWAP_DELTA (no hit).
        auto m1 = make_pattern(32768, 3105);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(m1.data(), m1.size(), sb + 16384, true)),
            32768u
        );
        std::memcpy(model.data() + sb + 16384, m1.data(), m1.size());
        EXPECT_EQ(ec.known_zero_writes(), 3u);

        // 6. Write zeros to AU 0 -> uses SWAP_DELTA, then re-enables known-zero
        // for AU 0.
        std::vector<uint8_t> zeros(4096, 0);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(zeros.data(), zeros.size(), 0, true)), 4096u
        );
        std::memset(model.data(), 0, 4096);
        EXPECT_EQ(ec.known_zero_writes(), 3u);

        // 7. Rewriting AU 0 now hits the 1-RTT known-zero fastpath again.
        auto b0_v3 = make_pattern(4096, 3106);
        ASSERT_EQ(
            run_task(*q, ec.pwrite(b0_v3.data(), b0_v3.size(), 0, true)), 4096u
        );
        std::memcpy(model.data(), b0_v3.data(), b0_v3.size());
        EXPECT_EQ(ec.known_zero_writes(), 4u);

        run_task(*q, ec.close());
    }

    // Reopen (generation > 1): bitmap starts conservatively unknown.
    {
        rawstor::EcChunk ec2(*q, uris, id, cfg);
        run_task(*q, ec2.open());
        EXPECT_EQ(ec2.known_zero_writes(), 0u);

        // Even an untouched stripe must NOT assume known-zero after reopen.
        auto b2 = make_pattern(4096, 3107);
        ASSERT_EQ(
            run_task(*q, ec2.pwrite(b2.data(), b2.size(), 2 * sb, true)), 4096u
        );
        std::memcpy(model.data() + 2 * sb, b2.data(), b2.size());
        EXPECT_EQ(ec2.known_zero_writes(), 0u);

        // Writing zeros re-enables known-zero for that AU on a reopened chunk.
        std::vector<uint8_t> zeros(4096, 0);
        ASSERT_EQ(
            run_task(*q, ec2.pwrite(zeros.data(), zeros.size(), 2 * sb, true)),
            4096u
        );
        std::memset(model.data() + 2 * sb, 0, 4096);
        EXPECT_EQ(ec2.known_zero_writes(), 0u);

        auto b2_v2 = make_pattern(4096, 3108);
        ASSERT_EQ(
            run_task(*q, ec2.pwrite(b2_v2.data(), b2_v2.size(), 2 * sb, true)),
            4096u
        );
        std::memcpy(model.data() + 2 * sb, b2_v2.data(), b2_v2.size());
        EXPECT_EQ(ec2.known_zero_writes(), 1u);

        // Degraded known-zero write: drop D0, recover (clears known-zero),
        // zero an AU on dead D0, then write non-zero to dead D0 -> 1-RTT
        // degraded parity update without reading k shards.
        const unsigned d0 = cfg.rotation_offset(id);
        const unsigned d1 = (d0 + 1) % cfg.total_shards();
        nodes[d0]->stop();
        run_task(*q, ec2.disconnect_shard(d0));
        run_task(*q, ec2.recover());

        ASSERT_EQ(
            run_task(*q, ec2.pwrite(zeros.data(), zeros.size(), 3 * sb, true)),
            4096u
        );
        std::memset(model.data() + 3 * sb, 0, 4096);
        EXPECT_EQ(ec2.known_zero_writes(), 1u);

        auto b3 = make_pattern(4096, 3109);
        ASSERT_EQ(
            run_task(*q, ec2.pwrite(b3.data(), b3.size(), 3 * sb, true)), 4096u
        );
        std::memcpy(model.data() + 3 * sb, b3.data(), b3.size());
        EXPECT_EQ(ec2.known_zero_writes(), 2u);

        // Kill a second shard (D1) and verify full bit-for-bit reconstruction!
        nodes[d1]->stop();
        std::vector<uint8_t> got(cfg.logical_size, 0xAA);
        ASSERT_EQ(
            run_task(*q, ec2.pread(got.data(), got.size(), 0)), got.size()
        );
        EXPECT_EQ(got, model);

        run_task(*q, ec2.close(false));
    }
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
            location, "00000000-0000-7000-8000-000000000001?ec=2+1&strip=4096"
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
    // An omitted rotation interval must match explicit rot=8.
    auto explicit_uris = uris;
    for (size_t i = 0; i < uris.size(); ++i) {
        explicit_uris[i] = rawstd::URI(
            shards.uris[i],
            "00000000-0000-7000-8000-000000000001?ec=2+1&strip=4096&rot=8"
        );
    }
    rawstor::Target explicit_layout(explicit_uris);
    object = run_task(*q, explicit_layout.open(*q, RAWSTOR_READONLY));
    run_task(*q, object->close());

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
