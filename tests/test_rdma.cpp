#include "config.h"
#include "ports.hpp"

#ifdef RAWSTOR_WITH_RDMA

#include "backend.hpp"
#include "ost_server.hpp"
#include "rawio_sync.hpp"
#include "tls_process.hpp"

#include <rawrdma/client_session.hpp>
#include <rawstd/iovec.h>
#include <rawstor/pki.h>
#include <rawtls/authorization.hpp>

#include <rawio/queue.hpp>

#include <rawstor/location.h>
#include <rawstor/object.h>
#include <rawstor/rawstor.h>
#include <rawstor/target.h>

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {

const std::string& domain = rawstor::tests::TlsProcess::trust_domain;

struct IoResult {
    bool done = false;
    size_t result = 0;
    int error = 0;
};

int complete_io(size_t result, int error, void* context) {
    auto* io = static_cast<IoResult*>(context);
    *io = {true, result, error};
    return 0;
}

template <typename F>
IoResult sync_io(rawio::Queue* queue, F&& submit) {
    IoResult out;
    int rc = submit(complete_io, static_cast<void*>(&out));
    if (rc < 0) {
        out.done = true;
        out.error = -rc;
        return out;
    }
    while (!out.done) {
        queue->wait();
    }
    return out;
}

struct RdmaEnvGuard {
    std::optional<std::string> rdma;
    std::optional<std::string> device;

    RdmaEnvGuard() {
        if (const char* value = getenv("RAWSTOR_OPTS_RDMA")) {
            rdma = value;
        }
        if (const char* value = getenv("RAWSTOR_OPTS_RDMA_DEVICE")) {
            device = value;
        }
        setenv("RAWSTOR_OPTS_RDMA", "1", 1);
        unsetenv("RAWSTOR_OPTS_RDMA_DEVICE");
        restart();
    }

    ~RdmaEnvGuard() {
        restore("RAWSTOR_OPTS_RDMA", rdma);
        restore("RAWSTOR_OPTS_RDMA_DEVICE", device);
        restart();
    }

private:
    static void
    restore(const char* name, const std::optional<std::string>& value) {
        if (value) {
            setenv(name, value->c_str(), 1);
        } else {
            unsetenv(name);
        }
    }

    static void restart() {
        rawstor_terminate();
        RawstorOpts opts{};
        opts.insecure = 1;
        rawstor_initialize(&opts);
    }
};

const std::string ost_identity =
    "spiffe://" + domain + "/ost/018f4e2a-0000-7000-8000-0000000000cc";
const std::string account_identity =
    "spiffe://" + domain +
    "/account/018f4e2a-0000-7000-8000-0000000000ab/client/io";

class OstProcess {
private:
    rawstor::tests::TmpDir _store;
    unsigned int _port;
    std::vector<std::string> _command;
    pid_t _pid = -1;

public:
    OstProcess(
        unsigned int port, rawstor::tests::TlsProcess& tls, bool absent_device
    ) :
        _port(port) {
        rawtls::testing::IssueOptions options;
        options.uris = {ost_identity};
        auto identity = tls.pki.issue("rdma-ost", options);

        auto dir =
            std::filesystem::read_symlink("/proc/self/exe").parent_path();
        if (dir.filename() == ".libs") {
            dir = dir.parent_path();
        }
        auto binary = dir.parent_path() / "ost/src/rawstor-ost";
        _command = {
            "env",
            "RAWSTOR_TLS_CERT=" + identity.cert_file,
            "RAWSTOR_TLS_KEY=" + identity.key_file,
            absent_device ? "RAWSTOR_OPTS_RDMA_DEVICE=rawstor-absent-device"
                          : "RAWSTOR_OPTS_RDMA_DEVICE=",
            binary.string(),
            "--rdma",
            "--workers",
            "1",
            "-b",
            "127.0.0.1:" + std::to_string(port),
            _store.uri(),
        };
        start();
    }

    ~OstProcess() { stop(); }

    std::string location() const {
        return "ost://127.0.0.1:" + std::to_string(_port);
    }

    void start() {
        std::vector<char*> argv;
        for (auto& arg : _command) {
            argv.push_back(arg.data());
        }
        argv.push_back(nullptr);
        pid_t pid;
        if (int error = posix_spawnp(
                &pid, argv.front(), nullptr, nullptr, argv.data(), environ
            )) {
            RAWSTD_THROW_SYSTEM_ERROR(error);
        }
        _pid = pid;

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(_port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto deadline =
            std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline) {
            int status;
            if (waitpid(_pid, &status, WNOHANG) == _pid) {
                _pid = -1;
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (fd >= 0) {
                int rc = ::connect(
                    fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)
                );
                ::close(fd);
                if (rc == 0) {
                    return;
                }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        stop();
        RAWSTD_THROW_SYSTEM_ERROR(ETIMEDOUT);
    }

    void stop() noexcept {
        if (_pid == -1) {
            return;
        }
        kill(_pid, SIGTERM);
        while (waitpid(_pid, nullptr, 0) == -1 && errno == EINTR) {
        }
        _pid = -1;
    }
};

template <class T>
T run(rawio::Queue& queue, rawstd::Task<T> task) {
    while (!task.done()) {
        queue.wait_timeout(5000);
    }
    return task.get();
}

void check_flush_prefix(
    rawio::Queue& writes, RawstorObject* obj, const std::string& location,
    const char* object_id
) {
    auto control_queue = rawio::Queue::create(32);
    auto control = run(
        *control_queue,
        rawstor::Backend::create(*control_queue, rawstd::URI(location), false)
    );
    RawstdUUID session{}, id{}, token{};
    ASSERT_EQ(rawstd_uuid7_init(&session), 0);
    ASSERT_EQ(rawstd_uuid7_init(&token), 0);
    ASSERT_EQ(rawstd_uuid_from_string(&id, object_id), 0);
    run(*control_queue, control->set_object(session, id, 0, RAWSTOR_READONLY));
    const uint64_t epoch =
        run(*control_queue, control->meta(id, 0)).front().config.epoch;

    std::array<unsigned char, 4096> first_data, seen{};
    first_data.fill(0x71);
    constexpr uint64_t first_offset = 128 * 1024;
    IoResult first;
    ASSERT_EQ(
        rawstor_object_pwrite(
            obj, first_data.data(), first_data.size(), first_offset, false,
            complete_io, &first
        ),
        0
    );

    // Poll storage via a different queue. The earlier WRITE can reach the
    // OST, but its client-side completion stays queued.
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    do {
        EXPECT_EQ(
            run(*control_queue,
                control->pread(seen.data(), seen.size(), first_offset, epoch)),
            seen.size()
        );
    } while (seen != first_data && std::chrono::steady_clock::now() < deadline);
    EXPECT_EQ(seen, first_data);
    run(*control_queue, control->freeze(id, 0, token, 20'000));

    IoResult flush, later;
    auto complete_flush = [](ssize_t result, void* context) {
        return complete_io(0, result < 0 ? -result : 0, context);
    };
    int flush_submit = rawstor_object_flush(obj, complete_flush, &flush);
    int later_submit = rawstor_object_pwrite(
        obj, first_data.data(), first_data.size(), first_offset + 4096, false,
        complete_io, &later
    );
    EXPECT_EQ(flush_submit, 0);
    EXPECT_EQ(later_submit, 0);
    deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (!flush.done && std::chrono::steady_clock::now() < deadline) {
        try {
            writes.wait_timeout(10);
        } catch (const std::system_error& error) {
            if (error.code().value() != ETIME) {
                throw;
            }
        }
    }
    EXPECT_TRUE(first.done);
    EXPECT_TRUE(flush.done);
    EXPECT_FALSE(later.done);

    run(*control_queue, control->thaw(id, 0, token));
    while (!first.done || (flush_submit == 0 && !flush.done) ||
           (later_submit == 0 && !later.done)) {
        writes.wait();
    }
    EXPECT_EQ(first.error, 0);
    EXPECT_EQ(flush.error, 0);
    EXPECT_EQ(later.error, 0);
    run(*control_queue, control->close());
}

void check_data_path(bool fallback) {
    if (!fallback && rawrdma::Device::open() == nullptr) {
        GTEST_SKIP() << "No active RDMA device available";
    }

    RdmaEnvGuard guard;
    rawstor::tests::TlsProcess tls(account_identity, "", [](X509* cert) {
        rawtls::certificate_permissions(cert, {RAWSTOR_ROLE_MANAGER, {}});
    });
    OstProcess server(rawstor::tests::port(19777), tls, fallback);
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(128);

    RawstorObjectSpec spec{};
    spec.size = 2ULL * 1024 * 1024;
    spec.width = 1;

    constexpr auto object_id = "018f4e2a-0000-7000-8000-0000000000ce";
    char target_buf[256] = {};
    testing::internal::CaptureStderr();
    ssize_t cr = rawstor::tests::sync_run(queue.get(), [&](auto cb, void* d) {
        return rawstor_location_create(
            queue.get(), server.location().c_str(), object_id, &spec,
            target_buf, sizeof(target_buf), cb, d
        );
    });
    auto create_log = testing::internal::GetCapturedStderr();
    ASSERT_GT(cr, 0);
    EXPECT_EQ(create_log.find("RDMA data path active"), std::string::npos);

    RawstorObject* obj = nullptr;
    testing::internal::CaptureStderr();
    ssize_t op = rawstor::tests::sync_run(queue.get(), [&](auto cb, void* d) {
        return rawstor_target_open(queue.get(), target_buf, 0, &obj, cb, d);
    });
    auto log = testing::internal::GetCapturedStderr();
    EXPECT_EQ(log.find("RDMA data path active") != std::string::npos, !fallback)
        << log;
    ASSERT_EQ(op, 0);
    ASSERT_NE(obj, nullptr);

    // 4 KiB SEND/RECV on an RDMA data connection.
    std::vector<unsigned char> w4k(4096, 0x5a);
    std::vector<unsigned char> r4k(4096, 0x00);
    IoResult io_res = sync_io(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_pwrite(
            obj, w4k.data(), w4k.size(), 0, false, cb, d
        );
    });
    EXPECT_EQ(io_res.error, 0);
    EXPECT_EQ(io_res.result, w4k.size());

    io_res = sync_io(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_pread(obj, r4k.data(), r4k.size(), 0, cb, d);
    });
    EXPECT_EQ(io_res.error, 0);
    EXPECT_EQ(io_res.result, r4k.size());
    EXPECT_EQ(r4k, w4k);

    // 64 KiB I/O uses the same connection over TLS.
    std::vector<unsigned char> w64k(65536);
    for (size_t i = 0; i < w64k.size(); ++i) {
        w64k[i] = static_cast<unsigned char>((i * 31u + 7u) & 0xffu);
    }
    std::vector<unsigned char> r64k(65536, 0x00);
    io_res = sync_io(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_pwrite(
            obj, w64k.data(), w64k.size(), 65536, false, cb, d
        );
    });
    EXPECT_EQ(io_res.error, 0);
    EXPECT_EQ(io_res.result, w64k.size());

    ssize_t fl = rawstor::tests::sync_run(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_flush(obj, cb, d);
    });
    EXPECT_EQ(fl, 0);

    io_res = sync_io(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_pread(
            obj, r64k.data(), r64k.size(), 65536, cb, d
        );
    });
    EXPECT_EQ(io_res.error, 0);
    EXPECT_EQ(io_res.result, r64k.size());
    EXPECT_EQ(r64k, w64k);

    // Vectored I/O uses the same bounded RDMA buffers.
    std::vector<unsigned char> va(2048, 0x11);
    std::vector<unsigned char> vb(2048, 0x22);
    iovec wiov[2] = {{va.data(), va.size()}, {vb.data(), vb.size()}};
    io_res = sync_io(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_pwritev(obj, wiov, 2, 4096, 8192, false, cb, d);
    });
    EXPECT_EQ(io_res.error, 0);
    EXPECT_EQ(io_res.result, 4096u);

    std::vector<unsigned char> ra(2048, 0);
    std::vector<unsigned char> rb(2048, 0);
    iovec riov[2] = {{ra.data(), ra.size()}, {rb.data(), rb.size()}};
    io_res = sync_io(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_preadv(obj, riov, 2, 4096, 8192, cb, d);
    });
    EXPECT_EQ(io_res.error, 0);
    EXPECT_EQ(io_res.result, 4096u);
    EXPECT_EQ(ra, va);
    EXPECT_EQ(rb, vb);

    if (!fallback) {
        check_flush_prefix(*queue, obj, server.location(), object_id);
        ASSERT_EQ(
            rawstor::tests::sync_run(
                queue.get(),
                [&](auto cb, void* d) {
                    return rawstor_object_flush(obj, cb, d);
                }
            ),
            0
        );
        server.stop();
        server.start();
        testing::internal::CaptureStderr();
        io_res = sync_io(queue.get(), [&](auto cb, void* d) {
            return rawstor_object_pread(obj, r4k.data(), r4k.size(), 0, cb, d);
        });
        auto retry_log = testing::internal::GetCapturedStderr();
        EXPECT_EQ(retry_log.find("RDMA data path active"), std::string::npos)
            << retry_log;
        EXPECT_EQ(io_res.error, 0);
        EXPECT_EQ(io_res.result, r4k.size());
        EXPECT_EQ(r4k, w4k);
    }

    ssize_t cl = rawstor::tests::sync_run(queue.get(), [&](auto cb, void* d) {
        return rawstor_object_close(obj, cb, d);
    });
    EXPECT_EQ(cl, 0);
}

TEST(RdmaIntegrationTest, BoundIoAndTcpReconnect) {
    check_data_path(false);
}
TEST(RdmaIntegrationTest, FallsBackWhenTheOstHasNoConfiguredDevice) {
    check_data_path(true);
}

// The client supplies a separate TLS identity and requires RDMA in the
// handshake. The connection remains open while the QP serves its requests.
template <class Request>
rawstd::Task<void> exchange(
    rawtls::Transport& transport, rawio::RecvStream& stream, Request request,
    void* reply = nullptr, size_t size = 0
) {
    co_await transport.send(&request, sizeof(request), 0);
    RawstorFrameResponse response{};
    auto head = co_await stream.next(sizeof(response));
    if (rawstd_iovec_to_buf(
            head.iov(), head.niov(), 0, &response, sizeof(response)
        ) != sizeof(response) ||
        response.head.magic != RAWSTOR_MAGIC ||
        response.head.cmd != request.head.cmd ||
        response.head.cid != request.head.cid ||
        response.body.res != static_cast<int>(size)) {
        RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
    }
    if (size) {
        auto body = co_await stream.next(size);
        if (rawstd_iovec_to_buf(body.iov(), body.niov(), 0, reply, size) !=
            size) {
            RAWSTD_THROW_SYSTEM_ERROR(EPROTO);
        }
    }
}

TEST(RdmaIntegrationTest, PlainTransportDoesNotNegotiateRdma) {
    RdmaEnvGuard guard;
    rawstor::tests::OstServer server(19779);
    auto queue = rawio::Queue::create(32);
    int fd = server.connect_raw();
    rawio::Queue::setup_fd(fd);
    {
        auto transport = rawtls::Transport::plain(*queue, fd);
        auto stream =
            transport->recv_multishot(4096, 8, sizeof(RawstorFrameResponse), 0);
        RawstorFrameHandshake request{
            {RAWSTOR_MAGIC, RAWSTOR_CMD_HANDSHAKE, 1}, {RAWSTOR_FEATURE_RDMA}
        };
        RawstorFrameHandshakePayload reply{};
        run(*queue,
            exchange(*transport, stream, request, &reply, sizeof(reply)));
        EXPECT_EQ(reply.features, 0u);
    }
    ::close(fd);
}

TEST(RdmaIntegrationTest, MtlsReaderCanReadButCannotWrite) {
    if (!rawrdma::Device::open()) {
        GTEST_SKIP() << "No active RDMA device available";
    }
    RdmaEnvGuard guard;
    rawstor::tests::TlsProcess tls(ost_identity);
    const std::string account = "018f4e2a-0000-7000-8000-0000000000ab";
    rawtls::testing::IssueOptions options;
    options.uris = {
        "spiffe://" + domain + "/account/" + account + "/client/reader"
    };
    options.extensions = [](X509* cert) {
        rawtls::certificate_permissions(cert, {RAWSTOR_ROLE_READER, {}});
    };
    auto reader = tls.pki.issue("reader", options);
    rawtls::Config config{};
    config.trust_domain = domain;
    config.cert_file = reader.cert_file;
    config.key_file = reader.key_file;
    config.ca_file = tls.pki.ca_file();
    rawtls::Context credentials(config);
    rawstor::tests::OstServer server(19778);
    auto queue = rawio::Queue::create(128);
    auto store =
        run(*queue,
            rawstor::Backend::create(*queue, rawstd::URI(server.store())));
    RawstdUUID id{}, owner{}, session_id{};
    ASSERT_EQ(rawstd_uuid7_init(&id), 0);
    ASSERT_EQ(rawstd_uuid7_init(&session_id), 0);
    ASSERT_EQ(rawstd_uuid_from_string(&owner, account.c_str()), 0);
    RawstorObjectSpec spec{};
    spec.size = 4096;
    spec.width = 1;
    run(*queue, store->create({}, id, 0, spec, RAWSTOR_MEMBER_DATA, owner));
    run(*queue, store->close());

    int fd = server.connect_raw();
    struct Socket {
        int fd;
        ~Socket() { ::close(fd); }
    } socket_owner{fd};
    rawio::Queue::setup_fd(fd);
    auto transport =
        run(*queue,
            rawtls::Transport::tls(
                *queue, fd, credentials, rawtls::Mode::client, ost_identity
            ));
    auto stream =
        transport->recv_multishot(4096, 8, sizeof(RawstorFrameResponse), 0);
    RawstorFrameHandshake handshake{
        {RAWSTOR_MAGIC, RAWSTOR_CMD_HANDSHAKE, 1}, {RAWSTOR_FEATURE_RDMA}
    };
    RawstorFrameHandshakePayload features{};
    run(*queue,
        exchange(*transport, stream, handshake, &features, sizeof(features)));
    ASSERT_EQ(features.features, RAWSTOR_FEATURE_RDMA);

    auto rdma = std::make_shared<rawrdma::ClientSession>(
        *queue, rawrdma::Device::open()
    );
    RawstorFrameRdmaConnect upgrade{
        {RAWSTOR_MAGIC, RAWSTOR_CMD_RDMA_CONNECT, 2}, rdma->local_params()
    };
    RawstorFrameRdmaConnectPayload remote{};
    EXPECT_THROW(
        run(*queue,
            exchange(*transport, stream, upgrade, &remote, sizeof(remote))),
        std::system_error
    );

    RawstorFrameSetObject bind{};
    bind.head = {RAWSTOR_MAGIC, RAWSTOR_CMD_SET_OBJECT, 3};
    memcpy(bind.payload.object_id, id.bytes, sizeof(id.bytes));
    memcpy(bind.payload.session_id, session_id.bytes, sizeof(session_id.bytes));
    bind.payload.val = RAWSTOR_READONLY;
    run(*queue, exchange(*transport, stream, bind));
    upgrade.head.cid = 4;
    run(*queue, exchange(*transport, stream, upgrade, &remote, sizeof(remote)));
    rdma->connect(remote);

    std::array<char, 4096> buf;
    buf.fill(1);
    EXPECT_EQ(
        run(*queue, rdma->pread(buf.data(), buf.size(), 0, 0)), buf.size()
    );
    EXPECT_TRUE(std::all_of(buf.begin(), buf.end(), [](char c) {
        return c == 0;
    }));
    try {
        run(*queue, rdma->pwrite(buf.data(), buf.size(), 0, false, 0, false));
        FAIL() << "reader wrote to the object";
    } catch (const std::system_error& error) {
        EXPECT_EQ(error.code().value(), EACCES);
    }
}

} // namespace

#endif // RAWSTOR_WITH_RDMA
