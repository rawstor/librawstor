#include <ost/registrar.hpp>
#include <ost/server.hpp>

#include "config.h"
#include "meta_cache.hpp"
#include "opts.h"
#include "ost_registration.hpp"
#include <rawtls/ca.hpp>
#ifdef RAWSTOR_WITH_RDMA
#include <rawrdma/provider.hpp>
#endif

#include <rawstd/exitcode.h>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/notify.h>
#include <rawstd/pipe.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/rawstor.h>

#include <getopt.h>
#include <signal.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sysexits.h>

#define DEFAULT_QUEUE_SIZE 4096
#define DEFAULT_WORKERS 12
#define DEFAULT_META_CACHE_TTL 60000
#define DEFAULT_PORT 7777
#define DEFAULT_WEIGHT 100

namespace {

struct sigaction sact = {};

// Move-only RAII owner for a raw fd: closes it in the destructor (and on
// reset()/move-assignment over a still-owned one), so ost() below doesn't
// need its own close()-on-every-exit-path bookkeeping for the fds it opens.
// A default-constructed or moved-from ScopedFd holds no fd (get() == -1).
class ScopedFd final {
private:
    int _fd;

public:
    ScopedFd() noexcept : _fd(-1) {}
    explicit ScopedFd(int fd) noexcept : _fd(fd) {}
    ScopedFd(const ScopedFd&) = delete;
    ScopedFd(ScopedFd&& other) noexcept : _fd(std::exchange(other._fd, -1)) {}
    ~ScopedFd() { reset(); }

    ScopedFd& operator=(const ScopedFd&) = delete;
    ScopedFd& operator=(ScopedFd&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other._fd, -1));
        }
        return *this;
    }

    int get() const noexcept { return _fd; }

    // Gives up ownership without closing the fd; the caller now owns it --
    // used to hand a wake fd off to a Server, which manages it itself from
    // that point on.
    int release() noexcept { return std::exchange(_fd, -1); }

    // Closes the currently-owned fd (if any), then takes over `fd`.
    void reset(int fd = -1) noexcept {
        if (_fd != -1) {
            close(_fd);
        }
        _fd = fd;
    }
};

// Write end of each worker's wake-up pipe (ost::Server::_wake_task() reads
// the other end -- see there for why a self-pipe instead of relying on
// EINTR). Filled once by ost() before SIGINT/SIGTERM get registered, then
// never resized/reassigned again -- sact_handler() only ever reads it, and
// write() to a pipe is async-signal-safe, so this needs no locking either
// way.
std::vector<ScopedFd> wake_write_fds;

// The Registrar, while one runs; sact_handler() stops it too. Registrar::stop()
// only stores a flag and writes to a pipe, so it is safe in a handler.
std::atomic<rawstor::ostserver::Registrar*> registrar{nullptr};

constexpr int opt_insecure = 1000;
constexpr int opt_meta_cache_ttl = 1001;
constexpr int opt_id = 1002;
constexpr int opt_mds = 1003;
constexpr int opt_advertise = 1004;
constexpr int opt_weight = 1005;
constexpr int opt_domain_path = 1006;
constexpr int opt_rdma = 1007;

void usage() {
    std::cout << "Rawstor OST backend " << PACKAGE_VERSION << std::endl
              << std::endl
              << "usage: rawstor-ost "
                 "[options] -b ADDR LOCATION"
              << std::endl
              << std::endl
              << "options:" << std::endl
              << "  -h, --help            "
                 "Show this help message and exit."
              << std::endl
              << "  --queue-size SIZE     "
                 "RawIO queue size (default: "
              << DEFAULT_QUEUE_SIZE << ")" << std::endl
              << "  -w, --workers N       "
                 "Number of worker threads (default: "
              << DEFAULT_WORKERS << ")" << std::endl
              << "  --meta-cache-ttl MS   "
                 "How long member records of a file://, lvm:// or zfs:// "
                 "store are kept in memory, in milliseconds; 0 reads the "
                 "store every time (default: "
              << DEFAULT_META_CACHE_TTL << ")" << std::endl
              << "  --insecure            "
                 "Run without TLS: plaintext, and no peer is authenticated"
              << std::endl
              << "  --rdma                "
                 "Enable RDMA for mTLS data connections on a trusted fabric"
              << std::endl
              << "  -v, --version         Rawstor version" << std::endl
              << std::endl
              << "registration with the MDS of the cluster (none without "
                 "--mds):"
              << std::endl
              << "  --mds LOCATION        The MDS, mds://host:port" << std::endl
              << "  --id UUID             This OST's id; with TLS, the id of "
                 "its certificate"
              << std::endl
              << "  --advertise LOCATION  Location the clients reach the store "
                 "at, e.g."
              << std::endl
              << "                        ost://<this host>:<port>" << std::endl
              << "  --domain-path PATH    Failure domain, "
                 "[[[dc/]row/]rack/]server"
              << std::endl
              << "  --weight N            Share of new chunks (default: "
              << DEFAULT_WEIGHT << ")" << std::endl
              << std::endl
              << "required arguments:" << std::endl
              << "  -b, --bind ADDR       Bind address as host[:port] or "
                 "[IPv6][:port]"
              << std::endl
              << "                        Default port: " << DEFAULT_PORT
              << std::endl
              << "  LOCATION              One rawstor backend location"
              << std::endl;
}

// Wakes every worker by writing one byte to its wake pipe -- write() to a
// pipe is async-signal-safe (see signal-safety(7)), unlike almost anything
// else a handler could do. Deliberately not relying on a signal
// interrupting each worker's own rawio_wait() (io_uring_enter() has been
// observed to swallow a single interrupting signal and only actually
// surface -EINTR to Queue::wait() on a *second* one -- unusable for a
// single-shot shutdown signal, and a naive per-worker signal broadcast to
// work around that risks a genuine re-signaling storm instead). A short
// write can't block (pipe buffers are always well over 1 byte and these
// fds are non-blocking regardless), and an already-pending unread byte
// from an earlier delivery just means the worker's _wake_task() drains a
// stale one -- harmless, so this needs no "already signalled" guard.
void sact_handler(int) {
    char byte = 0;
    for (const ScopedFd& fd : wake_write_fds) {
        ssize_t n = write(fd.get(), &byte, 1);
        (void)n;
    }
    if (rawstor::ostserver::Registrar* r = registrar.load()) {
        r->stop();
    }
}

// SIGHUP and SIGUSR1 (which spiffe-helper sends by default after a renewal):
// the certificate is read again before the next connection. Safe in a handler.
void reload_handler(int) {
    rawstor_tls_request_reload();
}

// Each worker is a thread with its own rawstor::ostserver::Server (own
// RawIOQueue -- the reactor stays single-threaded per queue, see
// CLAUDE.md), all sharing the one listening socket bind_listen() opens
// here: every worker registers its own accept_multishot on that same fd,
// and the kernel wakes exactly one of them per incoming connection, so
// each ends up handing itself its own Client the same way the
// single-worker case always has (Server::_add_client()). Each worker also
// gets its own wake pipe (a non-blocking rawstd::Pipe -- non-blocking so a
// spurious extra wakeup byte, e.g. two shutdown signals racing, never
// makes Server::_wake_task()'s rawio_read() actually block waiting for a
// second byte that isn't coming, or sact_handler()'s write() block at
// all) so SIGINT/SIGTERM can ask it to stop.
// The records of a store this process writes alone, kept in memory (see
// MetaCache), or null where that cannot be: a store that is not served from
// here (ost:// forwards to another server, whose records others change), or
// a time to live of zero.
std::shared_ptr<rawstor::MetaCache>
make_meta_cache(const char* location, unsigned int ttl_ms) {
    if (ttl_ms == 0) {
        return nullptr;
    }
    std::vector<rawstd::URI> uris = rawstd::URI::uriv(location);
    if (uris.size() != 1) {
        return nullptr;
    }
    const std::string& scheme = uris.front().scheme();
    if (scheme != "file" && scheme != "lvm" && scheme != "zfs") {
        return nullptr;
    }
    return std::make_shared<rawstor::MetaCache>(
        std::chrono::milliseconds(ttl_ms)
    );
}

void ost(
    unsigned int queue_size, unsigned int workers, const std::string& addr,
    unsigned int port, const char* location, unsigned int meta_cache_ttl,
    const std::optional<rawstor::ostserver::Registrar::Config>& registration
) {
    ScopedFd listen_fd(rawstor::ostserver::Server::bind_listen(addr, port));
    rawstd_info(
        "Waiting for connections on %s port %u with %u worker(s)\n",
        addr.c_str(), port, workers
    );

    std::vector<ScopedFd> wake_read_fds;
    wake_read_fds.reserve(workers);
    wake_write_fds.reserve(workers);
    try {
        for (unsigned int i = 0; i < workers; i++) {
            rawstd::Pipe p(rawstd::Pipe::Mode::NonBlocking);
            wake_read_fds.emplace_back(p.release_read());
            wake_write_fds.emplace_back(p.release_write());
        }
    } catch (...) {
        // wake_read_fds and listen_fd are locals -- stack unwinding closes
        // them on their own. wake_write_fds is the module-global
        // sact_handler() reads, so it outlives this stack frame and needs
        // clearing explicitly.
        wake_write_fds.clear();
        throw;
    }

    if (sigaction(SIGINT, &sact, nullptr) == -1) {
        int errsv = errno;
        errno = 0;
        throw std::system_error(
            errsv, std::generic_category(), "Failed to register SIGINT handler"
        );
    }
    if (sigaction(SIGTERM, &sact, nullptr) == -1) {
        int errsv = errno;
        errno = 0;
        throw std::system_error(
            errsv, std::generic_category(), "Failed to register SIGTERM handler"
        );
    }

    struct sigaction reload_sact = {};
    reload_sact.sa_handler = reload_handler;
    sigemptyset(&reload_sact.sa_mask);
    for (int sig : {SIGHUP, SIGUSR1}) {
        if (sigaction(sig, &reload_sact, nullptr) == -1) {
            int errsv = errno;
            errno = 0;
            throw std::system_error(
                errsv, std::generic_category(),
                "Failed to register the certificate reload handler"
            );
        }
    }

    // One write barrier for all workers: the writers of a chunk member may
    // be connected to any of them.
    auto gate = std::make_shared<rawstor::ostserver::FreezeGate>();
    // Likewise one cache of the store's records: every worker's Slots
    // change them, and all must see each other's changes.
    auto meta_cache = make_meta_cache(location, meta_cache_ttl);
    if (meta_cache) {
        rawstd_info("Member record cache: ttl=%u ms\n", meta_cache_ttl);
    }

    std::unique_ptr<rawstor::ostserver::Registrar> registering;
    std::function<void()> members_changed;
    if (registration) {
        registering = std::make_unique<rawstor::ostserver::Registrar>(
            *registration, rawstd::URI(location), meta_cache
        );
        members_changed = [r = registering.get()]() { r->members_changed(); };
    }

    std::mutex startup_mutex;
    unsigned int starting = workers;
    bool startup_failed = false;
    auto ready = [&]() {
        std::lock_guard lock(startup_mutex);
        if (--starting == 0 && !startup_failed) {
            int res = rawstd_notify_ready();
            if (res < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(-res);
            }
        }
    };
    auto failed = [&]() {
        std::lock_guard lock(startup_mutex);
        startup_failed = true;
    };
    std::vector<std::exception_ptr> errors(workers + 1);
    std::thread registrar_thread;
    if (registering) {
        registrar = registering.get();
        registrar_thread =
            std::thread([&errors, &failed, workers, r = registering.get()]() {
                try {
                    r->loop();
                } catch (...) {
                    failed();
                    errors[workers] = std::current_exception();
                    // The OST would serve on, unknown to the MDS: stop instead.
                    kill(getpid(), SIGTERM);
                }
            });
    }
    std::vector<std::thread> threads;
    threads.reserve(workers);
    for (unsigned int i = 0; i < workers; i++) {
        // wake_fd is only borrowed here: wake_read_fds stays alive (and
        // owns it) in this function's own scope for as long as any
        // thread might still be running, since the loop below joins
        // every one of them before this function returns -- Server never
        // closes it, see its own constructor doc comment.
        threads.emplace_back([&errors, &ready, &failed, i, queue_size,
                              fd = listen_fd.get(), location, gate, meta_cache,
                              members_changed,
                              wake_fd = wake_read_fds[i].get()]() {
            try {
                rawstor::ostserver::Server s(
                    queue_size, fd, location, wake_fd, gate, meta_cache,
                    members_changed
                );
                try {
                    s.loop(ready);
                } catch (...) {
                    // Suppress readiness before ~Server drains any clients.
                    failed();
                    throw;
                }
            } catch (...) {
                failed();
                errors[i] = std::current_exception();
                kill(getpid(), SIGTERM);
            }
        });
    }

    for (std::thread& t : threads) {
        t.join();
    }
    // The workers are done, by a signal or a failure: the MDS is told the OST
    // leaves.
    if (registering) {
        registering->stop();
        registrar_thread.join();
    }

    registrar = nullptr;
    wake_write_fds.clear();

    for (std::exception_ptr& error : errors) {
        if (error) {
            std::rethrow_exception(error);
        }
    }
}

void version() {
    std::cout << "Rawstor OST backend " << PACKAGE_VERSION << std::endl;
}

} // namespace

int main(int argc, char** argv) {
    const char* optstring = "b:hvw:";
    struct option longopts[] = {
        {"advertise", required_argument, nullptr, opt_advertise},
        {"bind", required_argument, nullptr, 'b'},
        {"domain-path", required_argument, nullptr, opt_domain_path},
        {"help", no_argument, nullptr, 'h'},
        {"id", required_argument, nullptr, opt_id},
        {"mds", required_argument, nullptr, opt_mds},
        {"queue-size", required_argument, nullptr, 'q'},
        {"insecure", no_argument, nullptr, opt_insecure},
        {"meta-cache-ttl", required_argument, nullptr, opt_meta_cache_ttl},
        {"version", no_argument, nullptr, 'v'},
        {"rdma", no_argument, nullptr, opt_rdma},
        {"weight", required_argument, nullptr, opt_weight},
        {"workers", required_argument, nullptr, 'w'},
        {},
    };

    // An empty value is none, so that a systemd unit can pass an unset
    // variable as is.
    std::string id_arg;
    std::string mds_arg;
    std::string advertise_arg;
    std::string weight_arg;
    std::string domain_arg;
    const char* queue_size_arg = nullptr;
    const char* workers_arg = nullptr;
    const char* meta_cache_ttl_arg = nullptr;
    const char* location_arg = nullptr;
    const char* bind_arg = nullptr;
    bool insecure = false;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, nullptr);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'b':
            bind_arg = optarg;
            break;

        case 'h':
            usage();
            return EXIT_SUCCESS;

        case 'q':
            queue_size_arg = optarg;
            break;

        case 'v':
            version();
            return EXIT_SUCCESS;

        case 'w':
            workers_arg = optarg;
            break;

        case opt_insecure:
            insecure = true;
            break;

        case opt_meta_cache_ttl:
            meta_cache_ttl_arg = optarg;
            break;

        case opt_id:
            id_arg = optarg;
            break;

        case opt_mds:
            mds_arg = optarg;
            break;

        case opt_advertise:
            advertise_arg = optarg;
            break;

        case opt_weight:
            weight_arg = optarg;
            break;

        case opt_domain_path:
            domain_arg = optarg;
            break;

        case opt_rdma:
#ifdef RAWSTOR_WITH_RDMA
            if (rawrdma::provider() == nullptr) {
                std::cerr << "RDMA support is not installed" << std::endl;
                return EX_UNAVAILABLE;
            }
            ::setenv("RAWSTOR_OPTS_RDMA", "1", 1);
            break;
#else
            std::cerr << "This build lacks RDMA support" << std::endl;
            return EX_UNAVAILABLE;
#endif

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        location_arg = argv[optind];
        optind++;
    }

    if (optind < argc) {
        std::cerr << "Unexpected argument: " << argv[optind] << std::endl;
        return EX_USAGE;
    }

    unsigned int queue_size = DEFAULT_QUEUE_SIZE;
    if (queue_size_arg != nullptr) {
        std::istringstream iss(queue_size_arg);
        if (iss.peek() < '0' || iss.peek() > '9' || !(iss >> queue_size) ||
            !iss.eof()) {
            std::cerr << "queue-size must be unsigned integer" << std::endl;
            return EX_USAGE;
        }
    }

    unsigned int workers = DEFAULT_WORKERS;
    if (workers_arg != nullptr) {
        std::istringstream iss(workers_arg);
        if (iss.peek() < '0' || iss.peek() > '9' || !(iss >> workers) ||
            !iss.eof()) {
            std::cerr << "workers must be unsigned integer" << std::endl;
            return EX_USAGE;
        }
        if (workers == 0) {
            std::cerr << "workers must be at least 1" << std::endl;
            return EX_USAGE;
        }
    }

    unsigned int meta_cache_ttl = DEFAULT_META_CACHE_TTL;
    if (meta_cache_ttl_arg != nullptr) {
        std::istringstream iss(meta_cache_ttl_arg);
        if (iss.peek() < '0' || iss.peek() > '9' || !(iss >> meta_cache_ttl) ||
            !iss.eof()) {
            std::cerr << "meta-cache-ttl must be unsigned integer" << std::endl;
            return EX_USAGE;
        }
    }

    if (location_arg == nullptr) {
        std::cerr << "location argument required" << std::endl;
        return EX_USAGE;
    }

    if (bind_arg == nullptr) {
        std::cerr << "bind argument required" << std::endl;
        return EX_USAGE;
    }

    RawstdUUID id{};
    if (!id_arg.empty() && rawstd_uuid_from_string(&id, id_arg.c_str()) < 0) {
        std::cerr << "Invalid id: " << id_arg << std::endl;
        return EX_USAGE;
    }
    std::optional<rawstor::ostserver::Registrar::Config> registration;
    if (!mds_arg.empty()) {
        rawstor::ostserver::Registrar::Config config;
        try {
            std::vector<rawstd::URI> mds = rawstd::URI::uriv(mds_arg.c_str());
            if (mds.size() != 1 || mds.front().scheme() != "mds") {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            config.mds = mds.front().str();
        } catch (const std::system_error&) {
            std::cerr << "--mds must be one mds:// location" << std::endl;
            return EX_USAGE;
        }
        if (id_arg.empty()) {
            std::cerr << "--mds needs --id" << std::endl;
            return EX_USAGE;
        }
        config.id = id;
        if (advertise_arg.empty()) {
            std::cerr << "--mds needs --advertise" << std::endl;
            return EX_USAGE;
        }
        config.location = advertise_arg;
        if (domain_arg.empty()) {
            std::cerr << "--mds needs --domain-path" << std::endl;
            return EX_USAGE;
        }
        try {
            std::string path[4];
            rawstor::split_domain(domain_arg, path);
        } catch (const std::system_error&) {
            std::cerr << "Invalid domain: " << domain_arg << std::endl;
            return EX_USAGE;
        }
        config.domain = domain_arg;
        config.weight = DEFAULT_WEIGHT;
        if (!weight_arg.empty()) {
            std::istringstream iss(weight_arg);
            if (iss.peek() < '0' || iss.peek() > '9' ||
                !(iss >> config.weight) || !iss.eof()) {
                std::cerr << "weight must be unsigned integer" << std::endl;
                return EX_USAGE;
            }
        }
        registration = std::move(config);
    }

    // SIGINT/SIGTERM are registered inside ost() itself, once every
    // worker's wake pipe exists -- see there.
    sact.sa_handler = sact_handler;
    sigemptyset(&sact.sa_mask);

    std::string name;
    unsigned int port;
    if (!rawstd::parse_bind_address(bind_arg, DEFAULT_PORT, &name, &port)) {
        std::cerr << "Invalid bind address: \"" << bind_arg << "\""
                  << std::endl;
        return EX_USAGE;
    }

    RawstorOpts rawstor_opts = {};
    rawstor_opts.insecure = insecure ? 1 : 0;
    int res = rawstor_initialize(&rawstor_opts);
    if (res < 0) {
        std::cerr << "Failed to initialize rawstor: " << strerror(-res)
                  << std::endl;
        // rawstor_initialize() fails with EINVAL only on invalid
        // configuration.
        return res == -EINVAL ? EX_CONFIG : rawstd_exitcode_for_errno(-res);
    }

    rawstd_info("Rawstor OST backend %s\n", PACKAGE_VERSION);

    // With TLS the id is that of the certificate: the MDS takes no other.
    if (!id_arg.empty() && rawstor_opts_tls_cert() != nullptr) {
        std::string named;
        try {
            rawtls::SpiffeId identity(
                rawtls::inspect(rawstor_opts_tls_cert()).identity
            );
            if (identity.type() == rawtls::Type::ost) {
                named = identity.cert_id();
            }
        } catch (const std::exception& e) {
            std::cerr << e.what() << std::endl;
        }
        RawstdUUID certified{};
        if (rawstd_uuid_from_string(&certified, named.c_str()) < 0 ||
            rawstd_uuid_cmp(&certified, &id) != 0) {
            std::cerr << "--id " << id_arg
                      << " is not the id of the OST certificate"
                      << (named.empty() ? "" : ", " + named) << std::endl;
            rawstor_terminate();
            return EX_CONFIG;
        }
    }

    int exit_code = EXIT_SUCCESS;
    try {
        ost(queue_size, workers, name, port, location_arg, meta_cache_ttl,
            registration);
    } catch (const std::system_error& e) {
        std::cerr << e.what() << std::endl;
        exit_code = rawstd_exitcode_for_errno(e.code().value());
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        exit_code = EX_SOFTWARE;
    }

    rawstor_terminate();

    return exit_code;
}
