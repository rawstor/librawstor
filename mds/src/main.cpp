#include <mds/db_pool.hpp>
#include <mds/opts.hpp>
#include <mds/plan_ender.hpp>
#include <mds/reconciler.hpp>
#include <mds/server.hpp>

#include "database.hpp"
#include "ost_registration.hpp"

#include "config.h"
#include "opts.h"
#include "tls.hpp"
#include <rawtls/ca.hpp>

#include <rawstd/exitcode.h>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/notify.h>
#include <rawstd/pipe.hpp>
#include <rawstd/startup.hpp>
#include <rawstd/uri.hpp>
#include <rawstd/uuid.h>

#include <rawstor/location.h>
#include <rawstor/rawstor.h>

#include <getopt.h>
#include <signal.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <iostream>
#include <optional>
#include <sstream>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sysexits.h>

#define DEFAULT_QUEUE_SIZE 4096
#define DEFAULT_WORKERS 4
#define DEFAULT_PORT 7776

namespace {

// Owns one fd, closing it on destruction.
class ScopedFd final {
private:
    int _fd;

public:
    explicit ScopedFd(int fd) : _fd(fd) {}
    ScopedFd(const ScopedFd&) = delete;
    ~ScopedFd() {
        if (_fd != -1) {
            close(_fd);
        }
    }

    ScopedFd& operator=(const ScopedFd&) = delete;

    int get() const noexcept { return _fd; }
};

constexpr int opt_insecure = 1000;
constexpr int opt_id = 1001;
constexpr int opt_advertise = 1002;
constexpr int opt_weight = 1003;
constexpr int opt_domain_path = 1004;
constexpr int opt_system_manifest = 1005;
constexpr int opt_db_workers = 1006;
constexpr int opt_db_max_queue = 1007;

constexpr int64_t MDS_LEADER_LOCK_KEY = 0x52534D44534C4452LL; // "RSMDSLDR"

constexpr uint64_t default_weight = 100;

void usage() {
    std::cout
        << "Rawstor MDS server " << PACKAGE_VERSION << std::endl
        << std::endl
        << "usage: rawstor-mds [options] -b ADDR -d DBPATH" << std::endl
        << std::endl
        << "options:" << std::endl
        << "  -h, --help            Show this help message and exit."
        << std::endl
        << "  --queue-size SIZE     RawIO queue size (default: "
        << DEFAULT_QUEUE_SIZE << ")" << std::endl
        << "  -r, --reconstruct     Rebuild the layout from a LIST+META scan"
        << std::endl
        << "                        of the OSTs registered once a lease has"
        << std::endl
        << "                        passed and every OST of the topology has"
        << std::endl
        << "                        (docs/mds.md)" << std::endl
        << "  --insecure            "
           "Run without TLS: plaintext, and no peer is authenticated"
        << std::endl
        << "  -v, --version         Rawstor version" << std::endl
        << "  -w, --workers N       Number of worker threads (default: "
        << DEFAULT_WORKERS << ")" << std::endl
        << std::endl
        << "witness hosted by this MDS (all optional; none without "
           "--advertise):"
        << std::endl
        << "  --advertise LOCATION  Location the clients reach the witness at,"
        << std::endl
        << "                        ost://<this host>:<port>" << std::endl
        << "  --domain-path PATH    Its failure domain, "
           "[[[dc/]row/]rack/]server"
        << std::endl
        << "  --weight N            Its share of new witnesses (default: "
        << default_weight << ")" << std::endl
        << "  --id UUID             This MDS's id, required with --insecure;"
        << std::endl
        << "                        otherwise that of its certificate"
        << std::endl
        << std::endl
        << "required arguments:" << std::endl
        << "  -b, --bind ADDR       Bind address as host[:port] or "
           "[IPv6][:port]"
        << std::endl
        << "                        Default port: " << DEFAULT_PORT << std::endl
        << "  -d, --db URI          Database connection string, created if"
        << std::endl
        << "                        missing: sqlite:///path/to/file or "
           "postgres://..."
        << std::endl
        << "  --system-manifest F   Manifest of self-hosted DB objects on "
           "shared OSTs"
        << std::endl
        << "  --db-workers N        DB worker pool threads (default: 16 for "
           "postgres, 0 for sqlite)"
        << std::endl
        << "  --db-max-queue N      Max queued client DB tasks before EAGAIN "
           "(default: "
        << rawstor::mdsserver::DbPool::default_max_queue << ")" << std::endl;
}

// The witness this MDS hosts itself, if it was told where clients reach it.
struct LocalWitness {
    std::string id;
    std::string location;
    std::string domain;
    uint64_t weight = default_weight;
};

// Drives one async rawstor_location_*() call to completion synchronously
// -- same shape as cli/rawio_sync.c's own RawstorCliOp, kept as a local
// copy here rather than shared across directories for one small helper.
struct SyncOp {
    RawIOQueue* queue;
    ssize_t result = 0;
    bool done = false;
};

int sync_op_cb(ssize_t result, void* data) {
    SyncOp* op = static_cast<SyncOp*>(data);
    op->result = result;
    op->done = true;
    return 0;
}

ssize_t sync_op_wait(SyncOp& op, int res) {
    if (res < 0) {
        return res;
    }
    while (!op.done) {
        int wres = rawio_wait(op.queue);
        if (wres < 0) {
            return wres;
        }
    }
    return op.result;
}

// The versions of the copy `chunk` names, with their marks. Like its META,
// what cannot be read is skipped (logged); false if their list cannot be.
bool scan_versions(
    RawIOQueue* queue, const std::string& chunk,
    rawstor::mdsserver::ScanRecord& record
) {
    RawstorStringList* versions = nullptr;
    SyncOp op;
    op.queue = queue;
    ssize_t n = sync_op_wait(
        op, rawstor_target_versions(
                queue, chunk.c_str(), &versions, sync_op_cb, &op
            )
    );
    std::vector<std::string> targets;
    if (n >= 0) {
        for (const char** it = rawstor_string_list_iter(versions); it;
             it = rawstor_string_list_next(it)) {
            targets.emplace_back(*it);
        }
    }
    rawstor_string_list_delete(versions);
    if (n < 0) {
        rawstd_error(
            "reconstruct: skipping the versions of %s: %s\n",
            rawstor::printable_location(chunk).c_str(),
            strerror(static_cast<int>(-n))
        );
        return false;
    }

    for (const std::string& target : targets) {
        RawstdUUIDString uuid_string;
        rawstor::mdsserver::ScanRecord::Version version{};
        if (rawstor_target_version_id(
                target.c_str(), uuid_string, sizeof(uuid_string)
            ) < 0 ||
            rawstd_uuid_from_string(&version.id, uuid_string) < 0) {
            rawstd_error("reconstruct: malformed target: %s\n", target.c_str());
            continue;
        }
        RawstorObjectMeta meta{};
        SyncOp meta_op;
        meta_op.queue = queue;
        ssize_t mr = sync_op_wait(
            meta_op, rawstor_target_meta(
                         queue, target.c_str(), &meta, 1, sync_op_cb, &meta_op
                     )
        );
        // A copy that cannot be read is listed still: its id stays used.
        if (mr < 0 || meta.state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            rawstd_error(
                "reconstruct: unreadable metadata of version %s\n",
                rawstor::printable_location(target).c_str()
            );
        } else {
            version.size = meta.version_size;
        }
        record.versions.push_back(version);
    }
    return true;
}

// One OST's own share of --reconstruct's scan: every object it stores,
// full metadata included -- the same LIST + META per object a caller
// composing this from the public API would do anyway, paid at O(n)
// round trips. A chunk whose own META fails is skipped (logged) rather
// than aborting the whole scan -- salvaging the readable copies, every
// skipped copy covered by its mirrors (docs/mds.md, "Reconstruct / DR").
// One listed target carries every chunk this OST holds of that object,
// so each of its offsets gets its own META and record. A LIST
// failure, in contrast, means this OST didn't answer at all and aborts
// the whole reconstruct (see reconstruct()'s own doc comment on why a
// partial scan is never silently accepted).
void scan_ost(
    RawIOQueue* queue, const std::string& location, const RawstdUUID& ost_id,
    std::vector<rawstor::mdsserver::ScanRecord>& records,
    std::vector<rawstor::mdsserver::ScanFailure>& failures
) {
    RawstorPaginationToken token = {};
    do {
        RawstorStringList* targets = nullptr;
        SyncOp op;
        op.queue = queue;
        ssize_t r = sync_op_wait(
            op,
            rawstor_location_list(
                queue, location.c_str(), 0, &targets, &token, sync_op_cb, &op
            )
        );
        if (r < 0) {
            rawstor_string_list_delete(targets);
            throw std::system_error(
                static_cast<int>(-r), std::generic_category(),
                "LIST failed for " + rawstor::printable_location(location)
            );
        }

        for (const char** it = rawstor_string_list_iter(targets); it != nullptr;
             it = rawstor_string_list_next(it)) {
            const char* target = *it;

            RawstdUUIDString uuid_string;
            RawstdUUID obj_id;
            if (rawstor_target_id(target, uuid_string, sizeof(uuid_string)) <
                    0 ||
                rawstd_uuid_from_string(&obj_id, uuid_string) < 0) {
                rawstd_error("reconstruct: malformed target: %s\n", target);
                continue;
            }

            RawstorStringList* chunks = nullptr;
            SyncOp chunks_op;
            chunks_op.queue = queue;
            ssize_t n = sync_op_wait(
                chunks_op, rawstor_target_chunks(
                               queue, target, &chunks, sync_op_cb, &chunks_op
                           )
            );
            std::vector<std::string> chunk_targets;
            if (n >= 0) {
                for (const char** chunk = rawstor_string_list_iter(chunks);
                     chunk; chunk = rawstor_string_list_next(chunk)) {
                    chunk_targets.emplace_back(*chunk);
                }
            }
            rawstor_string_list_delete(chunks);
            if (n < 0) {
                rawstd_error(
                    "reconstruct: skipping %s: cannot list its chunks: %s\n",
                    target, strerror(static_cast<int>(-n))
                );
                failures.push_back({ost_id, obj_id, std::nullopt});
                continue;
            }
            for (const auto& chunk : chunk_targets) {
                uint64_t offset;
                if (rawstor_target_offset(chunk.c_str(), &offset) < 0) {
                    rawstd_error(
                        "reconstruct: malformed chunk: %s\n", chunk.c_str()
                    );
                    failures.push_back({ost_id, obj_id, std::nullopt});
                    continue;
                }
                RawstorObjectMeta meta{};
                SyncOp meta_op;
                meta_op.queue = queue;
                ssize_t mr = sync_op_wait(
                    meta_op,
                    rawstor_target_meta(
                        queue, chunk.c_str(), &meta, 1, sync_op_cb, &meta_op
                    )
                );
                if (mr < 0) {
                    rawstd_error(
                        "reconstruct: skipping %s at offset %llx: unreadable "
                        "metadata: %s\n",
                        target, (unsigned long long)offset,
                        strerror(static_cast<int>(-mr))
                    );
                    failures.push_back({ost_id, obj_id, offset});
                    continue;
                }
                // rawstor_target_meta() reports a copy that didn't answer
                // as a zero-filled UNREACHABLE entry, not an error.
                if (meta.state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
                    rawstd_error(
                        "reconstruct: skipping %s at offset %llx: unreadable "
                        "metadata\n",
                        target, (unsigned long long)offset
                    );
                    failures.push_back({ost_id, obj_id, offset});
                    continue;
                }

                rawstor::mdsserver::ScanRecord record;
                record.ost_id = ost_id;
                record.obj_id = obj_id;
                record.offset = offset;
                record.meta = meta;
                if (meta.member_role == RAWSTOR_MEMBER_DATA &&
                    !scan_versions(queue, chunk, record)) {
                    failures.push_back({ost_id, obj_id, offset});
                }
                records.push_back(record);
            }
        }

        rawstor_string_list_delete(targets);
    } while (!rawstor_pagination_token_empty(&token));
}

// rawstor-mds --reconstruct (docs/mds.md, "Reconstruct / DR"): waits a lease,
// three heartbeat intervals from the start, in which every OST that runs
// registers, then rebuilds the whole layout from a scan of the OSTs that have.
// An OST that has not is left out, as a dead one would be: the OSTs of the
// topology of the database, if it has one, that are missing are logged. No
// partial scans of an OST, by construction (see ObjectStore::reconstruct()'s
// own doc comment): any OST scanned that doesn't answer LIST at all aborts the
// whole reconstruct rather than silently dropping its live copies from the
// layout (see scan_ost()'s own doc comment for the softer per-object tolerance
// on META). `stop` gives the wait up.
void reconstruct(
    rawstor::mdsserver::ObjectStore& store,
    const std::vector<RawstdUUID>& known, std::chrono::milliseconds lease,
    const std::atomic<bool>& stop
) {
    rawstd_info(
        "reconstruct: waiting %lld ms for the OSTs to register\n",
        (long long)lease.count()
    );
    const auto settled = std::chrono::steady_clock::now() + lease;
    while (std::chrono::steady_clock::now() < settled) {
        if (stop) {
            RAWSTD_THROW_SYSTEM_ERROR(ECANCELED);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    std::vector<rawstor::mdsserver::TopologyOST> osts = store.available_osts();
    std::string missing;
    size_t nmissing = 0;
    for (const RawstdUUID& id : known) {
        bool found = false;
        for (const rawstor::mdsserver::TopologyOST& ost : osts) {
            if (rawstd_uuid_cmp(&ost.id, &id) == 0) {
                found = true;
                break;
            }
        }
        if (!found) {
            RawstdUUIDString name;
            rawstd_uuid_to_string(&id, &name);
            missing += std::string(nmissing++ == 0 ? "" : " ") + name;
        }
    }
    if (nmissing != 0) {
        rawstd_warning(
            "reconstruct: %zu OST(s) of the topology did not register and are "
            "left out: %s\n",
            nmissing, missing.c_str()
        );
    }

    RawIOQueue* queue;
    int res = rawio_queue_create(256, &queue);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    std::vector<rawstor::mdsserver::ScanRecord> records;
    std::vector<rawstor::mdsserver::ScanFailure> failures;
    try {
        for (const rawstor::mdsserver::TopologyOST& ost : osts) {
            const std::string& location = ost.location;
            RawstdUUIDString ost_id_string;
            rawstd_uuid_to_string(&ost.id, &ost_id_string);
            rawstd_info(
                "reconstruct: scanning %s (%s)\n",
                rawstor::printable_location(location).c_str(), ost_id_string
            );

            // With TLS the server at the address must be that OST.
            rawstd::URI uri(location);
            if (uri.scheme() == "ost") {
                rawstor::tls::expect_ost(uri.host(), ost.id);
            }
            scan_ost(queue, location, ost.id, records, failures);
        }
    } catch (...) {
        rawio_queue_delete(queue);
        throw;
    }
    rawio_queue_delete(queue);

    rawstd_info(
        "reconstruct: %zu chunk records from %zu OST(s), rebuilding layout\n",
        records.size(), osts.size()
    );
    store.reconstruct(records, failures);
    rawstd_info("reconstruct: done\n");
}

// The OSTs of the topology of the database, none for a database that is gone:
// the ones --reconstruct reports if they do not register. Witness-only
// candidates contain no recoverable DATA or CoW versions.
std::vector<RawstdUUID> known_osts(rawstor::mdsserver::ObjectStore& store) {
    std::vector<RawstdUUID> known;
    auto topology = store.topology();
    for (const rawstor::mdsserver::TopologyOST& ost : topology->osts()) {
        if (!ost.witness_only()) {
            known.push_back(ost.id);
        }
    }
    return known;
}

// The id the MDS's own witness goes by: that of its certificate, and with
// --id the same one (EINVAL otherwise); without TLS, --id alone.
RawstdUUID local_witness_id(const std::string& id) {
    std::string name = id;
    if (const char* cert = rawstor_opts_tls_cert()) {
        rawtls::SpiffeId identity(rawtls::inspect(cert).identity);
        if (identity.type() != rawtls::Type::mds) {
            rawstd_error("The certificate is not an MDS's\n");
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        if (!name.empty() && name != identity.cert_id()) {
            rawstd_error(
                "--id %s is not the id of the certificate, %s\n", name.c_str(),
                identity.cert_id().c_str()
            );
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        name = identity.cert_id();
    }
    RawstdUUID ret{};
    if (name.empty() || rawstd_uuid_from_string(&ret, name.c_str()) < 0) {
        rawstd_error("--advertise needs the MDS's id: --id\n");
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return ret;
}

// Each worker is a thread with its own rawstor::mdsserver::Server (own
// RawIOQueue and clients), all sharing the one listening socket
// bind_listen() opens here -- every worker registers its own
// accept_multishot on it and the kernel wakes exactly one of them per
// incoming connection, same as rawstor-ost -- and the one ObjectStore
// (one database connection, every call serialized by the store itself).
//
// SIGINT/SIGTERM/SIGHUP/SIGUSR1 are blocked before any worker starts (they
// inherit the mask) and taken synchronously by this thread with
// sigwait(): none of them can interrupt a worker's own rawio_wait(), so
// SIGHUP never doubles as a stop, and a reload runs as ordinary code, not
// inside a signal handler. Stop reaches each worker through its own wake
// pipe (Server::_wake_task()).
std::vector<rawstor::mdsserver::SystemObjectSpec>
load_system_manifest(const std::string& path) {
    std::ifstream in(path);
    if (!in) {
        rawstd_error("Failed to open system manifest %s\n", path.c_str());
        RAWSTD_THROW_SYSTEM_ERROR(ENOENT);
    }
    auto trim = [](std::string s) {
        while (!s.empty() &&
               (s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) {
            s.pop_back();
        }
        size_t p = 0;
        while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) {
            ++p;
        }
        return p > 0 ? s.substr(p) : s;
    };
    auto parse_u64 = [](const std::string& s) -> uint64_t {
        if (s.empty() || s[0] < '0' || s[0] > '9') {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        errno = 0;
        char* end = nullptr;
        unsigned long long v = std::strtoull(s.c_str(), &end, 10);
        if (errno != 0 || end == nullptr || *end != '\0') {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        return static_cast<uint64_t>(v);
    };
    rawstor::mdsserver::SystemObjectSpec meta{}, data{};
    std::vector<RawstdUUID> ost_ids;
    std::vector<std::string> ost_locs;
    std::string line;
    while (std::getline(in, line)) {
        line = trim(std::move(line));
        if (line.empty() || line[0] == '#') {
            continue;
        }
        auto eq = line.find('=');
        if (eq == std::string::npos) {
            RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
        }
        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));
        if (key == "meta_uuid") {
            if (rawstd_uuid_from_string(&meta.id, val.c_str()) < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
        } else if (key == "meta_size") {
            meta.logical_size = parse_u64(val);
        } else if (key == "data_uuid") {
            if (rawstd_uuid_from_string(&data.id, val.c_str()) < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
        } else if (key == "data_size") {
            data.logical_size = parse_u64(val);
        } else if (key == "ost") {
            auto sp = val.find(' ');
            if (sp == std::string::npos) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            RawstdUUID oid{};
            if (rawstd_uuid_from_string(&oid, val.substr(0, sp).c_str()) < 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            std::string loc = trim(val.substr(sp + 1));
            if (loc.empty()) {
                RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
            }
            // Validate URI syntax early.
            (void)rawstd::URI(loc);
            ost_ids.push_back(oid);
            ost_locs.push_back(std::move(loc));
        }
    }
    meta.ost_ids = ost_ids;
    meta.ost_locations = ost_locs;
    data.ost_ids = ost_ids;
    data.ost_locations = ost_locs;
    std::vector<rawstor::mdsserver::SystemObjectSpec> specs;
    if (!rawstd_uuid_is_nil(&meta.id)) {
        specs.push_back(std::move(meta));
    }
    if (!rawstd_uuid_is_nil(&data.id)) {
        specs.push_back(std::move(data));
    }
    if (specs.empty()) {
        rawstd_error(
            "System manifest %s defines no protected objects\n", path.c_str()
        );
        RAWSTD_THROW_SYSTEM_ERROR(EINVAL);
    }
    return specs;
}

bool is_postgres_uri(const std::string& uri) {
    rawstd::URI parsed(uri);
    return parsed.scheme() == "postgres" || parsed.scheme() == "postgresql";
}

void mds(
    unsigned int queue_size, unsigned int workers, unsigned int db_workers,
    size_t db_max_queue, const std::string& addr, unsigned int port,
    const std::string& db_uri, bool do_reconstruct, const LocalWitness& witness,
    const std::string& system_manifest, const rawstor::mdsserver::Opts& opts
) {
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    sigaddset(&signals, SIGHUP);
    sigaddset(&signals, SIGUSR1);
    int res = pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    if (res != 0) {
        throw std::system_error(
            res, std::generic_category(), "Failed to block signals"
        );
    }

    // For PostgreSQL / PolarDB backends, acquire a session-level advisory lock
    // and advance the monotonic database leader epoch before opening the store
    // and listening socket (Active-Passive HA with DB-side write fencing).
    std::unique_ptr<rawstor::mdsserver::db::Database> leader_db;
    uint64_t leader_epoch = 0;
    if (is_postgres_uri(db_uri)) {
        bool logged_wait = false;
        while (true) {
            try {
                if (!leader_db) {
                    leader_db = rawstor::mdsserver::db::Database::open(db_uri);
                }
                if (leader_db->try_advisory_lock(MDS_LEADER_LOCK_KEY)) {
                    leader_epoch = leader_db->advance_leader_epoch();
                    rawstd_info(
                        "Acquired MDS leader advisory lock (epoch=%llu)\n",
                        static_cast<unsigned long long>(leader_epoch)
                    );
                    break;
                }
                // If connected to a read-only replica (e.g. via VIP during
                // failover), drop the connection so we reconnect next cycle.
                if (!leader_db->alive()) {
                    leader_db.reset();
                }
                if (!logged_wait) {
                    rawstd_info(
                        "Standby: waiting for MDS leader advisory lock...\n"
                    );
                    logged_wait = true;
                }
            } catch (const std::exception& e) {
                if (!logged_wait) {
                    rawstd_warning(
                        "Standby: waiting for PostgreSQL Primary (%s)\n",
                        e.what()
                    );
                    logged_wait = true;
                }
                leader_db.reset();
            }
            struct timespec ts{0, 250 * 1000 * 1000};
            int sig = sigtimedwait(&signals, nullptr, &ts);
            if (sig == SIGINT || sig == SIGTERM) {
                return;
            }
        }
    }

    rawstor::mdsserver::ObjectStore store(db_uri, opts);
    if (leader_epoch != 0) {
        store.set_leader_epoch(leader_epoch);
    }
    if (!system_manifest.empty()) {
        store.register_system_objects(load_system_manifest(system_manifest));
    }
    if (!witness.location.empty()) {
        rawstor::mdsserver::TopologyOST ost{};
        ost.id = local_witness_id(witness.id);
        ost.location = witness.location;
        ost.weight = witness.weight;
        ost.roles = {rawstor::mdsserver::Role::Witness};
        rawstor::split_domain(witness.domain, ost.path);
        store.set_local_witness(ost);
        rawstd_info(
            "Hosting a witness at %s in %s\n",
            rawstor::printable_location(witness.location).c_str(),
            witness.domain.c_str()
        );
    }
    // The workers serve registrations while the layout is rebuilt: the OSTs it
    // is rebuilt from register with them.
    std::vector<RawstdUUID> known;
    if (do_reconstruct) {
        known = known_osts(store);
    }
    store.set_reconstructing(do_reconstruct);

    ScopedFd listen_fd(rawstor::mdsserver::Server::bind_listen(addr, port));
    rawstd_info(
        "Waiting for connections on %s port %u with %u worker(s)\n",
        addr.c_str(), port, workers
    );

    std::vector<rawstd::Pipe> wake_pipes;
    wake_pipes.reserve(workers);
    for (unsigned int i = 0; i < workers; i++) {
        wake_pipes.emplace_back(rawstd::Pipe::Mode::NonBlocking);
    }

    rawstd_info(
        "OST registration: heartbeat=%u ms, info=%u ms, info refresh=%u ms\n",
        opts.heartbeat_interval, opts.info_interval, opts.info_refresh_delay
    );
    rawstd::Startup startup(workers, [] {
        int res = rawstd_notify_ready();
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    });
    rawstor::mdsserver::DbPool db_pool(db_workers, db_max_queue);
    rawstor::mdsserver::DbPool* db_pool_ptr =
        db_pool.active() ? &db_pool : nullptr;
    if (db_pool.active()) {
        rawstd_info(
            "DB worker pool: %u thread(s), max queue=%zu\n", db_workers,
            db_max_queue
        );
    }
    rawstor::mdsserver::Reconciler reconciler(store);
    store.set_disagreement_listener(
        [&reconciler](const rawstor::mdsserver::TopologyOST& ost) {
            reconciler.request(ost);
        }
    );
    rawstor::mdsserver::PlanEnder ender(store);
    std::vector<std::exception_ptr> errors(workers + 3);
    std::vector<std::thread> threads;
    threads.reserve(workers + 4);
    std::atomic<bool> stop{false};
    if (leader_db) {
        threads.emplace_back([&leader_db, &store, &db_pool, &reconciler, &ender,
                              &stop]() {
            constexpr int watchdog_timeout_ms = 1500;
            while (!stop.load(std::memory_order_acquire)) {
                for (int i = 0; i < 10 && !stop.load(std::memory_order_acquire);
                     ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(50));
                }
                if (stop.load(std::memory_order_acquire)) {
                    break;
                }
                if (!leader_db->alive(watchdog_timeout_ms, &stop)) {
                    if (stop.load(std::memory_order_acquire)) {
                        break;
                    }
                    rawstd_warning(
                        "Lost MDS leader advisory lock connection, demoting\n"
                    );
                    store.fence();
                    db_pool.cancel_pending();
                    reconciler.stop();
                    ender.stop();
                    kill(getpid(), SIGTERM);
                    break;
                }
            }
        });
    }
    threads.emplace_back([&errors, &startup, &reconciler, workers]() {
        try {
            reconciler.loop();
        } catch (...) {
            startup.fail();
            errors[workers + 1] = std::current_exception();
            kill(getpid(), SIGTERM);
        }
    });
    threads.emplace_back([&errors, &startup, &ender, workers]() {
        try {
            ender.loop();
        } catch (...) {
            startup.fail();
            errors[workers + 2] = std::current_exception();
            kill(getpid(), SIGTERM);
        }
    });
    if (do_reconstruct) {
        const std::chrono::milliseconds lease(
            uint64_t{opts.heartbeat_interval} * 3
        );
        threads.emplace_back([&errors, &startup, &store, &stop, &known, workers,
                              lease]() {
            try {
                reconstruct(store, known, lease, stop);
                store.set_reconstructing(false);
            } catch (...) {
                if (!stop) {
                    startup.fail();
                    errors[workers] = std::current_exception();
                    kill(getpid(), SIGTERM);
                }
            }
        });
    }
    for (unsigned int i = 0; i < workers; i++) {
        threads.emplace_back(
            [&errors, &store, &startup, i, queue_size, fd = listen_fd.get(),
             wake_fd = wake_pipes[i].read_fd(), db_pool_ptr]() {
                try {
                    rawstor::mdsserver::Server s(
                        queue_size, fd, store, wake_fd, db_pool_ptr
                    );
                    try {
                        s.loop([&startup] { startup.ready(); });
                    } catch (...) {
                        // Suppress readiness before ~Server drains any clients.
                        startup.fail();
                        throw;
                    }
                } catch (...) {
                    startup.fail();
                    errors[i] = std::current_exception();
                    // Wakes the sigwait() below: this is the only thread not
                    // blocking SIGTERM.
                    kill(getpid(), SIGTERM);
                }
            }
        );
    }

    while (true) {
        int sig;
        res = sigwait(&signals, &sig);
        if (res != 0) {
            rawstd_error("sigwait: %s\n", strerror(res));
            break;
        }
        // spiffe-helper signals SIGUSR1 after it renews the certificate.
        if (sig != SIGHUP && sig != SIGUSR1) {
            break;
        }
        rawstor_tls_request_reload();
    }

    stop = true;
    reconciler.stop();
    ender.stop();
    for (const rawstd::Pipe& pipe : wake_pipes) {
        char byte = 0;
        ssize_t n = write(pipe.write_fd(), &byte, 1);
        (void)n;
    }
    for (std::thread& t : threads) {
        t.join();
    }

    for (std::exception_ptr& error : errors) {
        if (error) {
            std::rethrow_exception(error);
        }
    }
}

void version() {
    std::cout << "Rawstor MDS server " << PACKAGE_VERSION << std::endl;
}

} // namespace

int main(int argc, char** argv) {
    const char* optstring = "b:d:hrvw:";
    struct option longopts[] = {
        {"advertise", required_argument, nullptr, opt_advertise},
        {"bind", required_argument, nullptr, 'b'},
        {"db", required_argument, nullptr, 'd'},
        {"domain-path", required_argument, nullptr, opt_domain_path},
        {"help", no_argument, nullptr, 'h'},
        {"id", required_argument, nullptr, opt_id},
        {"queue-size", required_argument, nullptr, 'q'},
        {"reconstruct", no_argument, nullptr, 'r'},
        {"system-manifest", required_argument, nullptr, opt_system_manifest},
        {"db-workers", required_argument, nullptr, opt_db_workers},
        {"db-max-queue", required_argument, nullptr, opt_db_max_queue},
        {"insecure", no_argument, nullptr, opt_insecure},
        {"version", no_argument, nullptr, 'v'},
        {"weight", required_argument, nullptr, opt_weight},
        {"workers", required_argument, nullptr, 'w'},
        {},
    };

    const char* queue_size_arg = nullptr;
    const char* bind_arg = nullptr;
    const char* db_arg = nullptr;
    const char* workers_arg = nullptr;
    const char* db_workers_arg = nullptr;
    const char* db_max_queue_arg = nullptr;
    const char* weight_arg = nullptr;
    std::string system_manifest;
    LocalWitness witness;
    bool do_reconstruct = false;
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

        case 'd':
            db_arg = optarg;
            break;

        case 'h':
            usage();
            return EXIT_SUCCESS;

        case 'q':
            queue_size_arg = optarg;
            break;

        case 'r':
            do_reconstruct = true;
            break;

        // An empty value is none, so that a systemd unit can pass an unset
        // variable as is.
        case opt_advertise:
            witness.location = optarg;
            break;

        case opt_domain_path:
            witness.domain = optarg;
            break;

        case opt_id:
            witness.id = optarg;
            break;

        case opt_weight:
            weight_arg = optarg;
            break;

        case opt_system_manifest:
            system_manifest = optarg;
            break;

        case opt_db_workers:
            db_workers_arg = optarg;
            break;

        case opt_db_max_queue:
            db_max_queue_arg = optarg;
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

        default:
            return EX_USAGE;
        }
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

    if (bind_arg == nullptr) {
        std::cerr << "bind argument required" << std::endl;
        return EX_USAGE;
    }
    if (db_arg == nullptr) {
        std::cerr << "db argument required" << std::endl;
        return EX_USAGE;
    }
    if (weight_arg != nullptr && *weight_arg != '\0') {
        std::istringstream iss(weight_arg);
        if (iss.peek() < '0' || iss.peek() > '9' || !(iss >> witness.weight) ||
            !iss.eof()) {
            std::cerr << "weight must be unsigned integer" << std::endl;
            return EX_USAGE;
        }
    }
    if (!witness.location.empty()) {
        if (witness.domain.empty()) {
            std::cerr << "--advertise needs --domain-path" << std::endl;
            return EX_USAGE;
        }
        try {
            std::string path[4];
            rawstor::split_domain(witness.domain, path);
        } catch (const std::system_error&) {
            std::cerr << "Invalid domain: " << witness.domain << std::endl;
            return EX_USAGE;
        }
    }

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

    rawstd_info("Rawstor MDS server %s\n", PACKAGE_VERSION);

    // validate() has logged why, without a password the string may hold; the
    // argument itself is not printed for the same reason.
    try {
        rawstor::mdsserver::db::Database::validate(db_arg);
    } catch (const std::system_error&) {
        std::cerr << "Invalid database connection string" << std::endl;
        rawstor_terminate();
        return EX_USAGE;
    }

    // Read before opening the database or the listening socket, so a
    // configuration error fails fast. from_env() throws only on invalid
    // configuration.
    rawstor::mdsserver::Opts opts;
    try {
        opts = rawstor::mdsserver::Opts::from_env();
    } catch (const std::exception& e) {
        std::cerr << "Invalid MDS configuration: " << e.what() << std::endl;
        rawstor_terminate();
        return EX_CONFIG;
    }

    unsigned int db_workers = is_postgres_uri(db_arg) ? 16 : 0;
    if (db_workers_arg != nullptr) {
        std::istringstream iss(db_workers_arg);
        if (iss.peek() < '0' || iss.peek() > '9' || !(iss >> db_workers) ||
            !iss.eof()) {
            std::cerr << "db-workers must be unsigned integer" << std::endl;
            rawstor_terminate();
            return EX_USAGE;
        }
    }

    size_t db_max_queue = rawstor::mdsserver::DbPool::default_max_queue;
    if (db_max_queue_arg != nullptr) {
        std::istringstream iss(db_max_queue_arg);
        if (iss.peek() < '0' || iss.peek() > '9' || !(iss >> db_max_queue) ||
            !iss.eof()) {
            std::cerr << "db-max-queue must be unsigned integer" << std::endl;
            rawstor_terminate();
            return EX_USAGE;
        }
    }

    int exit_code = EXIT_SUCCESS;
    try {
        mds(queue_size, workers, db_workers, db_max_queue, name, port, db_arg,
            do_reconstruct, witness, system_manifest, opts);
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
