#ifndef RAWSTOR_TESTS_OBJECT_ENV_HPP
#define RAWSTOR_TESTS_OBJECT_ENV_HPP

#include "tmp_dir.hpp"

#include <filesystem>
#include <mds/opts.hpp>
#include <mds/plan_ender.hpp>
#include <mds/store.hpp>
#include <mds/topology.hpp>

#include <rawstor/location.h>

#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace rawstor {
namespace tests {

// A heartbeat long enough that no OST a test registers expires in the test.
mdsserver::Opts test_mds_opts();

// Enters every entry of `topology` in `store` the way it would enter it
// itself: a witness-only entry as the MDS's own witness, any other one as
// an OST registering with `info` as its sample.
void enter_topology(
    mdsserver::ObjectStore& store, const mdsserver::Topology& topology,
    const RawstorLocationInfo& info
);

// A live rawstor-mds + rawstor-ost pair, each driven on its own
// background thread with its own RawIOQueue -- mirroring how the real
// binaries run them (mds/main.cpp's single Server::loop(), ost/src/
// main.cpp's per-worker one) -- so a test can exercise rawstor::Object's
// real MDS/OST wire path (mds_backend.cpp, ost_backend.cpp) end to end,
// the same way tests/test_mirror.cpp's tests::Server exercises the OST
// wire protocol for plain Chunks. The OST's one backend is a fresh
// TmpDir's file:// -- the only backend guaranteed available in a build/
// test environment. file:// has no native CoW: its Backend::create_version()
// makes a full-copy ("fake") snapshot (docs/mds.md, src/file_backend.cpp), so
// this environment exercises end to end the version create/remove flows over
// that copy-based path. Native CoW (zfs snapshots, lvm snapshot LVs) needs a
// live zfs pool or LVM volume group, out of reach in a portable test.
class ObjectEnv {
private:
    TmpDir _ost_dir;
    TmpDir _mds_dir;
    int _ost_listen_fd;
    int _ost_wake_write_fd;
    int _mds_listen_fd;
    int _mds_wake_write_fd;
    std::thread _ost_thread;
    std::thread _mds_thread;
    unsigned int _mds_port;
    mdsserver::Opts _mds_opts;

    // Serves the database of the MDS, entering `topology` into it first.
    void _start_mds(const mdsserver::Topology& topology);
    // Of the MDS thread, which owns it; set for as long as it serves.
    mdsserver::ObjectStore* _store = nullptr;
    std::unique_ptr<mdsserver::PlanEnder> _ender;
    std::thread _ender_thread;

public:
    // Binds both servers synchronously before returning (a background
    // thread's own bind()/listen() racing the first test call's connect()
    // would otherwise make this flaky) -- see the .cpp file's own doc
    // comment on how.
    ObjectEnv(
        unsigned int mds_port, unsigned int ost_port,
        const std::vector<mdsserver::TopologyOST>& extra_backends = {},
        // How long the MDS holds a chunk plan for its owner; 0 keeps the
        // default.
        unsigned int plan_lease = 0,
        // The heartbeat interval of the MDS; 0 keeps test_mds_opts()'s.
        unsigned int heartbeat_interval = 0
    );
    ObjectEnv(const ObjectEnv&) = delete;
    ObjectEnv(ObjectEnv&&) = delete;
    ~ObjectEnv();

    ObjectEnv& operator=(const ObjectEnv&) = delete;
    ObjectEnv& operator=(ObjectEnv&&) = delete;

    // "mds://127.0.0.1:<mds_port>" -- every test target in this
    // environment is built under this location.
    std::string location() const;
    // The SQLite database of the MDS.
    // The directory the OST keeps its copies in.
    std::filesystem::path ost_store() const { return _ost_dir.path(); }

    std::filesystem::path mds_database() const {
        return _mds_dir.path() / "mds.db";
    }
    void stop_mds();
    // A stopped rawstor-mds started again on its database.
    void start_mds();
    // The store of the MDS.
    mdsserver::ObjectStore& store() { return *_store; }
    // The location of the directory the OST keeps its copies in.
    std::string ost_location() const { return _ost_dir.uri(); }
    // Ends the plans dead runs have left, as rawstor-mds does; none does
    // until then.
    void start_plan_ender();
    // The OST stops answering: its connections drop and no new one is taken.
    void stop_ost();
};

} // namespace tests
} // namespace rawstor

#endif // RAWSTOR_TESTS_OBJECT_ENV_HPP
