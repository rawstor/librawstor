#include "object_env.hpp"
#include "ports.hpp"

#include <mds/server.hpp>

#include <ost/server.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/pipe.hpp>
#include <rawstd/uuid.h>

#include <exception>
#include <future>
#include <sstream>
#include <utility>

#include <unistd.h>

namespace {

// Runs `body` (which constructs a Server and calls its blocking loop())
// on its own thread, but only returns once the Server itself is
// constructed or construction throws -- so a construction failure (e.g.
// the MDS store failing to open) surfaces in the test's own thread
// instead of leaving it to connect to a server that never runs.
template <typename ConstructAndLoop>
std::thread spawn_server(ConstructAndLoop&& body) {
    auto ready = std::make_shared<std::promise<void>>();
    std::future<void> ready_future = ready->get_future();
    std::thread t([body = std::forward<ConstructAndLoop>(body),
                   ready]() mutable { body(ready); });
    ready_future.get();
    return t;
}

} // namespace

namespace rawstor {
namespace tests {

mdsserver::Opts test_mds_opts() {
    mdsserver::Opts opts;
    opts.heartbeat_interval = 24 * 60 * 60 * 1000;
    return opts;
}

void enter_topology(
    mdsserver::ObjectStore& store, const mdsserver::Topology& topology,
    const RawstorLocationInfo& info
) {
    for (const mdsserver::TopologyOST& ost : topology.osts()) {
        if (ost.witness_only()) {
            store.set_local_witness(ost);
            continue;
        }
        OstRegistration registration;
        registration.id = ost.id;
        registration.location = ost.location;
        registration.weight = ost.weight;
        for (const std::string& part : ost.path) {
            if (!part.empty()) {
                registration.domain +=
                    (registration.domain.empty() ? "" : "/") + part;
            }
        }
        registration.sampled = true;
        registration.info = info;
        store.register_ost(registration);
    }
}

ObjectEnv::ObjectEnv(
    unsigned int mds_port, unsigned int ost_port,
    const std::vector<mdsserver::TopologyOST>& extra_backends,
    unsigned int plan_lease, unsigned int heartbeat_interval
) :
    _ost_listen_fd(-1),
    _ost_wake_write_fd(-1),
    _mds_listen_fd(-1),
    _mds_wake_write_fd(-1),
    _mds_port(mds_port) {
    RawstdUUID ost_id;
    int res = rawstd_uuid_from_string(
        &ost_id, "018f4e2a-0000-7000-8000-000000000001"
    );
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }

    // bind_listen() happens here, on this (the test's) thread, for both
    // servers -- neither Server's own constructor binds anything itself.
    // The ports are logical ones, see ports.hpp.
    _ost_listen_fd =
        ostserver::Server::bind_listen("127.0.0.1", port(ost_port));
    std::ostringstream ost_addr_oss;
    ost_addr_oss << "127.0.0.1:" << port(ost_port);

    mdsserver::Topology topology;
    mdsserver::TopologyOST ost{};
    ost.id = ost_id;
    ost.location = "ost://" + ost_addr_oss.str();
    ost.weight = 100;
    ost.path[0] = "dc1";
    ost.path[1] = "row1";
    ost.path[2] = "rack1";
    ost.path[3] = "host1";
    topology.add(ost);
    for (const auto& backend : extra_backends) {
        topology.add(backend);
    }

    rawstd::Pipe ost_wake(rawstd::Pipe::Mode::NonBlocking);
    _ost_wake_write_fd = ost_wake.release_write();
    int ost_wake_read_fd = ost_wake.release_read();

    std::string ost_location = _ost_dir.uri();
    _ost_thread = spawn_server(
        [fd = _ost_listen_fd, ost_location,
         ost_wake_read_fd](std::shared_ptr<std::promise<void>> ready) {
            try {
                ostserver::Server s(
                    256, fd, ost_location.c_str(), ost_wake_read_fd
                );
                ready->set_value();
                s.loop();
            } catch (...) {
                std::exception_ptr e = std::current_exception();
                try {
                    ready->set_exception(e);
                } catch (const std::future_error&) {
                }
            }
        }
    );

    _mds_opts = test_mds_opts();
    if (plan_lease != 0) {
        _mds_opts.plan_lease = plan_lease;
    }
    if (heartbeat_interval != 0) {
        _mds_opts.heartbeat_interval = heartbeat_interval;
    }
    _start_mds(topology);
}

void ObjectEnv::_start_mds(const mdsserver::Topology& topology) {
    _mds_listen_fd =
        mdsserver::Server::bind_listen("127.0.0.1", port(_mds_port));

    rawstd::Pipe mds_wake(rawstd::Pipe::Mode::NonBlocking);
    _mds_wake_write_fd = mds_wake.release_write();
    int mds_wake_read_fd = mds_wake.release_read();

    std::string mds_db = "sqlite://" + (_mds_dir.path() / "mds.db").string();
    _mds_thread = spawn_server(
        [this, fd = _mds_listen_fd, mds_db, topology,
         mds_wake_read_fd](std::shared_ptr<std::promise<void>> ready) {
            try {
                mdsserver::ObjectStore store(mds_db, _mds_opts);
                enter_topology(store, topology, RawstorLocationInfo{123, 456});
                mdsserver::Server s(256, fd, store, mds_wake_read_fd);
                _store = &store;
                ready->set_value();
                s.loop();
            } catch (...) {
                std::exception_ptr e = std::current_exception();
                try {
                    ready->set_exception(e);
                } catch (const std::future_error&) {
                }
            }
        }
    );
}

void ObjectEnv::start_mds() {
    // The database already holds the topology.
    _start_mds({});
}

ObjectEnv::~ObjectEnv() {
    // Wake both loop()s -- see mdsserver::Server/ostserver::Server's own
    // constructor doc comments: wake_fd is only ever read from, so the
    // one write byte each expects is exactly the "stop" signal
    // main.cpp's own SIGINT/SIGTERM handlers send in production.
    stop_ost();
    stop_mds();
}

void ObjectEnv::stop_ost() {
    char byte = 0;
    if (_ost_wake_write_fd != -1) {
        ssize_t ignored = write(_ost_wake_write_fd, &byte, 1);
        (void)ignored;
    }
    if (_ost_thread.joinable()) {
        _ost_thread.join();
    }
    if (_ost_wake_write_fd != -1) {
        close(_ost_wake_write_fd);
        _ost_wake_write_fd = -1;
    }
    if (_ost_listen_fd != -1) {
        close(_ost_listen_fd);
        _ost_listen_fd = -1;
    }
}

void ObjectEnv::start_plan_ender() {
    _ender = std::make_unique<mdsserver::PlanEnder>(*_store);
    _ender_thread = std::thread([this]() { _ender->loop(); });
}

void ObjectEnv::stop_mds() {
    // Before the store it works on goes with the MDS's thread.
    if (_ender_thread.joinable()) {
        _ender->stop();
        _ender_thread.join();
    }
    char byte = 0;
    if (_mds_wake_write_fd != -1) {
        ssize_t ignored = write(_mds_wake_write_fd, &byte, 1);
        (void)ignored;
    }
    if (_mds_thread.joinable()) {
        _mds_thread.join();
    }
    if (_mds_wake_write_fd != -1) {
        close(_mds_wake_write_fd);
        _mds_wake_write_fd = -1;
    }
    if (_mds_listen_fd != -1) {
        close(_mds_listen_fd);
        _mds_listen_fd = -1;
    }
}

std::string ObjectEnv::location() const {
    std::ostringstream oss;
    oss << "mds://127.0.0.1:" << port(_mds_port);
    return oss.str();
}

} // namespace tests
} // namespace rawstor
