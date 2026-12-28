#ifndef RAWSTOR_OSTSERVER_SERVER_HPP
#define RAWSTOR_OSTSERVER_SERVER_HPP

#include "config.h"

#include <ost/freeze_gate.hpp>

#include <rawstd/coro.hpp>
#include <rawstd/uri.hpp>

#include <rawstor/rawio.h>

#include <functional>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef RAWSTOR_WITH_RDMA
namespace rawrdma {
class Server;
}
#endif

namespace rawstor {

class MetaCache;
class Slot;

namespace ostserver {

class Client;

class Server final {
private:
    friend class Client;

    // The write barrier of this process's chunk members; shared by every
    // worker's Server (see the constructor).
    std::shared_ptr<FreezeGate> _gate;

    // The records of the store, shared by every worker's Server and given
    // to every Slot they create, or null for none (see MetaCache).
    std::shared_ptr<MetaCache> _meta_cache;

    // Called once a member of the store was created or removed, or a
    // version of one; empty for none.
    std::function<void()> _members_changed;

    unsigned int _live_clients = 0;
    unsigned int _departures = 0;
    rawstd::DetachedTask _abandon_slot(std::shared_ptr<Slot> slot);

    // The connections still in their TLS handshake: not clients yet, but
    // waiting on the queue, so ~Server() ends them and waits for them.
    unsigned int _handshakes = 0;
    std::set<int> _handshaking;

    RawIOQueue* _queue;
    int _fd;
    int _wake_fd;
    bool _stop;
    std::vector<rawstd::URI> _locations;
    RawIOEvent* _accept_event;
    std::unordered_map<int, std::shared_ptr<Client>> _clients;

#ifdef RAWSTOR_WITH_RDMA
    static constexpr size_t max_rdma_sessions = 64;
    // A closing session still owns its buffers until admitted I/O settles.
    std::vector<std::weak_ptr<rawrdma::Server>> _rdma_sessions;
#endif

    // Drives the accept_multishot registration for this Server's whole
    // lifetime: co_awaits a CallbackStream<int>'s next() in a loop,
    // handing each accepted fd to _add_client(). Ends (and frees its own
    // coroutine frame, being a DetachedTask) once the stream throws --
    // either ~Server()'s rawio_cancel(), or a genuine error on the
    // listening socket.
    rawstd::DetachedTask _accept_task();
    rawstd::Task<void> _add_client(int fd);
    // Runs _add_client() on its own, so that a peer slow to finish its
    // handshake holds up no one else; logs a failure.
    rawstd::DetachedTask _admit(int fd);

    // Only launched when `_wake_fd` holds a real fd (see the constructor):
    // a single-shot read of one byte from it, which a caller elsewhere (a
    // signal handler, typically) writes to as a cross-thread "stop"
    // request -- reading it, rather than merely polling for readability,
    // both observes and drains it in one op, so it can never re-fire
    // loop()'s dispatch in a tight spin. Sets _stop and returns once it
    // does; loop() checks _stop after every rawio_wait().
    rawstd::DetachedTask _wake_task();

public:
    // `listen_fd` must already be bound+listening (see bind_listen()) --
    // this Server never owns or closes it, whether it's this one Server's
    // alone or shared by several worker threads' worth of Server, each
    // registering its own accept_multishot on it via its own RawIOQueue;
    // the caller must keep it open for as long as any Server built from it
    // is alive. `wake_fd`, if not -1, is likewise only ever read from --
    // never closed -- and treated as a stop request the moment it becomes
    // readable (see _wake_task()); the caller must keep it open for at
    // least as long as this Server runs. `gate` is the write barrier the
    // FREEZE/THAW requests operate on: Servers that serve the same storage
    // from several threads must share one, a lone Server creates its own.
    // `meta_cache` lets the Slots of this Server answer a record from
    // memory: Servers that serve the same storage must share one, and only
    // a process that is the sole writer of that storage may pass one --
    // see MetaCache. Null reads the storage every time. `members_changed`,
    // if any, is called from this Server's thread after every request that
    // creates or removes a member or a version (a Registrar's, to sample the
    // store again).
    Server(
        unsigned int queue_size, int listen_fd, const char* location,
        int wake_fd = -1, std::shared_ptr<FreezeGate> gate = nullptr,
        std::shared_ptr<MetaCache> meta_cache = nullptr,
        std::function<void()> members_changed = {}
    );
    Server(const Server&) = delete;
    Server(Server&&) = delete;
    ~Server();

    // Creates, binds and listens a socket on addr:port (SO_REUSEADDR, then
    // listen(SOMAXCONN)) without wrapping it in a Server. Meant to be
    // called once by a caller that will hand the resulting fd to one or
    // more Server instances (see the constructor above); the caller owns
    // the returned fd and must close() it itself once every such Server
    // has been destroyed.
    static int bind_listen(const std::string& addr, unsigned int port);

    Server& operator=(const Server&) = delete;
    Server& operator=(Server&&) = delete;

    inline const std::vector<rawstd::URI>& locations() const noexcept {
        return _locations;
    }

    // Every Slot this Server creates is created with it.
    inline const std::shared_ptr<MetaCache>& meta_cache() const noexcept {
        return _meta_cache;
    }

    inline void members_changed() const {
        if (_members_changed) {
            _members_changed();
        }
    }

    // Drops `fd`'s Client from this Server (if it still has one) and, if
    // that was the last reference to it (see the .cpp for why that check
    // matters), asynchronously closes it via Client::close(). Callers
    // that can't be coroutines themselves (most of today's -- a plain
    // callback, or a catch block, where co_await isn't allowed) launch
    // this via a small local DetachedTask wrapper instead of co_awaiting
    // it directly; see ost/src/client.cpp's own del_client()-launching
    // helper for that shape.
    rawstd::Task<void> del_client(int fd);

    // Arms the accept_multishot registration (and, if this Server was
    // given a wake_fd, the wake read), then pumps `_queue` until a byte
    // arrives on wake_fd, an interrupting signal is observed directly
    // (best-effort fallback for a Server without a wake_fd), or a genuine
    // error occurs.
    void loop(const std::function<void()>& ready = {});
};

} // namespace ostserver
} // namespace rawstor

#endif // RAWSTOR_OSTSERVER_SERVER_HPP
