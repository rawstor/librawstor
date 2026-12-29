#include <mds/server.hpp>

#include <mds/client.hpp>

#include "tls.hpp"

#include <rawstd/coro.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/logging.hpp>
#include <rawstd/socket.h>

#include <sys/eventfd.h>
#include <sys/socket.h>

#include <unistd.h>

#include <exception>
#include <string>
#include <system_error>
#include <vector>

#include <cerrno>
#include <cstring>

namespace {

int accept_trampoline(ssize_t result, void* data) {
    auto* stream = static_cast<rawstd::CallbackStream<int>*>(data);
    if (result < 0) {
        stream->complete(0, static_cast<int>(-result));
    } else {
        stream->complete(static_cast<int>(result), 0);
    }
    return 0;
}

int wake_read_trampoline(ssize_t result, void* data) {
    static_cast<rawstd::CallbackAwaitable<void>*>(data)->complete(result);
    return 0;
}

} // namespace

namespace rawstor {
namespace mdsserver {

Server::Server(
    unsigned int queue_size, int listen_fd, ObjectStore& store, int wake_fd,
    DbPool* db_pool
) :
    _queue(nullptr),
    _fd(listen_fd),
    _wake_fd(wake_fd),
    _stop(false),
    _store(store),
    _db_pool(db_pool),
    _db_done_efd(-1),
    _accept_event(nullptr) {
    int res = rawio_queue_create(queue_size, &_queue);
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
    if (_db_pool != nullptr && _db_pool->active()) {
        _db_done_efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (_db_done_efd < 0) {
            rawio_queue_delete(_queue);
            RAWSTD_THROW_ERRNO();
        }
    }
}

Server::~Server() {
    _stop = true;
    _clients.clear();
    for (int fd : _handshaking) {
        if (::shutdown(fd, SHUT_RDWR) == -1 && errno != ENOTCONN) {
            rawstd_warning("Failed to shut down client: %s\n", strerror(errno));
        }
    }

    if (_accept_event != nullptr) {
        int res = rawio_cancel(_queue, _accept_event);
        if (res < 0) {
            rawstd_warning("Failed to cancel event: %s\n", strerror(-res));
        }
    }

    if (_db_done_efd != -1) {
        std::lock_guard<std::mutex> lk(_db_done_mu);
        uint64_t one = 1;
        ssize_t n = ::write(_db_done_efd, &one, sizeof(one));
        (void)n;
    }

    while (_handshakes != 0 || _db_done_running ||
           _db_inflight.load(std::memory_order_acquire) != 0) {
        int res = rawio_wait(_queue);
        if (res < 0 && res != -EINTR) {
            rawstd_warning("Failed to drain clients: %s\n", strerror(-res));
            break;
        }
    }

    if (_db_done_efd != -1) {
        {
            std::lock_guard<std::mutex> lk(_db_done_mu);
        }
        ::close(_db_done_efd);
        _db_done_efd = -1;
    }
    rawio_queue_delete(_queue);
}

void Server::_post_db_done(std::coroutine_handle<> h) {
    std::lock_guard<std::mutex> lk(_db_done_mu);
    const bool notify = _db_done_coros.empty();
    _db_done_coros.push_back(h);
    if (notify) {
        uint64_t one = 1;
        ssize_t n = ::write(_db_done_efd, &one, sizeof(one));
        (void)n;
    }
}

rawstd::DetachedTask Server::_db_done_task() {
    _db_done_running = true;
    struct Guard {
        bool& flag;
        ~Guard() { flag = false; }
    } guard{_db_done_running};

    uint64_t val = 0;
    while (true) {
        rawstd::CallbackAwaitable<void> awaiter;
        int res = rawio_read(
            _queue, _db_done_efd, &val, sizeof(val), wake_read_trampoline,
            &awaiter
        );
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
        try {
            co_await awaiter;
        } catch (const std::system_error& e) {
            if (e.code().value() == ECANCELED) {
                co_return;
            }
            throw;
        }
        std::vector<std::coroutine_handle<>> ready;
        {
            std::lock_guard<std::mutex> lk(_db_done_mu);
            ready.swap(_db_done_coros);
        }
        for (auto h : ready) {
            _db_inflight.fetch_sub(1, std::memory_order_release);
            h.resume();
        }
        if (_stop && _db_inflight.load(std::memory_order_acquire) == 0) {
            co_return;
        }
    }
}

int Server::bind_listen(const std::string& addr, unsigned int port) {
    int fd = rawstd_socket_listen(addr.c_str(), port);
    if (fd < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-fd);
    }
    return fd;
}

rawstd::Task<void> Server::_add_client(int fd) {
    std::exception_ptr error;
    std::shared_ptr<Client> client;
    try {
        std::unique_ptr<rawtls::Transport> transport =
            co_await rawstor::tls::accept(
                *static_cast<rawio::Queue*>(_queue), fd
            );
        client = co_await Client::create(*this, fd, std::move(transport));
    } catch (...) {
        error = std::current_exception();
    }

    if (error) {
        ::close(fd);
        std::rethrow_exception(error);
    }

    rawstd_info("MDS client connected: fd=%d\n", fd);
    _clients.emplace(fd, std::move(client));
}

rawstd::DetachedTask Server::_admit(int fd) {
    ++_handshakes;
    _handshaking.insert(fd);
    try {
        co_await _add_client(fd);
    } catch (const rawstor::tls::HandshakeLimitError&) {
        // Counted and logged by tls::accept().
    } catch (const std::exception& e) {
        rawstd_error("%s\n", e.what());
    }
    _handshaking.erase(fd);
    --_handshakes;
}

rawstd::Task<void> Server::del_client(int fd) {
    auto it = _clients.find(fd);
    if (it != _clients.end()) {
        _clients.erase(it);
        rawstd_info("MDS client disconnected: fd=%d\n", fd);
    }
    co_return;
}

rawstd::DetachedTask Server::_accept_task() {
    // io_uring can end a multishot accept on its own (e.g. on a full
    // completion ring), which the stream reports as ENOBUFS: the
    // registration is then armed again rather than leaving the server
    // deaf to new connections.
    while (true) {
        rawstd::CallbackStream<int> stream;
        int res = rawio_accept_multishot(
            _queue, _fd, accept_trampoline, &stream, &_accept_event
        );
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }

        int error = 0;
        while (error == 0) {
            int fd;
            try {
                fd = co_await stream.next();
            } catch (const std::system_error& e) {
                error = e.code().value();
                // ECANCELED is ~Server()'s own rawio_cancel() -- an
                // ordinary, silent shutdown, not a failure worth logging.
                if (error == ENOBUFS) {
                    rawstd_warning("%s; re-arming accept\n", e.what());
                } else if (error != ECANCELED) {
                    rawstd_error("%s\n", e.what());
                }
                break;
            }

            _admit(fd);
            rawstd::DetachedTask::rethrow_if_pending();
        }

        if (error != ENOBUFS) {
            co_return;
        }
    }
}

rawstd::DetachedTask Server::_wake_task() {
    char buf[1];
    rawstd::CallbackAwaitable<void> awaiter;
    int res = rawio_read(
        _queue, _wake_fd, buf, sizeof(buf), wake_read_trampoline, &awaiter
    );
    if (res < 0) {
        RAWSTD_THROW_SYSTEM_ERROR(-res);
    }
    co_await awaiter;
    _stop = true;
}

void Server::loop(const std::function<void()>& ready) {
    _accept_task();
    if (_db_done_efd != -1) {
        _db_done_task();
    }
    if (_wake_fd != -1) {
        _wake_task();
    }
    rawstd::DetachedTask::rethrow_if_pending();
    if (ready) {
        ready();
    }

    while (!_stop) {
        int res = rawio_wait(_queue);
        if (res == -EINTR) {
            break;
        }

        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    }
}

} // namespace mdsserver
} // namespace rawstor
