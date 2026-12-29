#ifndef RAWSTOR_MDS_SERVER_HPP
#define RAWSTOR_MDS_SERVER_HPP

#include "db_pool.hpp"
#include "store.hpp"

#include <rawstd/coro.hpp>

#include <rawstor/rawio.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <coroutine>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <vector>

namespace rawstor {
namespace mdsserver {

class Client;

class Server final {
private:
    RawIOQueue* _queue;
    int _fd;
    int _wake_fd;
    bool _stop;
    ObjectStore& _store;
    DbPool* _db_pool;
    int _db_done_efd;
    RawIOEvent* _accept_event;
    std::unordered_map<int, std::shared_ptr<Client>> _clients;

    std::mutex _db_done_mu;
    std::vector<std::coroutine_handle<>> _db_done_coros;
    std::atomic<unsigned int> _db_inflight{0};
    bool _db_done_running = false;

    rawstd::DetachedTask _accept_task();
    rawstd::Task<void> _add_client(int fd);
    rawstd::DetachedTask _admit(int fd);

    unsigned int _handshakes = 0;
    std::set<int> _handshaking;

    rawstd::DetachedTask _wake_task();
    rawstd::DetachedTask _db_done_task();
    void _post_db_done(std::coroutine_handle<> h);

public:
    Server(
        unsigned int queue_size, int listen_fd, ObjectStore& store,
        int wake_fd = -1, DbPool* db_pool = nullptr
    );
    Server(const Server&) = delete;
    Server(Server&&) = delete;
    ~Server();

    static int bind_listen(const std::string& addr, unsigned int port);

    Server& operator=(const Server&) = delete;
    Server& operator=(Server&&) = delete;

    ObjectStore& store() noexcept { return _store; }

    // Offloads a blocking ObjectStore lambda onto the DB worker pool (when
    // configured) and resumes the awaiting coroutine on this Server's io_uring
    // thread. Runs inline when no DbPool is attached (SQLite / unit tests).
    // Throws EAGAIN when the normal queue reaches its backpressure bound.
    template <typename Fn>
    auto run_db(Fn&& fn, bool high_priority = false) {
        struct Awaitable {
            Server& server;
            Fn func;
            bool high_priority;
            std::exception_ptr err;

            bool await_ready() noexcept {
                return server._db_pool == nullptr || !server._db_pool->active();
            }

            void run_with_retry() {
                constexpr int max_retries = 3;
                for (int attempt = 0;; ++attempt) {
                    ObjectStore::clear_retryable_db_error();
                    try {
                        func();
                        return;
                    } catch (const std::system_error& e) {
                        if (e.code().value() != EAGAIN ||
                            attempt >= max_retries ||
                            !ObjectStore::consume_retryable_db_error()) {
                            throw;
                        }
                        std::this_thread::sleep_for(
                            std::chrono::milliseconds(5 * (attempt + 1))
                        );
                    }
                }
            }

            bool await_suspend(std::coroutine_handle<> h) {
                if (server._stop) {
                    err = std::make_exception_ptr(
                        std::system_error(ECANCELED, std::generic_category())
                    );
                    return false;
                }
                server._db_inflight.fetch_add(1, std::memory_order_relaxed);
                bool submitted = server._db_pool->try_submit(
                    [this, h]() {
                        if (server._db_pool->cancelled()) {
                            err = std::make_exception_ptr(
                                std::system_error(
                                    EAGAIN, std::generic_category()
                                )
                            );
                        } else {
                            try {
                                run_with_retry();
                            } catch (...) {
                                err = std::current_exception();
                            }
                        }
                        server._post_db_done(h);
                    },
                    high_priority
                );
                if (!submitted) {
                    server._db_inflight.fetch_sub(1, std::memory_order_relaxed);
                    err = std::make_exception_ptr(
                        std::system_error(EAGAIN, std::generic_category())
                    );
                    return false;
                }
                return true;
            }

            void await_resume() {
                if (server._db_pool == nullptr || !server._db_pool->active()) {
                    run_with_retry();
                    return;
                }
                if (err) {
                    std::rethrow_exception(err);
                }
            }
        };
        return Awaitable{*this, std::forward<Fn>(fn), high_priority, nullptr};
    }

    template <typename Fn>
    auto run_db_high(Fn&& fn) {
        return run_db(std::forward<Fn>(fn), true);
    }

    rawstd::Task<void> del_client(int fd);
    void loop(const std::function<void()>& ready = {});
};

} // namespace mdsserver
} // namespace rawstor

#endif // RAWSTOR_MDS_SERVER_HPP
