#ifndef RAWSTOR_TESTS_OST_SERVER_HPP
#define RAWSTOR_TESTS_OST_SERVER_HPP

#include "ports.hpp"
#include "tmp_dir.hpp"
#include <arpa/inet.h>
#include <future>
#include <ost/server.hpp>
#include <rawstd/gpp.hpp>
#include <rawstd/pipe.hpp>
#include <sstream>
#include <thread>
#include <unistd.h>

namespace rawstor {
namespace tests {

// A real rawstor-ost on its own thread, serving a file:// directory.
class OstServer {
private:
    rawstor::tests::TmpDir _dir;
    int _listen_fd;
    int _wake_write_fd;
    std::thread _thread;
    unsigned int _port;

public:
    explicit OstServer(unsigned int port) :
        _listen_fd(
            rawstor::ostserver::Server::bind_listen(
                "127.0.0.1", rawstor::tests::port(port)
            )
        ),
        _wake_write_fd(-1),
        _port(rawstor::tests::port(port)) {
        rawstd::Pipe wake(rawstd::Pipe::Mode::NonBlocking);
        _wake_write_fd = wake.release_write();
        int wake_read_fd = wake.release_read();

        auto ready = std::make_shared<std::promise<void>>();
        std::future<void> ready_future = ready->get_future();
        std::string location = _dir.uri();
        _thread =
            std::thread([fd = _listen_fd, location, wake_read_fd, ready]() {
                try {
                    rawstor::ostserver::Server s(
                        64, fd, location.c_str(), wake_read_fd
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
            });
        ready_future.get();
    }

    OstServer(const OstServer&) = delete;
    OstServer& operator=(const OstServer&) = delete;

    ~OstServer() {
        char byte = 0;
        ssize_t ignored = write(_wake_write_fd, &byte, 1);
        (void)ignored;
        _thread.join();
        close(_wake_write_fd);
        close(_listen_fd);
    }

    std::string store() const { return _dir.uri(); }

    std::string location() const {
        std::ostringstream oss;
        oss << "ost://127.0.0.1:" << _port;
        return oss.str();
    }

    // A TCP connection to the server, not yet speaking anything.
    int connect_raw() const {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = htons(static_cast<uint16_t>(_port));
        inet_pton(AF_INET, "127.0.0.1", &sin.sin_addr);
        if (connect(fd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) != 0) {
            close(fd);
            RAWSTD_THROW_ERRNO();
        }
        return fd;
    }
};

} // namespace tests
} // namespace rawstor

#endif
