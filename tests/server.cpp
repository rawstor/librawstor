#include "server.hpp"
#include "ports.hpp"

#include <rawio/awaitable.hpp>

#include <rawstd/gpp.hpp>
#include <rawstd/iovec.h>
#include <rawstd/logging.hpp>

#include <arpa/inet.h>

#include <sys/socket.h>

#include <unistd.h>

#include <algorithm>
#include <exception>
#include <iterator>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <vector>

#include <cassert>
#include <cstdio>
#include <ctime>

namespace rawstor {
namespace tests {

enum CommandType {
    CT_ACCEPT,
    CT_CLOSE,
    CT_WAIT_CLOSE,
    CT_FORGET,
    CT_READ,
    CT_STOP,
    CT_WRITE,
    CT_WRITEV,
};

class Command {
public:
    rawstd::TraceEvent trace_event;
    std::string name;

    explicit Command(const char* name) :
        trace_event(RAWSTD_TRACE_EVENT('!', "%s\n", name)),
        name(name) {}
    virtual ~Command() = default;
    Command(const Command&) = delete;
    Command(Command&&) = delete;

    Command& operator=(const Command&) = delete;
    Command& operator=(Command&&) = delete;

    virtual CommandType type() const noexcept = 0;
};

class CommandAccept final : public Command {
public:
    CommandAccept(const char* name) : Command(name) {}

    CommandType type() const noexcept override { return CT_ACCEPT; }
};

class CommandClose final : public Command {
public:
    CommandClose(const char* name) : Command(name) {}

    CommandType type() const noexcept override { return CT_CLOSE; }
};

class CommandWaitClose final : public Command {
public:
    explicit CommandWaitClose(const char* name) : Command(name) {}
    CommandType type() const noexcept override { return CT_WAIT_CLOSE; }
};

class CommandForget final : public Command {
public:
    CommandForget(const char* name) : Command(name) {}

    CommandType type() const noexcept override { return CT_FORGET; }
};

class CommandRead final : public Command {
private:
    std::vector<char> _buf;
    std::function<void(const void*)> _cb;

public:
    CommandRead(
        const char* name, size_t size, std::function<void(const void*)>&& cb
    ) :
        Command(name),
        _buf(size),
        _cb(std::move(cb)) {}

    CommandType type() const noexcept override { return CT_READ; }
    void* buf() noexcept { return _buf.data(); }
    size_t size() const noexcept { return _buf.size(); }
    void cb() const { _cb(_buf.data()); }
};

class CommandStop final : public Command {
public:
    CommandStop() : Command("") {}
    CommandType type() const noexcept override { return CT_STOP; }
};

class CommandWrite final : public Command {
private:
    std::vector<char> _buf;

public:
    CommandWrite(const char* name, const void* buf, size_t size) :
        Command(name),
        _buf(
            static_cast<const char*>(buf), static_cast<const char*>(buf) + size
        ) {}

    CommandType type() const noexcept override { return CT_WRITE; }
    const void* buf() noexcept { return _buf.data(); }
    size_t size() const noexcept { return _buf.size(); }
};

class CommandWriteV final : public Command {
private:
    std::vector<std::vector<char>> _data;
    std::vector<iovec> _iov;

public:
    CommandWriteV(const char* name, const iovec* iov, unsigned int niov) :
        Command(name) {
        _data.reserve(niov);
        _iov.reserve(niov);
        for (unsigned int i = 0; i < niov; ++i) {
            _data.emplace_back(
                static_cast<const char*>(iov[i].iov_base),
                static_cast<const char*>(iov[i].iov_base) + iov[i].iov_len
            );
            _iov.push_back({
                .iov_base = _data[i].data(),
                .iov_len = _data[i].size(),
            });
        }
    }

    CommandType type() const noexcept override { return CT_WRITEV; }
    const iovec* iov() const noexcept { return _iov.data(); }
    unsigned int niov() const noexcept { return _iov.size(); }
};

Server::Server(int port, unsigned int depth) :
    _fd(-1),
    _in(-1),
    _out(-1),
    _client_fd(-1),
    _depth(depth),
    _thread(nullptr) {
    _fd = socket(AF_INET, SOCK_STREAM, 0);
    if (_fd == -1) {
        RAWSTD_THROW_ERRNO();
    }

    sockaddr_in addr = {};
    addr.sin_family = AF_INET;
    addr.sin_port =
        htons(rawstor::tests::port(static_cast<unsigned int>(port)));
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    try {
        int fds[2];
        if (pipe(fds) == -1) {
            RAWSTD_THROW_ERRNO();
        };
        _out = fds[0];
        _in = fds[1];

        int value = 1;
        if (setsockopt(_fd, SOL_SOCKET, SO_REUSEADDR, &value, sizeof(value)) ==
            -1) {
            RAWSTD_THROW_ERRNO();
        }

        if (bind(_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == -1) {
            RAWSTD_THROW_ERRNO();
        }

        if (listen(_fd, 1)) {
            RAWSTD_THROW_ERRNO();
        }
        _thread = std::make_unique<std::thread>(Server::_main, this);
    } catch (...) {
        ::close(_fd);

        if (_in != -1) {
            ::close(_in);
        }

        if (_out != -1) {
            ::close(_out);
        }

        throw;
    }
}

Server::~Server() {
    if (_thread != nullptr) {
        _stop();
        _thread->join();
    }

    if (_client_fd != -1) {
        ::close(_client_fd);
    }

    if (_in != -1) {
        ::close(_in);
    }

    if (_out != -1) {
        ::close(_out);
    }

    if (_fd != -1) {
        ::close(_fd);
    }
}

void Server::_main(Server* server) noexcept {
    try {
        server->_loop();
    } catch (const std::exception& e) {
        rawstd_error("Unexpected error: %s\n", e.what());
    } catch (...) {
        rawstd_error("Unexpected error\n");
    }
}

void Server::_notify() {
    int value = 1;
    int res = ::write(_in, &value, sizeof(value));
    if (res == -1) {
        RAWSTD_THROW_ERRNO();
    }
    if (res != sizeof(value)) {
        throw std::runtime_error("Partial write");
    }
}

void Server::_loop() {
    std::unique_ptr<rawio::Queue> queue = rawio::Queue::create(_depth);

    rawstd::Task<void> t = _run(*queue);
    while (!t.done()) {
        queue->wait();
    }
    t.get();
}

rawstd::Task<void> Server::_run(rawio::Queue& queue) {
    while (true) {
        std::shared_ptr<Command> command;
        {
            std::unique_lock lock(_mutex);
            if (!_commands.empty()) {
                command = _commands.front();
                _commands.pop_front();
            }
        }

        if (command == nullptr) {
            unsigned int value;
            size_t result = co_await queue.read(_out, &value, sizeof(value));
            if (result == 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EPIPE);
            }
            if (result != sizeof(value)) {
                throw std::runtime_error("Partial read");
            }
            continue;
        }

        switch (command->type()) {
        case CT_ACCEPT:
            co_await _do_accept(queue, command);
            break;
        case CT_CLOSE:
            _do_close(queue, command);
            break;
        case CT_WAIT_CLOSE: {
            char byte;
            if (co_await queue.read(_client_fd, &byte, 1) != 0) {
                throw std::runtime_error("Unexpected data before peer close");
            }
            break;
        }
        case CT_FORGET:
            _do_forget(queue, command);
            break;
        case CT_READ:
            co_await _do_read(queue, command);
            break;
        case CT_STOP:
            co_return;
        case CT_WRITE:
            co_await _do_write(queue, command);
            break;
        case CT_WRITEV:
            co_await _do_writev(queue, command);
            break;
        }
    }
}

rawstd::Task<void>
Server::_do_accept(rawio::Queue& queue, std::shared_ptr<Command> command) {
    auto command_accept = std::dynamic_pointer_cast<CommandAccept>(command);

    int result = co_await queue.accept(_fd, nullptr, nullptr);

    RAWSTD_TRACE_EVENT_MESSAGE(
        command_accept->trace_event, "accepted on fd: %d\n", result
    );
    assert(_client_fd == -1);
    _client_fd = result;
}

void Server::_do_close(rawio::Queue&, std::shared_ptr<Command> command) {
    int res = ::close(_client_fd);
    if (res == -1) {
        RAWSTD_THROW_ERRNO();
    }
    RAWSTD_TRACE_EVENT_MESSAGE(
        command->trace_event, "closed: %d\n", _client_fd
    );
    _client_fd = -1;
}

void Server::_do_forget(rawio::Queue&, std::shared_ptr<Command> command) {
    RAWSTD_TRACE_EVENT_MESSAGE(
        command->trace_event, "forgotten: %d\n", _client_fd
    );
    _client_fd = -1;
}

rawstd::Task<void>
Server::_do_read(rawio::Queue& queue, std::shared_ptr<Command> command) {
    assert(_client_fd != -1);

    auto command_read = std::dynamic_pointer_cast<CommandRead>(command);
    // A request may reach the stream in several pieces, a header and then
    // its payload.
    size_t result = 0;
    while (result < command_read->size()) {
        size_t n = co_await queue.read(
            _client_fd, static_cast<char*>(command_read->buf()) + result,
            command_read->size() - result
        );
        if (n == 0) {
            if (result == 0) {
                RAWSTD_THROW_SYSTEM_ERROR(EPIPE);
            }
            throw std::runtime_error(
                "Partial read: " + command_read->name + ": " +
                std::to_string(result) + " of " +
                std::to_string(command_read->size())
            );
        }
        result += n;
    }

    RAWSTD_TRACE_EVENT_MESSAGE(
        command_read->trace_event, "read(): result = %zu, error = 0\n", result
    );
    command_read->cb();
}

rawstd::Task<void>
Server::_do_write(rawio::Queue& queue, std::shared_ptr<Command> command) {
    assert(_client_fd != -1);

    auto command_write = std::dynamic_pointer_cast<CommandWrite>(command);
    size_t result = co_await queue.write(
        _client_fd, command_write->buf(), command_write->size()
    );

    RAWSTD_TRACE_EVENT_MESSAGE(
        command_write->trace_event, "write(): result = %zu, error = 0\n", result
    );
    if (result != command_write->size()) {
        throw std::runtime_error("Partial write");
    }
}

rawstd::Task<void>
Server::_do_writev(rawio::Queue& queue, std::shared_ptr<Command> command) {
    assert(_client_fd != -1);

    auto command_writev = std::dynamic_pointer_cast<CommandWriteV>(command);
    size_t result = co_await queue.writev(
        _client_fd, command_writev->iov(), command_writev->niov()
    );

    RAWSTD_TRACE_EVENT_MESSAGE(
        command_writev->trace_event, "result = %zu, error = 0\n", result
    );
    if (result !=
        rawstd_iovec_size(command_writev->iov(), command_writev->niov())) {
        throw std::runtime_error("Partial write");
    }
}

void Server::_stop() {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandStop>());
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::accept(const char* name) {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandAccept>(name));
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::close(const char* name) {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandClose>(name));
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::wait_close(const char* name) {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandWaitClose>(name));
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::forget(const char* name) {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandForget>(name));
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::read(
    const char* name, size_t size, std::function<void(const void* buf)>&& cb
) {
    std::unique_lock lock(_mutex);
    _commands.push_back(
        std::make_shared<CommandRead>(name, size, std::move(cb))
    );
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::write(const char* name, const void* buf, size_t size) {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandWrite>(name, buf, size));
    if (_commands.size() == 1) {
        _notify();
    }
}

void Server::writev(const char* name, const iovec* iov, unsigned int niov) {
    std::unique_lock lock(_mutex);
    _commands.push_back(std::make_shared<CommandWriteV>(name, iov, niov));
    if (_commands.size() == 1) {
        _notify();
    }
}

} // namespace tests
} // namespace rawstor
