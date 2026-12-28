#ifndef RAWSTOR_TESTS_PORTS_HPP
#define RAWSTOR_TESTS_PORTS_HPP

#include <rawstd/gpp.hpp>

#include <netinet/in.h>
#include <sys/socket.h>

#include <unistd.h>

#include <cerrno>
#include <map>
#include <mutex>
#include <string>

// Test servers never listen on a fixed port, so concurrent test runs (other
// worktrees, CI) cannot collide. A test still names a server by a small
// number -- its logical port -- and port() turns it into a free port the
// kernel handed out for it on the first call, the same one every time after
// that. A server binds port(logical); loc() builds its address. This works
// in any order: an address built before its server starts already agrees.
// A number no server binds (an address nobody listens on) may be used as is.

namespace rawstor {
namespace tests {

inline unsigned int port(unsigned int logical) {
    static std::mutex mutex;
    static std::map<unsigned int, unsigned int> assigned;
    std::lock_guard<std::mutex> lock(mutex);
    auto it = assigned.find(logical);
    if (it != assigned.end()) {
        return it->second;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) {
        RAWSTD_THROW_ERRNO();
    }
    // The socket stays bound (not listening) until the process ends, with
    // SO_REUSEADDR so the server can still bind and listen on the port: the
    // kernel does not hand a port with a bound socket to another bind(0), so
    // no other run can take it in between.
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), len) == -1 ||
        getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) == -1) {
        int error = errno;
        close(fd);
        errno = error;
        RAWSTD_THROW_ERRNO();
    }
    unsigned int result = ntohs(addr.sin_port);
    assigned[logical] = result;
    return result;
}

// "<scheme>://127.0.0.1:<port>" of the server named by `logical`.
inline std::string loc(const char* scheme, unsigned int logical) {
    return std::string(scheme) +
           "://127.0.0.1:" + std::to_string(port(logical));
}

} // namespace tests
} // namespace rawstor

#endif
