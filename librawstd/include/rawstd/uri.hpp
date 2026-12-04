#ifndef RAWSTD_URI_HPP
#define RAWSTD_URI_HPP

#include <string>
#include <string_view>
#include <vector>

namespace rawstd {

bool parse_bind_address(
    std::string_view address, unsigned int default_port, std::string* hostname,
    unsigned int* port
);

class URIPath {
private:
    std::string _path;
    std::string _dirname;
    std::string _filename;

public:
    URIPath() {}
    explicit URIPath(const std::string& path);
    URIPath(const URIPath& other);
    URIPath(URIPath&& other) noexcept;
    URIPath& operator=(const URIPath& other);
    URIPath& operator=(URIPath&& other) noexcept;

    inline const std::string& str() const noexcept { return _path; }

    inline const std::string& dirname() const noexcept { return _dirname; }

    inline const std::string& filename() const noexcept { return _filename; }
};

class URI {
private:
    // The URI as written, with its password: what a child is built from.
    std::string _source;
    // The URI as it is printed: the same without the password.
    std::string _uri;
    std::string _scheme;
    std::string _userinfo;
    std::string _username;
    std::string _password;
    std::string _authority;
    std::string _host;
    std::string _hostname;
    unsigned int _port;
    URIPath _path;

public:
    static std::vector<rawstd::URI> uriv(const char* uris);
    static std::string uris(const std::vector<rawstd::URI>& uriv);

    explicit URI(const std::string& uri);
    URI(const URI& parent, const std::string& child);
    URI(const URI& other);
    URI(URI&& other) noexcept;
    URI& operator=(const URI& other);
    URI& operator=(URI&& other) noexcept;

    URI parent() const;

    bool operator<(const URI& other) const noexcept {
        return _uri < other._uri;
    }

    // The URI without its password (`user:password@host` is `user@host`), so
    // that printing, logging or listing it never discloses one. password()
    // still reads it, for whoever really needs it.
    inline const std::string& str() const noexcept { return _uri; }

    // The URI as two of them are told to be the same place: str(), without a
    // trailing '/' of the path (`ost://host:7777/` is `ost://host:7777`,
    // `file:///tmp/dir/` is `file:///tmp/dir`). Not for printing; for
    // comparing.
    std::string canonical() const;

    inline const std::string& scheme() const noexcept { return _scheme; }

    inline const std::string& userinfo() const noexcept { return _userinfo; }

    inline const std::string& username() const noexcept { return _username; }

    inline const std::string& password() const noexcept { return _password; }

    inline const std::string& authority() const noexcept { return _authority; }

    inline const std::string& host() const noexcept { return _host; }

    inline const std::string& hostname() const noexcept { return _hostname; }

    inline unsigned int port() const noexcept { return _port; }

    inline const URIPath& path() const noexcept { return _path; }
};

} // namespace rawstd

#endif // RAWSTD_URI_HPP
