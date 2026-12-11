#include "rawstd/uri.hpp"

#include <arpa/inet.h>

#include <charconv>
#include <sstream>
#include <string>
#include <utility>

#include <cstring>

namespace {

// Where the authority of `uri` ends (RFC 3986, 3.2): at the first '/', '?' or
// '#' after the scheme, or at its end.
size_t authority_end(const std::string& uri) {
    const size_t scheme_delim = uri.find("://");
    const size_t start = scheme_delim == uri.npos ? 0 : scheme_delim + 3;
    const size_t end = uri.find_first_of("/?#", start);
    return end == uri.npos ? uri.size() : end;
}

// Where the path of `uri` ends (RFC 3986, 3.3): at the first '?' or '#' after
// its authority, or at its end. What follows is its query and fragment.
size_t path_end(const std::string& uri) {
    const size_t end = uri.find_first_of("?#", authority_end(uri));
    return end == uri.npos ? uri.size() : end;
}

// `child` joined to the path of `parent`. What `parent` has after its path
// stays: its query, unless the child has one, and its fragment, unless the
// child has one.
std::string join(const std::string& parent, const std::string& child) {
    const size_t end = path_end(parent);
    const std::string base = parent.substr(0, end);
    const std::string tail = parent.substr(end);
    const size_t tail_hash = tail.find('#');
    const std::string parent_query = tail.substr(0, tail_hash);
    const std::string parent_fragment =
        tail_hash == tail.npos ? "" : tail.substr(tail_hash);

    const size_t cut = child.find_first_of("?#");
    const std::string child_path = child.substr(0, cut);
    const std::string child_tail = cut == child.npos ? "" : child.substr(cut);

    std::string ret = base.empty() || base.back() == '/'
                          ? base + child_path
                          : base + '/' + child_path;
    if (child_tail.empty()) {
        return ret + parent_query + parent_fragment;
    }
    if (child_tail.front() == '#') {
        return ret + parent_query + child_tail;
    }
    return ret + child_tail +
           (child_tail.find('#') == child_tail.npos ? parent_fragment : "");
}

// `uri` with the password of its user information left out, which `username`
// and `password` are the parse of.
std::string without_password(
    const std::string& uri, const std::string& username,
    const std::string& password
) {
    if (password.empty()) {
        return uri;
    }
    size_t start = uri.find("://");
    start = start == uri.npos ? 0 : start + 3;
    const std::string userinfo = username + ":" + password + "@";
    if (uri.compare(start, userinfo.size(), userinfo) != 0) {
        return uri;
    }
    return uri.substr(0, start) + (username.empty() ? "" : username + "@") +
           uri.substr(start + userinfo.size());
}

bool parse_host(
    std::string_view host, unsigned int default_port, std::string* hostname,
    unsigned int* port
) {
    size_t port_delim = host.find(':');
    std::string_view name = host.substr(0, port_delim);
    if (host.starts_with('[')) {
        const size_t end = host.find(']');
        if (end == host.npos || end == 1) {
            return false;
        }
        name = host.substr(1, end - 1);
        const std::string address(name.substr(0, name.find('%')));
        in6_addr ip{};
        if (inet_pton(AF_INET6, address.c_str(), &ip) != 1) {
            return false;
        }
        port_delim = end + 1;
        if (port_delim == host.size()) {
            port_delim = host.npos;
        } else if (host[port_delim] != ':') {
            return false;
        }
    }

    *hostname = name;
    *port = default_port;
    if (port_delim == host.npos) {
        return true;
    }

    const std::string_view service = host.substr(port_delim + 1);
    const char* end = service.data() + service.size();
    const auto [ptr, error] = std::from_chars(service.data(), end, *port);
    if (error != std::errc{} || ptr != end || *port > 65535) {
        *port = 0;
        return false;
    }
    return true;
}

void parse_uri(
    const std::string& uri, std::string* scheme, std::string* username,
    std::string* password, std::string* hostname, unsigned int* port,
    std::string* path, std::string* query, std::string* fragment
) {
    size_t scheme_delim = uri.find("://");
    if (scheme_delim != uri.npos) {
        *scheme = uri.substr(0, scheme_delim);
        scheme_delim += 3;
    } else {
        *scheme = "";
        scheme_delim = 0;
    }

    // The authority (userinfo@host:port) ends where authority_end() says --
    // bounding the userinfo search to before it keeps an '@' appearing in
    // the path or the query (both can legitimately contain one) from being
    // mistaken for userinfo syntax.
    const size_t authority_stop = authority_end(uri);

    size_t at_delim = uri.find('@', scheme_delim);
    if (at_delim != uri.npos && at_delim < authority_stop) {
        at_delim += 1;
        size_t colon_delim = uri.find(":", scheme_delim);
        if (colon_delim != uri.npos && colon_delim < at_delim) {
            colon_delim += 1;
            *username =
                uri.substr(scheme_delim, colon_delim - scheme_delim - 1);
            *password = uri.substr(colon_delim, at_delim - colon_delim - 1);
        } else {
            *username = uri.substr(scheme_delim, at_delim - scheme_delim - 1);
            *password = "";
        }
    } else {
        *username = "";
        *password = "";
        at_delim = scheme_delim;
    }

    const auto host =
        std::string_view(uri).substr(at_delim, authority_stop - at_delim);
    *port = 0;
    if (!parse_host(host, 0, hostname, port) && host.starts_with('[')) {
        // Keep invalid authorities visible to schemes that require an empty
        // host.
        *hostname = host;
    }
    const size_t path_stop = path_end(uri);
    *path = uri.substr(authority_stop, path_stop - authority_stop);
    std::string rest = uri.substr(path_stop);
    const size_t hash = rest.find('#');
    *fragment = hash == rest.npos ? "" : rest.substr(hash + 1);
    rest = rest.substr(0, hash);
    *query = rest.empty() ? "" : rest.substr(1);
}

std::string
get_userinfo(const std::string& username, const std::string& password) {
    std::ostringstream oss;

    oss << username;
    if (!password.empty()) {
        oss << ":" << password;
    }

    return oss.str();
}

std::string get_host(const std::string& hostname, unsigned int port) {
    std::ostringstream oss;

    if (!hostname.starts_with('[') && hostname.find(':') != hostname.npos) {
        oss << '[' << hostname << ']';
    } else {
        oss << hostname;
    }
    if (port != 0) {
        oss << ":" << port;
    }

    return oss.str();
}

std::string
get_authority(const std::string& userinfo, const std::string& host) {
    std::ostringstream oss;

    if (!userinfo.empty()) {
        oss << userinfo << "@";
    }
    oss << host;

    return oss.str();
}

void parse_path(
    const std::string& path, std::string* dirname, std::string* filename
) {
    size_t path_delim = path.rfind('/');
    if (path_delim != path.npos) {
        if (path_delim != 0) {
            *dirname = path.substr(0, path_delim);
        } else {
            *dirname = "/";
        }
        path_delim += 1;
        *filename = path.substr(path_delim);
    } else {
        *dirname = "/";
        *filename = path;
    }
}

std::string escape(const std::string& s, const char ch) {
    std::string ret;
    ret.reserve(s.size());

    for (const char i : s) {
        if (i == ch || i == '\\') {
            ret.push_back('\\');
        }
        ret.push_back(i);
    }

    return ret;
}

std::string unescape(const std::string& s) {
    std::string ret;
    ret.reserve(s.size());
    bool escaped = false;

    for (const char ch : s) {
        if (!escaped && ch == '\\') {
            escaped = true;
            continue;
        }
        ret.push_back(ch);
        escaped = false;
    }

    return ret;
}

} // namespace

namespace rawstd {

bool parse_bind_address(
    std::string_view address, unsigned int default_port, std::string* hostname,
    unsigned int* port
) {
    return parse_host(address, default_port, hostname, port) &&
           !hostname->empty() && *port != 0;
}

URIQuery::URIQuery(const std::string& query) : _query(query) {
    size_t start = 0;
    while (start <= query.size()) {
        size_t end = query.find('&', start);
        if (end == query.npos) {
            end = query.size();
        }
        const std::string pair = query.substr(start, end - start);
        if (!pair.empty()) {
            const size_t eq = pair.find('=');
            _params.emplace_back(
                pair.substr(0, eq),
                eq == pair.npos ? std::string() : pair.substr(eq + 1)
            );
        }
        start = end + 1;
    }
}

std::optional<std::string> URIQuery::find(std::string_view name) const {
    for (const auto& [key, value] : _params) {
        if (key == name) {
            return value;
        }
    }
    return std::nullopt;
}

URIPath::URIPath(const std::string& path) : _path(path) {
    parse_path(path, &_dirname, &_filename);
}

URIPath::URIPath(const URIPath& other) :
    _path(other._path),
    _dirname(other._dirname),
    _filename(other._filename) {
}

URIPath::URIPath(URIPath&& other) noexcept :
    _path(std::move(other._path)),
    _dirname(std::move(other._dirname)),
    _filename(std::move(other._filename)) {
}

URIPath& URIPath::operator=(const URIPath& other) {
    if (this != &other) {
        URIPath copy(other);

        _path = std::move(copy._path);
        _dirname = std::move(copy._dirname);
        _filename = std::move(copy._filename);
    }
    return *this;
}

URIPath& URIPath::operator=(URIPath&& other) noexcept {
    if (this != &other) {
        _path = std::move(other._path);
        _dirname = std::move(other._dirname);
        _filename = std::move(other._filename);
    }
    return *this;
}

std::vector<rawstd::URI> URI::uriv(const char* uris) {
    std::vector<rawstd::URI> ret;
    const char* start = uris;
    const char* p = uris;
    bool escaped = false;
    while (true) {
        if (*p == '\0') {
            ret.emplace_back(unescape(std::string(start)));
            break;
        }
        if (*p == ',' && !escaped) {
            ret.emplace_back(unescape(std::string(start, p - start)));
            start = p + 1;
        }
        escaped = *p == '\\' && !escaped;
        ++p;
    }
    return ret;
}

std::string URI::uris(const std::vector<rawstd::URI>& uriv) {
    std::ostringstream oss;
    bool comma = false;
    for (const auto& uri : uriv) {
        if (comma) {
            oss << ',';
        }
        oss << escape(uri.str(), ',');
        comma = true;
    }
    return oss.str();
}

URI::URI(const std::string& uri) : _source(uri) {
    std::string path;
    std::string query;
    parse_uri(
        _source, &_scheme, &_username, &_password, &_hostname, &_port, &path,
        &query, &_fragment
    );
    _uri = without_password(_source, _username, _password);

    _userinfo = get_userinfo(_username, _password);
    _host = get_host(_hostname, _port);
    _authority = get_authority(_userinfo, _host);
    _path = URIPath(path);
    _query = URIQuery(query);
}

URI::URI(const URI& parent, const std::string& child) :
    _source(::join(parent._source, child)) {
    std::string path;
    std::string query;
    parse_uri(
        _source, &_scheme, &_username, &_password, &_hostname, &_port, &path,
        &query, &_fragment
    );
    _uri = without_password(_source, _username, _password);

    _userinfo = get_userinfo(_username, _password);
    _host = get_host(_hostname, _port);
    _authority = get_authority(_userinfo, _host);
    _path = URIPath(path);
    _query = URIQuery(query);
}

URI::URI(const URI& other) :
    _source(other._source),
    _uri(other._uri),
    _scheme(other._scheme),
    _userinfo(other._userinfo),
    _username(other._username),
    _password(other._password),
    _authority(other._authority),
    _host(other._host),
    _hostname(other._hostname),
    _port(other._port),
    _path(other._path),
    _query(other._query),
    _fragment(other._fragment) {
}

URI::URI(URI&& other) noexcept :
    _source(std::move(other._source)),
    _uri(std::move(other._uri)),
    _scheme(std::move(other._scheme)),
    _userinfo(std::move(other._userinfo)),
    _username(std::move(other._username)),
    _password(std::move(other._password)),
    _authority(std::move(other._authority)),
    _host(std::move(other._host)),
    _hostname(std::move(other._hostname)),
    _port(std::exchange(other._port, 0)),
    _path(std::move(other._path)),
    _query(std::move(other._query)),
    _fragment(std::move(other._fragment)) {
}

URI& URI::operator=(const URI& other) {
    if (this != &other) {
        URI copy(other);

        _source = std::move(copy._source);
        _uri = std::move(copy._uri);
        _scheme = std::move(copy._scheme);
        _userinfo = std::move(copy._userinfo);
        _username = std::move(copy._username);
        _password = std::move(copy._password);
        _authority = std::move(copy._authority);
        _host = std::move(copy._host);
        _hostname = std::move(copy._hostname);
        _port = std::exchange(copy._port, 0);
        _path = std::move(copy._path);
        _query = std::move(copy._query);
        _fragment = std::move(copy._fragment);
    }
    return *this;
}

URI& URI::operator=(URI&& other) noexcept {
    if (this != &other) {
        _source = std::move(other._source);
        _uri = std::move(other._uri);
        _scheme = std::move(other._scheme);
        _userinfo = std::move(other._userinfo);
        _username = std::move(other._username);
        _password = std::move(other._password);
        _authority = std::move(other._authority);
        _host = std::move(other._host);
        _hostname = std::move(other._hostname);
        _port = std::exchange(other._port, 0);
        _path = std::move(other._path);
        _query = std::move(other._query);
        _fragment = std::move(other._fragment);
    }
    return *this;
}

std::string URI::canonical() const {
    const std::string& path = _path.str();
    const size_t end = path_end(_uri);
    if (path.size() > end ||
        _uri.compare(end - path.size(), path.size(), path) != 0) {
        return _uri;
    }
    std::string ret = _uri.substr(0, end);
    const size_t path_start = ret.size() - path.size();
    while (ret.size() > path_start && ret.back() == '/') {
        ret.pop_back();
    }
    return ret + _uri.substr(end);
}

URI URI::parent() const {
    std::ostringstream oss;
    oss << _scheme << "://" << _authority << _path.dirname();
    return URI(oss.str());
}

URI URI::without_query() const {
    return URI(
        _source.substr(0, path_end(_source)) +
        (_fragment.empty() ? "" : '#' + _fragment)
    );
}

URI URI::with_param(const std::string& name, const std::string& value) const {
    // The pairs of other names stay as they were written.
    std::string query;
    const std::string& written = _query.str();
    for (size_t start = 0; start <= written.size();) {
        size_t end = written.find('&', start);
        if (end == written.npos) {
            end = written.size();
        }
        const std::string pair = written.substr(start, end - start);
        if (!pair.empty() && pair.substr(0, pair.find('=')) != name) {
            query += pair + '&';
        }
        start = end + 1;
    }
    query += name + '=' + value;
    return URI(
        _source.substr(0, path_end(_source)) + '?' + query +
        (_fragment.empty() ? "" : '#' + _fragment)
    );
}

} // namespace rawstd
