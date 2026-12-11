#include "rawstd/uri.hpp"

#include <gtest/gtest.h>

namespace {

TEST(URITest, empty) {
    rawstd::URI uri("");

    EXPECT_EQ(uri.str(), "");
    EXPECT_EQ(uri.scheme(), "");
    EXPECT_EQ(uri.userinfo(), "");
    EXPECT_EQ(uri.username(), "");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "");
    EXPECT_EQ(uri.host(), "");
    EXPECT_EQ(uri.hostname(), "");
    EXPECT_EQ(uri.port(), 0u);
    EXPECT_EQ(uri.path().str(), "");
    EXPECT_EQ(uri.path().dirname(), "/");
    EXPECT_EQ(uri.path().filename(), "");
}

TEST(URITest, userinfo_without_password) {
    rawstd::URI uri("ost://account@example.com:7777/foo");

    EXPECT_EQ(uri.str(), "ost://account@example.com:7777/foo");
    EXPECT_EQ(uri.scheme(), "ost");
    EXPECT_EQ(uri.userinfo(), "account");
    EXPECT_EQ(uri.username(), "account");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "account@example.com:7777");
    EXPECT_EQ(uri.host(), "example.com:7777");
    EXPECT_EQ(uri.hostname(), "example.com");
    EXPECT_EQ(uri.port(), 7777u);
    EXPECT_EQ(uri.path().str(), "/foo");
}

TEST(URITest, userinfo_without_host) {
    rawstd::URI uri("file://account@/var/lib/rawstor");

    EXPECT_EQ(uri.userinfo(), "account");
    EXPECT_EQ(uri.hostname(), "");
    EXPECT_EQ(uri.path().str(), "/var/lib/rawstor");
}

TEST(URITest, str_leaves_the_password_out) {
    rawstd::URI uri("ost://user:secret@10.0.0.1:7777/obj");
    EXPECT_EQ(uri.str(), "ost://user@10.0.0.1:7777/obj");
    EXPECT_EQ(uri.password(), "secret");
    EXPECT_EQ(
        rawstd::URI::uris({uri, uri}),
        "ost://user@10.0.0.1:7777/obj,ost://user@10.0.0.1:7777/obj"
    );

    // A child keeps what its parent has, and prints without it too.
    rawstd::URI child(uri, "0");
    EXPECT_EQ(child.str(), "ost://user@10.0.0.1:7777/obj/0");
    EXPECT_EQ(child.password(), "secret");

    // A password with no user name goes with its '@'.
    EXPECT_EQ(
        rawstd::URI("ost://:secret@10.0.0.1:7777").str(), "ost://10.0.0.1:7777"
    );

    // Nothing to leave out.
    EXPECT_EQ(rawstd::URI("ost://user@10.0.0.1").str(), "ost://user@10.0.0.1");
    EXPECT_EQ(rawstd::URI("file:///var/a@b:c").str(), "file:///var/a@b:c");
}

TEST(URITest, http) {
    rawstd::URI uri("http://user:password@example.com:80/foo");

    // Printing never discloses the password; reading it still does.
    EXPECT_EQ(uri.str(), "http://user@example.com:80/foo");
    EXPECT_EQ(uri.scheme(), "http");
    EXPECT_EQ(uri.userinfo(), "user:password");
    EXPECT_EQ(uri.username(), "user");
    EXPECT_EQ(uri.password(), "password");
    EXPECT_EQ(uri.authority(), "user:password@example.com:80");
    EXPECT_EQ(uri.host(), "example.com:80");
    EXPECT_EQ(uri.hostname(), "example.com");
    EXPECT_EQ(uri.port(), 80u);
    EXPECT_EQ(uri.path().str(), "/foo");
    EXPECT_EQ(uri.path().dirname(), "/");
    EXPECT_EQ(uri.path().filename(), "foo");
}

TEST(URITest, file) {
    rawstd::URI uri("file:///tmp/foo");

    EXPECT_EQ(uri.str(), "file:///tmp/foo");
    EXPECT_EQ(uri.scheme(), "file");
    EXPECT_EQ(uri.userinfo(), "");
    EXPECT_EQ(uri.username(), "");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "");
    EXPECT_EQ(uri.host(), "");
    EXPECT_EQ(uri.hostname(), "");
    EXPECT_EQ(uri.port(), 0u);
    EXPECT_EQ(uri.path().str(), "/tmp/foo");
    EXPECT_EQ(uri.path().dirname(), "/tmp");
    EXPECT_EQ(uri.path().filename(), "foo");
}

TEST(URITest, empty_path) {
    rawstd::URI uri("ost://127.0.0.1:7777");

    EXPECT_EQ(uri.str(), "ost://127.0.0.1:7777");
    EXPECT_EQ(uri.scheme(), "ost");
    EXPECT_EQ(uri.userinfo(), "");
    EXPECT_EQ(uri.username(), "");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "127.0.0.1:7777");
    EXPECT_EQ(uri.host(), "127.0.0.1:7777");
    EXPECT_EQ(uri.hostname(), "127.0.0.1");
    EXPECT_EQ(uri.port(), 7777u);
    EXPECT_EQ(uri.path().str(), "");
    EXPECT_EQ(uri.path().dirname(), "/");
    EXPECT_EQ(uri.path().filename(), "");
}

TEST(URITest, ipv6_authority) {
    const rawstd::URI uri("ost://user:secret@[2001:db8::1]:7777/obj");
    EXPECT_EQ(uri.hostname(), "2001:db8::1");
    EXPECT_EQ(uri.port(), 7777u);
    EXPECT_EQ(uri.host(), "[2001:db8::1]:7777");
    EXPECT_EQ(uri.str(), "ost://user@[2001:db8::1]:7777/obj");
    EXPECT_EQ(uri.parent().host(), "[2001:db8::1]:7777");

    const rawstd::URI mds("mds://[::1]");
    EXPECT_EQ(mds.hostname(), "::1");
    EXPECT_EQ(mds.port(), 0u);
    EXPECT_EQ(mds.host(), "[::1]");
}

TEST(URITest, ipv6_bind_address) {
    std::string hostname;
    unsigned int port;
    ASSERT_TRUE(
        rawstd::parse_bind_address("[::1]:8888", 7777, &hostname, &port)
    );
    EXPECT_EQ(hostname, "::1");
    EXPECT_EQ(port, 8888u);
    ASSERT_TRUE(rawstd::parse_bind_address("[::]", 7777, &hostname, &port));
    EXPECT_EQ(hostname, "::");
    EXPECT_EQ(port, 7777u);

    for (const char* address :
         {"[::1", "[::1]extra", "[::1]:", "[::1]:65536"}) {
        EXPECT_FALSE(
            rawstd::parse_bind_address(address, 7777, &hostname, &port)
        ) << address;
    }
}

TEST(URITest, canonical_leaves_a_trailing_slash_out) {
    EXPECT_EQ(
        rawstd::URI("ost://127.0.0.1:7777/").canonical(),
        rawstd::URI("ost://127.0.0.1:7777").canonical()
    );
    EXPECT_EQ(
        rawstd::URI("ost://127.0.0.1:7777/").canonical(), "ost://127.0.0.1:7777"
    );
    EXPECT_EQ(
        rawstd::URI("ost://127.0.0.1:7777//").canonical(),
        "ost://127.0.0.1:7777"
    );
    EXPECT_EQ(rawstd::URI("file:///tmp/dir/").canonical(), "file:///tmp/dir");
    EXPECT_EQ(rawstd::URI("file:///tmp/dir").canonical(), "file:///tmp/dir");
    // Only the path loses it: the rest is the URI as it prints.
    EXPECT_EQ(
        rawstd::URI("ost://user:secret@host:7777/").canonical(),
        "ost://user@host:7777"
    );
    // A different path is a different place.
    EXPECT_NE(
        rawstd::URI("file:///tmp/a").canonical(),
        rawstd::URI("file:///tmp/b").canonical()
    );
    // str() is what it was.
    EXPECT_EQ(
        rawstd::URI("ost://127.0.0.1:7777/").str(), "ost://127.0.0.1:7777/"
    );
}

TEST(URITest, with_uuid) {
    rawstd::URI uri("file:///tmp/objects/uuid");

    EXPECT_EQ(uri.str(), "file:///tmp/objects/uuid");
    EXPECT_EQ(uri.scheme(), "file");
    EXPECT_EQ(uri.userinfo(), "");
    EXPECT_EQ(uri.username(), "");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "");
    EXPECT_EQ(uri.host(), "");
    EXPECT_EQ(uri.hostname(), "");
    EXPECT_EQ(uri.port(), 0u);
    EXPECT_EQ(uri.path().str(), "/tmp/objects/uuid");
    EXPECT_EQ(uri.path().dirname(), "/tmp/objects");
    EXPECT_EQ(uri.path().filename(), "uuid");
}

TEST(URITest, without_uuid_with_slash) {
    rawstd::URI uri("file:///tmp/objects/");

    EXPECT_EQ(uri.str(), "file:///tmp/objects/");
    EXPECT_EQ(uri.scheme(), "file");
    EXPECT_EQ(uri.userinfo(), "");
    EXPECT_EQ(uri.username(), "");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "");
    EXPECT_EQ(uri.host(), "");
    EXPECT_EQ(uri.hostname(), "");
    EXPECT_EQ(uri.port(), 0u);
    EXPECT_EQ(uri.path().str(), "/tmp/objects/");
    EXPECT_EQ(uri.path().dirname(), "/tmp/objects");
    EXPECT_EQ(uri.path().filename(), "");
}

TEST(URITest, without_uuid_without_slash) {
    rawstd::URI uri("file:///tmp/objects");

    EXPECT_EQ(uri.str(), "file:///tmp/objects");
    EXPECT_EQ(uri.scheme(), "file");
    EXPECT_EQ(uri.userinfo(), "");
    EXPECT_EQ(uri.username(), "");
    EXPECT_EQ(uri.password(), "");
    EXPECT_EQ(uri.authority(), "");
    EXPECT_EQ(uri.host(), "");
    EXPECT_EQ(uri.hostname(), "");
    EXPECT_EQ(uri.port(), 0u);
    EXPECT_EQ(uri.path().str(), "/tmp/objects");
    EXPECT_EQ(uri.path().dirname(), "/tmp");
    EXPECT_EQ(uri.path().filename(), "objects");
}

TEST(URITest, parent) {
    rawstd::URI uri("http://user:password@example.com:80/foo/bar/span/");
    EXPECT_EQ(uri.str(), "http://user@example.com:80/foo/bar/span/");

    uri = uri.parent();
    EXPECT_EQ(uri.str(), "http://user@example.com:80/foo/bar/span");

    uri = uri.parent();
    EXPECT_EQ(uri.str(), "http://user@example.com:80/foo/bar");

    uri = uri.parent();
    EXPECT_EQ(uri.str(), "http://user@example.com:80/foo");

    uri = uri.parent();
    EXPECT_EQ(uri.str(), "http://user@example.com:80/");

    uri = uri.parent();
    EXPECT_EQ(uri.str(), "http://user@example.com:80/");
}

TEST(URITest, child) {
    rawstd::URI parent_with_slash("http://user:password@example.com:80/");
    rawstd::URI child_with_slash(parent_with_slash, "foo");

    EXPECT_EQ(child_with_slash.str(), "http://user@example.com:80/foo");

    rawstd::URI parent_without_slash("http://user:password@example.com:80");
    rawstd::URI child_without_slash(parent_without_slash, "foo");

    EXPECT_EQ(child_without_slash.str(), "http://user@example.com:80/foo");
}

TEST(URITest, query) {
    rawstd::URI uri(
        "ost://user:pw@example.com:7777/foo/bar?revision=abc&flag&x=1"
    );

    EXPECT_EQ(
        uri.str(), "ost://user@example.com:7777/foo/bar?revision=abc&flag&x=1"
    );
    EXPECT_EQ(uri.authority(), "user:pw@example.com:7777");
    EXPECT_EQ(uri.path().str(), "/foo/bar");
    EXPECT_EQ(uri.path().filename(), "bar");
    EXPECT_EQ(uri.query().str(), "revision=abc&flag&x=1");
    ASSERT_EQ(uri.query().params().size(), 3u);
    EXPECT_EQ(uri.query().find("revision"), "abc");
    EXPECT_EQ(uri.query().find("flag"), "");
    EXPECT_EQ(uri.query().find("x"), "1");
    EXPECT_EQ(uri.query().find("missing"), std::nullopt);
}

TEST(URITest, query_without_a_path) {
    rawstd::URI uri("ost://example.com:7777?revision=abc");

    EXPECT_EQ(uri.hostname(), "example.com");
    EXPECT_EQ(uri.port(), 7777u);
    EXPECT_EQ(uri.path().str(), "");
    EXPECT_EQ(uri.query().find("revision"), "abc");
}

TEST(URITest, no_query) {
    rawstd::URI uri("ost://example.com:7777/foo");

    EXPECT_TRUE(uri.query().empty());
    EXPECT_EQ(uri.query().str(), "");
    EXPECT_EQ(uri.query().find("revision"), std::nullopt);
}

TEST(URITest, query_leaves_out_empty_pairs) {
    rawstd::URI uri("file:///tmp/dir?&a=1&&b=");

    ASSERT_EQ(uri.query().params().size(), 2u);
    EXPECT_EQ(uri.query().find("a"), "1");
    EXPECT_EQ(uri.query().find("b"), "");
}

TEST(URITest, canonical_keeps_the_query) {
    EXPECT_EQ(
        rawstd::URI("ost://host:7777/?revision=abc").canonical(),
        "ost://host:7777?revision=abc"
    );
    EXPECT_EQ(
        rawstd::URI("file:///tmp/dir/?a=b").canonical(), "file:///tmp/dir?a=b"
    );
    EXPECT_EQ(
        rawstd::URI("ost://host:7777?a=b").canonical(), "ost://host:7777?a=b"
    );
}

TEST(URITest, parent_drops_the_query) {
    rawstd::URI uri("ost://host:7777/foo/bar?a=b");

    EXPECT_EQ(uri.parent().str(), "ost://host:7777/foo");
}

TEST(URITest, child_keeps_the_query_of_its_parent) {
    rawstd::URI parent("ost://host:7777/foo?a=b");

    EXPECT_EQ(rawstd::URI(parent, "bar").str(), "ost://host:7777/foo/bar?a=b");
    EXPECT_EQ(
        rawstd::URI(parent, "bar?c=d").str(), "ost://host:7777/foo/bar?c=d"
    );
    EXPECT_EQ(
        rawstd::URI(rawstd::URI("ost://host:7777?a=b"), "bar").str(),
        "ost://host:7777/bar?a=b"
    );
}

TEST(URITest, with_param) {
    rawstd::URI uri("ost://user:pw@host:7777/foo");

    rawstd::URI one = uri.with_param("revision", "abc");
    EXPECT_EQ(one.str(), "ost://user@host:7777/foo?revision=abc");
    EXPECT_EQ(one.password(), "pw");
    EXPECT_EQ(one.path().str(), "/foo");
    EXPECT_EQ(one.query().find("revision"), "abc");

    rawstd::URI two = one.with_param("x", "1").with_param("revision", "def");
    EXPECT_EQ(two.str(), "ost://user@host:7777/foo?x=1&revision=def");
    EXPECT_EQ(two.password(), "pw");

    // Pairs of other names stay as written.
    rawstd::URI plain("ost://host:7777/foo?flag&a=1&a=2&b=");
    EXPECT_EQ(
        plain.with_param("a", "3").str(), "ost://host:7777/foo?flag&b=&a=3"
    );

    // The original is left as it was.
    EXPECT_TRUE(uri.query().empty());
}

// RFC 3986, 3.2.1: the user information has no '?' or '#' of its own, they are
// written percent-encoded, and are taken as written.
TEST(URITest, a_percent_encoded_password_is_taken_as_written) {
    rawstd::URI uri("ost://user:pa%3Fss@example.com:7777/foo?a=b");

    EXPECT_EQ(uri.str(), "ost://user@example.com:7777/foo?a=b");
    EXPECT_EQ(uri.password(), "pa%3Fss");
    EXPECT_EQ(uri.hostname(), "example.com");
    EXPECT_EQ(uri.query().str(), "a=b");
}

// RFC 3986, 3.4: an '@' is a character of a query like any other.
TEST(URITest, an_at_sign_in_a_query_is_not_user_information) {
    rawstd::URI without_path("ost://example.com:7777?email=a@b");

    EXPECT_EQ(without_path.userinfo(), "");
    EXPECT_EQ(without_path.hostname(), "example.com");
    EXPECT_EQ(without_path.port(), 7777u);
    EXPECT_EQ(without_path.path().str(), "");
    EXPECT_EQ(without_path.query().find("email"), "a@b");

    rawstd::URI with_path("ost://example.com:7777/foo?email=a@b");

    EXPECT_EQ(with_path.userinfo(), "");
    EXPECT_EQ(with_path.hostname(), "example.com");
    EXPECT_EQ(with_path.query().find("email"), "a@b");
}

// RFC 3986, 3.5: the fragment follows the '#' and ends the query.
TEST(URITest, fragment) {
    rawstd::URI uri("ost://example.com:7777/foo?a=b#frag");

    EXPECT_EQ(uri.path().str(), "/foo");
    EXPECT_EQ(uri.query().str(), "a=b");
    EXPECT_EQ(uri.fragment(), "frag");

    rawstd::URI without_query("file:///tmp/dir#frag");

    EXPECT_EQ(without_query.path().str(), "/tmp/dir");
    EXPECT_TRUE(without_query.query().empty());
    EXPECT_EQ(without_query.fragment(), "frag");

    rawstd::URI without_path("ost://example.com:7777#frag");

    EXPECT_EQ(without_path.hostname(), "example.com");
    EXPECT_EQ(without_path.path().str(), "");
    EXPECT_EQ(without_path.fragment(), "frag");

    EXPECT_EQ(rawstd::URI("ost://example.com/foo").fragment(), "");
}

TEST(URITest, without_query) {
    EXPECT_EQ(
        rawstd::URI("ost://user:pw@host:7777/foo?a=b#frag")
            .without_query()
            .str(),
        "ost://user@host:7777/foo#frag"
    );
    EXPECT_EQ(
        rawstd::URI("ost://user:pw@host:7777/foo?a=b")
            .without_query()
            .password(),
        "pw"
    );
    EXPECT_EQ(
        rawstd::URI("ost://host:7777/foo").without_query().str(),
        "ost://host:7777/foo"
    );
}

TEST(URITest, with_param_keeps_the_fragment) {
    EXPECT_EQ(
        rawstd::URI("ost://host:7777/foo?a=b#frag").with_param("c", "d").str(),
        "ost://host:7777/foo?a=b&c=d#frag"
    );
}

TEST(URITest, a_child_with_a_fragment_keeps_the_query_of_its_parent) {
    rawstd::URI parent("ost://host:7777/foo?a=b#old");

    EXPECT_EQ(
        rawstd::URI(parent, "bar#new").str(), "ost://host:7777/foo/bar?a=b#new"
    );
    EXPECT_EQ(
        rawstd::URI(parent, "bar?c=d").str(), "ost://host:7777/foo/bar?c=d#old"
    );
    EXPECT_EQ(
        rawstd::URI(parent, "bar?c=d#new").str(),
        "ost://host:7777/foo/bar?c=d#new"
    );
    EXPECT_EQ(
        rawstd::URI(parent, "bar").str(), "ost://host:7777/foo/bar?a=b#old"
    );
}

TEST(URITest, canonical_and_child_keep_the_fragment) {
    EXPECT_EQ(
        rawstd::URI("file:///tmp/dir/#frag").canonical(), "file:///tmp/dir#frag"
    );
    EXPECT_EQ(
        rawstd::URI(rawstd::URI("ost://host:7777/foo?a=b#frag"), "bar").str(),
        "ost://host:7777/foo/bar?a=b#frag"
    );
}

TEST(URITest, basics) {
    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("a,b,c");
        EXPECT_EQ(uris.size(), (size_t)3);
        EXPECT_EQ(uris[0].str(), "a");
        EXPECT_EQ(uris[1].str(), "b");
        EXPECT_EQ(uris[2].str(), "c");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "a,b,c");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("a\\,b,c");
        EXPECT_EQ(uris.size(), (size_t)2);
        EXPECT_EQ(uris[0].str(), "a,b");
        EXPECT_EQ(uris[1].str(), "c");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "a\\,b,c");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("a,b,");
        EXPECT_EQ(uris.size(), (size_t)3);
        EXPECT_EQ(uris[0].str(), "a");
        EXPECT_EQ(uris[1].str(), "b");
        EXPECT_EQ(uris[2].str(), "");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "a,b,");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("");
        EXPECT_EQ(uris.size(), (size_t)1);
        EXPECT_EQ(uris[0].str(), "");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv(",");
        EXPECT_EQ(uris.size(), (size_t)2);
        EXPECT_EQ(uris[0].str(), "");
        EXPECT_EQ(uris[1].str(), "");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, ",");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv(",a");
        EXPECT_EQ(uris.size(), (size_t)2);
        EXPECT_EQ(uris[0].str(), "");
        EXPECT_EQ(uris[1].str(), "a");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, ",a");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("a,");
        EXPECT_EQ(uris.size(), (size_t)2);
        EXPECT_EQ(uris[0].str(), "a");
        EXPECT_EQ(uris[1].str(), "");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "a,");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("\\,a");
        EXPECT_EQ(uris.size(), (size_t)1);
        EXPECT_EQ(uris[0].str(), ",a");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "\\,a");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("a,b\\\\c");
        EXPECT_EQ(uris.size(), (size_t)2);
        EXPECT_EQ(uris[0].str(), "a");
        EXPECT_EQ(uris[1].str(), "b\\c");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "a,b\\\\c");
    }

    {
        std::vector<rawstd::URI> uris = rawstd::URI::uriv("\\\\,a");
        EXPECT_EQ(uris.size(), (size_t)2);
        EXPECT_EQ(uris[0].str(), "\\");
        EXPECT_EQ(uris[1].str(), "a");

        std::string s = rawstd::URI::uris(uris);
        EXPECT_EQ(s, "\\\\,a");
    }
}

} // namespace
