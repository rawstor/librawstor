#include "opts.h"

#include <rawstor/rawstor.h>

#include <gtest/gtest.h>

#include <cerrno>
#include <cstdlib>
#include <optional>
#include <string>

namespace {

class ScopedEnv {
    const char* _name;
    std::optional<std::string> _old;

public:
    ScopedEnv(const char* name, const char* value) : _name(name) {
        if (const char* old = getenv(name)) {
            _old = old;
        }
        setenv(name, value, 1);
    }
    ~ScopedEnv() {
        if (_old) {
            setenv(_name, _old->c_str(), 1);
        } else {
            unsetenv(_name);
        }
        rawstor_opts_initialize(nullptr);
    }
};

TEST(OptsTest, invalid_environment_fails_and_keeps_current_options) {
    unsigned int attempts = rawstor_opts_io_attempts();
    unsigned int jitter = rawstor_opts_io_retry_backoff_jitter();
    struct Case {
        const char* name;
        const char* value;
    };
    for (Case c : {
             Case{"RAWSTOR_OPTS_IO_ATTEMPTS", "0"},
             Case{"RAWSTOR_OPTS_IO_ATTEMPTS", "ten"},
             Case{"RAWSTOR_OPTS_LIST_LIMIT", ""},
             Case{"RAWSTOR_OPTS_IO_RETRY_BACKOFF_JITTER", "101"},
             Case{"RAWSTOR_OPTS_IO_RETRY_BACKOFF_MAX", "4294968"},
             Case{"RAWSTOR_OPTS_TCP_USER_TIMEOUT", "2147483648"},
             Case{"RAWSTOR_OPTS_MIRROR_PROBE_INTERVAL", "0"},
             Case{"RAWSTOR_OPTS_WRITE_BACKLOG_CAPACITY", "256X"},
             Case{"RAWSTOR_OPTS_TLS_HANDSHAKE_LIMIT", "0"},
             Case{"RAWSTOR_OPTS_MIRROR_RESYNC_RATE", "100X"},
             Case{"RAWSTOR_OPTS_MIRROR_RESYNC_RATE", "4G"},
             Case{"RAWSTOR_OPTS_EXPORT_RATE", "fast"},
         }) {
        ScopedEnv env(c.name, c.value);
        EXPECT_EQ(rawstor_opts_initialize(nullptr), -EINVAL)
            << c.name << "=" << c.value;
        EXPECT_EQ(rawstor_opts_io_attempts(), attempts);
        EXPECT_EQ(rawstor_opts_io_retry_backoff_jitter(), jitter);
    }
}

TEST(OptsTest, zero_disables_timeouts) {
    ScopedEnv env("RAWSTOR_OPTS_SO_RCVTIMEO", "0");
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_so_rcvtimeo(), 0u);
}

TEST(OptsTest, reconfigure_settings_have_defaults_and_come_from_env) {
    ScopedEnv env("RAWSTOR_OPTS_RECONFIGURE_PARALLEL", "4");
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_reconfigure_parallel(), 4u);
    EXPECT_EQ(rawstor_opts_reconfigure_attempts(), 3u);
}

TEST(OptsTest, reconfigure_settings_from_the_struct_win) {
    ScopedEnv env("RAWSTOR_OPTS_RECONFIGURE_PARALLEL", "4");
    RawstorOpts opts{};
    opts.reconfigure_parallel = 2;
    opts.reconfigure_attempts = 7;
    EXPECT_EQ(rawstor_opts_initialize(&opts), 0);
    EXPECT_EQ(rawstor_opts_reconfigure_parallel(), 2u);
    EXPECT_EQ(rawstor_opts_reconfigure_attempts(), 7u);
}

TEST(OptsTest, mirror_resync_rate_is_unlimited_by_default) {
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_mirror_resync_rate(), 0u);
}

TEST(OptsTest, mirror_resync_rate_takes_a_size) {
    ScopedEnv env("RAWSTOR_OPTS_MIRROR_RESYNC_RATE", "50M");
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_mirror_resync_rate(), 50u * 1024 * 1024);
}

TEST(OptsTest, mirror_resync_rate_from_the_struct_wins) {
    ScopedEnv env("RAWSTOR_OPTS_MIRROR_RESYNC_RATE", "50M");
    RawstorOpts opts{};
    opts.mirror_resync_rate = 4096;
    EXPECT_EQ(rawstor_opts_initialize(&opts), 0);
    EXPECT_EQ(rawstor_opts_mirror_resync_rate(), 4096u);
}

TEST(OptsTest, mirror_resync_close_wait_has_a_default_and_takes_zero) {
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_mirror_resync_close_wait(), 10000u);
    ScopedEnv env("RAWSTOR_OPTS_MIRROR_RESYNC_CLOSE_WAIT", "0");
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_mirror_resync_close_wait(), 0u);
}

TEST(OptsTest, export_rate_is_unlimited_by_default_and_takes_a_size) {
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_export_rate(), 0u);
    ScopedEnv env("RAWSTOR_OPTS_EXPORT_RATE", "8M");
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_export_rate(), 8u * 1024 * 1024);
}

TEST(OptsTest, tls_settings_come_together_or_not_at_all) {
    EXPECT_EQ(rawstor_opts_tls_trust_domain(), nullptr);
    {
        ScopedEnv cert("RAWSTOR_TLS_CERT", "/etc/rawstor/tls/cert.pem");
        EXPECT_EQ(rawstor_opts_initialize(nullptr), -EINVAL);
    }
    {
        ScopedEnv domain("RAWSTOR_TLS_TRUST_DOMAIN", "cluster.example");
        ScopedEnv cert("RAWSTOR_TLS_CERT", "/etc/rawstor/tls/cert.pem");
        ScopedEnv key("RAWSTOR_TLS_KEY", "/etc/rawstor/tls/key.pem");
        EXPECT_EQ(rawstor_opts_initialize(nullptr), -EINVAL);
    }
    {
        ScopedEnv domain("RAWSTOR_TLS_TRUST_DOMAIN", "");
        EXPECT_EQ(rawstor_opts_initialize(nullptr), -EINVAL);
    }
}

TEST(OptsTest, tls_extras_need_the_tls_settings) {
    {
        ScopedEnv mds(
            "RAWSTOR_TLS_MDS_ID", "018f4e2a-0000-7000-8000-0000000000e1"
        );
        EXPECT_EQ(rawstor_opts_initialize(nullptr), -EINVAL);
    }
    {
        ScopedEnv crl("RAWSTOR_TLS_CRL", "/etc/rawstor/tls/ca.crl");
        EXPECT_EQ(rawstor_opts_initialize(nullptr), -EINVAL);
    }
}

TEST(OptsTest, tls_settings_are_read) {
    {
        ScopedEnv domain("RAWSTOR_TLS_TRUST_DOMAIN", "cluster.example");
        ScopedEnv cert("RAWSTOR_TLS_CERT", "/etc/rawstor/tls/cert.pem");
        ScopedEnv key("RAWSTOR_TLS_KEY", "/etc/rawstor/tls/key.pem");
        ScopedEnv ca("RAWSTOR_TLS_CA", "/etc/rawstor/tls/ca.pem");
        ScopedEnv crl("RAWSTOR_TLS_CRL", "/etc/rawstor/tls/ca.crl");
        ScopedEnv mds(
            "RAWSTOR_TLS_MDS_ID", "018f4e2a-0000-7000-8000-0000000000e1"
        );
        EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
        EXPECT_STREQ(rawstor_opts_tls_trust_domain(), "cluster.example");
        EXPECT_STREQ(rawstor_opts_tls_cert(), "/etc/rawstor/tls/cert.pem");
        EXPECT_STREQ(rawstor_opts_tls_key(), "/etc/rawstor/tls/key.pem");
        EXPECT_STREQ(rawstor_opts_tls_ca(), "/etc/rawstor/tls/ca.pem");
        EXPECT_STREQ(rawstor_opts_tls_crl(), "/etc/rawstor/tls/ca.crl");
        EXPECT_STREQ(
            rawstor_opts_tls_mds_id(), "018f4e2a-0000-7000-8000-0000000000e1"
        );
    }
    EXPECT_EQ(rawstor_opts_tls_trust_domain(), nullptr);
    EXPECT_EQ(rawstor_opts_tls_mds_id(), nullptr);
}

TEST(OptsTest, insecure_comes_from_the_struct) {
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_insecure(), 0u);

    RawstorOpts opts{};
    opts.insecure = 1;
    EXPECT_EQ(rawstor_opts_initialize(&opts), 0);
    EXPECT_EQ(rawstor_opts_insecure(), 1u);
}

// Not an environment setting: the environment of a service is not how it goes
// without TLS.
TEST(OptsTest, insecure_is_not_read_from_the_environment) {
    ScopedEnv env("RAWSTOR_INSECURE", "1");
    EXPECT_EQ(rawstor_opts_initialize(nullptr), 0);
    EXPECT_EQ(rawstor_opts_insecure(), 0u);
}

TEST(OptsTest, insecure_is_a_switch) {
    RawstorOpts opts{};
    opts.insecure = 2;
    EXPECT_EQ(rawstor_opts_initialize(&opts), -EINVAL);
}

// A process that goes without TLS and has settings for it is misconfigured:
// any one of them, complete or not, stops it.
TEST(OptsTest, insecure_with_tls_settings_fails) {
    RawstorOpts opts{};
    opts.insecure = 1;
    {
        ScopedEnv cert("RAWSTOR_TLS_CERT", "/etc/rawstor/tls/cert.pem");
        EXPECT_EQ(rawstor_opts_initialize(&opts), -EINVAL);
    }
    {
        ScopedEnv mds(
            "RAWSTOR_TLS_MDS_ID", "018f4e2a-0000-7000-8000-0000000000e1"
        );
        EXPECT_EQ(rawstor_opts_initialize(&opts), -EINVAL);
    }
    EXPECT_EQ(rawstor_opts_initialize(&opts), 0);
    EXPECT_EQ(rawstor_opts_tls_trust_domain(), nullptr);
}

TEST(OptsTest, invalid_struct_values_fail) {
    RawstorOpts opts{};
    opts.io_retry_backoff_jitter = 101;
    EXPECT_EQ(rawstor_opts_initialize(&opts), -EINVAL);
    opts.io_retry_backoff_jitter = 100;
    EXPECT_EQ(rawstor_opts_initialize(&opts), 0);
    EXPECT_EQ(rawstor_opts_io_retry_backoff_jitter(), 100u);
    rawstor_opts_initialize(nullptr);
}

} // namespace
