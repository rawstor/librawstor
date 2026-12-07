#ifndef RAWSTOR_TESTS_TLS_PROCESS_HPP
#define RAWSTOR_TESTS_TLS_PROCESS_HPP

#include <pki.hpp>

#include <rawstd/gpp.hpp>

#include <rawstor/rawstor.h>

#include <cstdlib>
#include <string>

namespace rawstor {
namespace tests {

// Makes this process speak TLS with the identity `uri` names, the way the
// environment of a service would, for as long as it lives; the certificate
// is issued by `pki`, which a peer must trust to talk to it.
class TlsProcess {
private:
    // Starts rawstor again: with the TLS settings of the environment, or
    // without TLS, as the rest of the suite runs.
    static void restart(bool insecure) {
        rawstor_terminate();
        RawstorOpts opts = {};
        opts.insecure = insecure ? 1 : 0;
        int res = rawstor_initialize(&opts);
        if (res < 0) {
            RAWSTD_THROW_SYSTEM_ERROR(-res);
        }
    }

public:
    static const std::string trust_domain;

    rawtls::testing::Pki pki;
    rawtls::testing::Identity identity;

    // `mds_id`, if given, is the id of the one MDS this process accepts.
    explicit TlsProcess(
        const std::string& uri, const std::string& mds_id = "",
        void (*extensions)(X509*) = nullptr
    ) {
        rawtls::testing::IssueOptions options;
        options.uris = {uri};
        options.extensions = extensions;
        identity = pki.issue("process", options);
        setenv("RAWSTOR_TLS_TRUST_DOMAIN", trust_domain.c_str(), 1);
        setenv("RAWSTOR_TLS_CERT", identity.cert_file.c_str(), 1);
        setenv("RAWSTOR_TLS_KEY", identity.key_file.c_str(), 1);
        setenv("RAWSTOR_TLS_CA", pki.ca_file().c_str(), 1);
        if (!mds_id.empty()) {
            setenv("RAWSTOR_TLS_MDS_ID", mds_id.c_str(), 1);
        }
        restart(false);
    }

    TlsProcess(const TlsProcess&) = delete;
    TlsProcess& operator=(const TlsProcess&) = delete;

    ~TlsProcess() {
        unsetenv("RAWSTOR_TLS_TRUST_DOMAIN");
        unsetenv("RAWSTOR_TLS_CERT");
        unsetenv("RAWSTOR_TLS_KEY");
        unsetenv("RAWSTOR_TLS_CA");
        unsetenv("RAWSTOR_TLS_MDS_ID");
        restart(true);
    }
};

inline const std::string TlsProcess::trust_domain = "cluster.example";

} // namespace tests
} // namespace rawstor

#endif // RAWSTOR_TESTS_TLS_PROCESS_HPP
