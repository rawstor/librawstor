#ifndef RAWSTOR_OPTS_H
#define RAWSTOR_OPTS_H

#include <rawstor.h>

#ifdef __cplusplus
extern "C" {
#endif

// defined in rawstor.h
// struct RawstorOpts {
//     unsigned int io_attempts;
//     unsigned int so_sndtimeo;
//     unsigned int so_rcvtimeo;
//     unsigned int tcp_user_timeout;
//     unsigned int list_limit;
//     unsigned int write_throttle_limit;
//     unsigned int write_backlog_capacity;
//     unsigned int io_retry_backoff_base;
//     unsigned int io_retry_backoff_max;
//     unsigned int io_retry_backoff_jitter;
//     unsigned int mirror_probe_interval;
//     unsigned int mirror_resync_lease;
//     unsigned int insecure;
//     unsigned int tls_handshake_limit;
//     unsigned int mirror_resync_rate;
//     unsigned int export_rate;
//     unsigned int reconfigure_parallel;
//     unsigned int reconfigure_attempts;
//     unsigned int mirror_resync_close_wait;
// };

int rawstor_opts_initialize(const struct RawstorOpts* opts);

void rawstor_opts_terminate(void);

unsigned int rawstor_opts_io_attempts(void);
unsigned int rawstor_opts_reconfigure_parallel(void);
unsigned int rawstor_opts_reconfigure_attempts(void);

unsigned int rawstor_opts_so_sndtimeo(void);

unsigned int rawstor_opts_so_rcvtimeo(void);

unsigned int rawstor_opts_tcp_user_timeout(void);

unsigned int rawstor_opts_list_limit(void);

unsigned int rawstor_opts_write_throttle_limit(void);

unsigned int rawstor_opts_write_backlog_capacity(void);

// Base delay (ms) of the exponential backoff Slot::_with_retry()
// waits between retry attempts -- doubled once per already-failed
// attempt, capped at rawstor_opts_io_retry_backoff_max().
unsigned int rawstor_opts_io_retry_backoff_base(void);

// Cap (ms) on the exponential backoff delay above, reached once
// io_attempts is high enough for the doubling to exceed it.
unsigned int rawstor_opts_io_retry_backoff_max(void);

// Percentage (0-100) of the computed backoff delay that gets randomized:
// 0 disables jitter (a purely deterministic exponential backoff), 100 is
// "Full Jitter" (delay = random(0, computed)), 50 is "Equal Jitter"
// (computed / 2 + random(0, computed / 2)) -- see
// https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/.
unsigned int rawstor_opts_io_retry_backoff_jitter(void);

// How often, in milliseconds, an open mirrored object probes its
// unreachable arms for reconnection (and resyncs them on success).
unsigned int rawstor_opts_mirror_probe_interval(void);

// How long, in milliseconds, a resync that another writer runs may go
// without a sign of life before the member it brings back is excluded.
unsigned int rawstor_opts_mirror_resync_lease(void);

// The most bytes per second the copy of a resync or a heal sends, over all the
// objects of the process; 0 is no limit.
unsigned int rawstor_opts_mirror_resync_rate(void);

// How long, in milliseconds, close() of a mirrored object may wait for the
// resync or heal it runs; 0 ends it at once.
unsigned int rawstor_opts_mirror_resync_close_wait(void);

// The most bytes per second an export to a file reads, for each export; 0 is
// no limit.
unsigned int rawstor_opts_export_rate(void);

// Whether this process runs without TLS, from RawstorOpts only. It is the only
// way to run without it, and it excludes the TLS settings:
// with any of them set rawstor_opts_initialize() fails with EINVAL.
unsigned int rawstor_opts_insecure(void);

// The most TLS handshakes a server process has in flight at once.
unsigned int rawstor_opts_tls_handshake_limit(void);

// The TLS settings, read from the environment: RAWSTOR_TLS_TRUST_DOMAIN,
// RAWSTOR_TLS_CERT, RAWSTOR_TLS_KEY and RAWSTOR_TLS_CA, all four or none,
// and optionally RAWSTOR_TLS_CRL and RAWSTOR_TLS_MDS_ID. All are NULL when TLS
// is not configured, and when the process is insecure.
const char* rawstor_opts_tls_trust_domain(void);

const char* rawstor_opts_tls_cert(void);

const char* rawstor_opts_tls_key(void);

const char* rawstor_opts_tls_ca(void);

const char* rawstor_opts_tls_crl(void);

// The name of the MDS a client requires, the last segment of its SPIFFE ID.
const char* rawstor_opts_tls_mds_id(void);

// Whether RDMA data-path acceleration is enabled (opt-in via
// RAWSTOR_OPTS_RDMA=1 or --rdma on rawstor-ost). Requires a trusted/isolated
// RDMA storage fabric.
unsigned int rawstor_opts_rdma(void);

// Optional RDMA device name from RAWSTOR_OPTS_RDMA_DEVICE (NULL = auto-select).
const char* rawstor_opts_rdma_device(void);

#ifdef __cplusplus
}
#endif

#endif // RAWSTOR_OPTS_H
