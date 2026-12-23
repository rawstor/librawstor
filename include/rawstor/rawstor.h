/**
 * Copyright (C) 2025-2026, Vasily Stepanov (vasily.stepanov@gmail.com)
 *
 * SPDX-License-Identifier: LGPL-3.0
 */

#ifndef RAWSTOR_RAWSTOR_H
#define RAWSTOR_RAWSTOR_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __cplusplus
#define RAWSTOR_NOEXCEPT noexcept
#else
#define RAWSTOR_NOEXCEPT
#endif

struct RawstorOpts {
    unsigned int io_attempts;
    unsigned int so_sndtimeo;
    unsigned int so_rcvtimeo;
    unsigned int tcp_user_timeout;
    unsigned int list_limit;
    unsigned int write_throttle_limit;
    unsigned int write_backlog_capacity;
    unsigned int io_retry_backoff_base;
    unsigned int io_retry_backoff_max;
    unsigned int io_retry_backoff_jitter;
    /**
     * How often, in milliseconds, an open mirrored object probes its
     * unreachable members for reconnection (and resyncs them on success).
     */
    unsigned int mirror_probe_interval;
    /**
     * How long, in milliseconds, a resync that another writer runs may go
     * without a sign of life before an open mirrored object excludes the
     * member it brings back. The running writer renews it three times
     * within this time.
     */
    unsigned int mirror_resync_lease;
    /**
     * Nonzero runs this process without TLS: its connections are plaintext
     * and no peer is authenticated, whoever it talks to. Together with any
     * of the TLS settings (RAWSTOR_TLS_*) rawstor_initialize() fails with
     * EINVAL. Zero requires TLS: without the settings rawstor_initialize()
     * fails with EINVAL. There is no environment variable for it, so a
     * process is insecure because its program says so, never because of
     * where it runs. See docs/security.md.
     */
    unsigned int insecure;
    /**
     * How many TLS handshakes a server process (rawstor-ost, rawstor-mds)
     * has in flight at once, over all its listening threads. A connection
     * that arrives when that many are in progress is closed before anything
     * is read from it, and counted and logged. A handshake is bounded in
     * time but a peer that is not yet authenticated costs a socket and TLS
     * state for all of it, so this bounds what an unauthenticated peer can
     * hold. Has no effect without TLS. Zero takes
     * RAWSTOR_OPTS_TLS_HANDSHAKE_LIMIT or its default.
     */
    unsigned int tls_handshake_limit;
    /**
     * The most bytes per second the copies between the members of the chunks
     * send, over all the objects of this process: a resync, a heal, and the
     * versions copied to a new member. Zero takes
     * RAWSTOR_OPTS_COPY_RATE or its default, which is no limit.
     */
    unsigned int copy_rate;
    /**
     * The most bytes per second an export to a file (rawstor_target_export())
     * reads, for each export. Zero takes
     * RAWSTOR_OPTS_EXPORT_RATE or its default, which is no limit.
     */
    unsigned int export_rate;
    /**
     * How many chunks of an object a change of its members
     * (rawstor_target_migrate(), rawstor_target_mirrors()) works on at a
     * time. Zero takes RAWSTOR_OPTS_RECONFIGURE_PARALLEL or its default.
     */
    unsigned int reconfigure_parallel;
    /**
     * How many times such a change tries a chunk before giving its plan up.
     * Zero takes RAWSTOR_OPTS_RECONFIGURE_ATTEMPTS or its default.
     */
    unsigned int reconfigure_attempts;
    /**
     * How long, in milliseconds, closing a mirrored object may wait for the
     * resync or heal it runs to be over, before it ends it: an interrupted
     * copy starts anew. A copy whose rest does not fit this time is ended at
     * once. Zero takes RAWSTOR_OPTS_MIRROR_RESYNC_CLOSE_WAIT or its default;
     * a zero there ends the copy at once, whatever is left of it.
     */
    unsigned int mirror_resync_close_wait;
};

/**
 * Opaque -- no code outside rawstor_location_list()'s own implementation
 * ever needs to interpret these bytes; rawstor_pagination_token_empty()
 * (below) is the only thing that ever looks inside one. Internally, it
 * holds a resume cursor's own id -- a single listed entry already covers
 * every offset an object has on its own backend (rawstor::ChunkGroup,
 * src/backend.hpp), so resuming only ever needs to name the last id
 * returned, never an offset alongside it. A nil id means "from the
 * start" (or, on return, "nothing left").
 */
#define RAWSTOR_PAGINATION_TOKEN_SIZE 16

typedef struct {
    uint8_t bytes[RAWSTOR_PAGINATION_TOKEN_SIZE];
} RawstorPaginationToken;

/**
 * @brief Check whether a pagination token is empty.
 *
 * This function tests if the given @p token represents an empty state,
 * indicating that no more objects are available in the listing operation.
 * An empty token is typically returned by @ref rawstor_location_list when
 * the end of the object list has been reached.
 *
 * The token is considered empty if all its bytes are zero. Callers can
 * zero‑initialize a token before the first invocation of
 * @ref rawstor_location_list and then use this function in a loop to
 * determine when to stop pagination.
 *
 * @param token     Pointer to a RawstorPaginationToken structure to check.
 *                  Must not be NULL.
 *
 * @return Non‑zero (true) if the token is empty (all bytes zero), zero
 *         (false) otherwise.
 *
 * @warning Passing NULL results in undefined behaviour.
 *
 * @see rawstor_location_list
 */
int rawstor_pagination_token_empty(
    const RawstorPaginationToken* token
) RAWSTOR_NOEXCEPT;

int rawstor_initialize(const struct RawstorOpts* opts) RAWSTOR_NOEXCEPT;

void rawstor_terminate(void) RAWSTOR_NOEXCEPT;

/**
 * @brief Ask for the TLS certificate, key and CAs to be read again.
 *
 * The files named by the TLS settings (RAWSTOR_TLS_CERT, RAWSTOR_TLS_KEY,
 * RAWSTOR_TLS_CA and RAWSTOR_TLS_CRL, see docs/configuration.md) are read
 * again before the next connection is made. Connections already established
 * keep the certificate they started with. If a file cannot be read the error
 * is logged and the old settings stay. Does nothing when TLS is not
 * configured.
 *
 * Safe to call from a signal handler, so a service can reload on SIGHUP or
 * SIGUSR1 after a certificate renewal.
 */
void rawstor_tls_request_reload(void) RAWSTOR_NOEXCEPT;

#ifdef __cplusplus
}
#endif

#endif // RAWSTOR_RAWSTOR_H
