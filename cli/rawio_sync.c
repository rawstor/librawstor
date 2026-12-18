#include "rawio_sync.h"

#include <rawstor.h>

#include <rawstd/uuid.h>

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int rawstor_cli_op_init(RawstorCliOp* op) {
    op->result = 0;
    op->done = 0;
    op->on_progress = NULL;

    /* A rawstor_target_*()/rawstor_location_*() call can fan out across
     * several comma-separated backends concurrently, each needing more
     * than one SQE in flight at once (connect, a background recv-pump
     * registration, the request itself, retry backoff timers, ...) --
     * a too-small queue makes io_uring_get_sqe() return null (ENOBUFS)
     * under perfectly ordinary multi-backend use. 128 is generous
     * headroom for this CLI's own light, one-shot-per-invocation usage
     * (unlike testio's own --queue-size, sized for sustained I/O-depth
     * throughput). */
    return rawio_queue_create(128, &op->queue);
}

void rawstor_cli_op_destroy(RawstorCliOp* op) {
    rawio_queue_delete(op->queue);
}

int rawstor_cli_op_cb(ssize_t result, void* data) {
    RawstorCliOp* op = (RawstorCliOp*)data;
    op->result = result;
    op->done = 1;
    return 0;
}

int rawstor_cli_op_progress_cb(ssize_t result, void* data) {
    RawstorCliOp* op = (RawstorCliOp*)data;
    if (result >= 0 && result < 100) {
        if (op->on_progress != NULL) {
            op->on_progress((int)result);
        }
        return 0;
    }
    return rawstor_cli_op_cb(result, data);
}

ssize_t rawstor_cli_op_wait(RawstorCliOp* op, int res) {
    if (res < 0) {
        return res;
    }

    while (!op->done) {
        int wres = rawio_wait(op->queue);
        if (wres < 0) {
            return wres;
        }
    }

    return op->result;
}

ssize_t rawstor_cli_op_wait_interruptible(
    RawstorCliOp* op, int res, const char* notice
) {
    if (res < 0) {
        return res;
    }

    int noted = 0;
    while (!op->done) {
        if (__atomic_load_n(&rawstor_cli_interrupted, __ATOMIC_RELAXED) &&
            !noted) {
            fprintf(stderr, "\n%s\n", notice);
            noted = 1;
        }
        int wres = rawio_wait(op->queue);
        if (wres < 0 && wres != -EINTR) {
            return wres;
        }
    }

    return op->result;
}

ssize_t rawstor_cli_op_chunks(
    RawstorCliOp* op, const char* target, RawstorStringList** chunks
) {
    *chunks = NULL;
    op->done = 0;
    return rawstor_cli_op_wait(
        op,
        rawstor_target_chunks(op->queue, target, chunks, rawstor_cli_op_cb, op)
    );
}

int rawstor_cli_op_owner(
    RawstorCliOp* op, const char* target, char* account, size_t account_size
) {
    struct RawstorObjectMeta meta;
    memset(&meta, 0, sizeof(meta));
    op->done = 0;
    ssize_t result = rawstor_cli_op_wait(
        op,
        rawstor_target_meta(op->queue, target, &meta, 1, rawstor_cli_op_cb, op)
    );
    if (result < 0) {
        return (int)result;
    }
    struct RawstdUUID owner;
    memcpy(owner.bytes, meta.account_id, sizeof(owner.bytes));
    RawstdUUIDString text;
    rawstd_uuid_to_string(&owner, &text);
    snprintf(account, account_size, "%s", text);
    return 0;
}
