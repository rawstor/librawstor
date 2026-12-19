#ifndef RAWSTOR_CLI_RAWIO_SYNC_H
#define RAWSTOR_CLI_RAWIO_SYNC_H

#include <rawstor/list.h>
#include <rawstor/rawio.h>

#include <sys/types.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shared by every cli command that drives one of the now-asynchronous
 * rawstor_target_*()/rawstor_location_*() calls to completion
 * synchronously: a RawIOQueue this whole call owns for its own duration,
 * pumped until the operation's own callback (rawstor_cli_op_cb(), sharing
 * `this` as its `data`) marks it done. */
typedef struct {
    RawIOQueue* queue;
    ssize_t result;
    int done;
    /* Called with each progress percentage by rawstor_cli_op_progress_cb();
     * may be NULL. */
    void (*on_progress)(int percent);
} RawstorCliOp;

/* Creates op->queue. Returns 0 on success, negative errno on failure. */
int rawstor_cli_op_init(RawstorCliOp* op);

void rawstor_cli_op_destroy(RawstorCliOp* op);

/* The int (*)(ssize_t result, void* data) callback every async call in
 * this file is issued with `op` as `data`. */
int rawstor_cli_op_cb(ssize_t result, void* data);

/* The callback of the image calls (export, create from file/object): 0..99
 * is progress, handed to op->on_progress; 100 or a negative errno is the
 * last call, ends the operation and is what rawstor_cli_op_wait() returns. */
int rawstor_cli_op_progress_cb(ssize_t result, void* data);

/* Pumps op->queue until op->done, then returns op->result. `res` is the
 * async call's own synchronous return value (0 if queued, negative on
 * immediate failure -- in which case op->cb never ran, and this returns
 * `res` unchanged without waiting). */
ssize_t rawstor_cli_op_wait(RawstorCliOp* op, int res);

/* Set (counting) by the signal handler on SIGINT and SIGTERM. */
extern volatile int rawstor_cli_interrupted;

/* Like rawstor_cli_op_wait(), for an operation that stops on its own when
 * rawstor_cli_interrupted is set (it was given the flag to watch): a signal
 * does not end the wait, which goes on until the operation has stopped and
 * cleaned up. `notice` is printed once, when the signal is seen. */
ssize_t rawstor_cli_op_wait_interruptible(
    RawstorCliOp* op, int res, const char* notice
);

/* Addressable chunk targets in an owned string list; free with
 * rawstor_string_list_delete(). Returns the count or a negative errno. */
ssize_t rawstor_cli_op_chunks(
    RawstorCliOp* op, const char* target, RawstorStringList** chunks
);

/* The account that owns the object `target` addresses, as a UUID string; empty
 * when it has none. It is recorded with the object's first chunk. Returns 0 or
 * a negative errno. */
int rawstor_cli_op_owner(
    RawstorCliOp* op, const char* target, char* account, size_t account_size
);

#ifdef __cplusplus
}
#endif

#endif /* RAWSTOR_CLI_RAWIO_SYNC_H */
