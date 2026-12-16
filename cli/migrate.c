#include "migrate.h"
#include "output.h"

#include "rawio_sync.h"

#include <rawstor.h>

#include <rawstd/exitcode.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One line a batch, rewritten in place on a terminal. */
static void show_progress(uint64_t done, uint64_t total, void* data) {
    (void)data;
    fprintf(
        stderr, "\r%llu/%llu chunk(s)%s", (unsigned long long)done,
        (unsigned long long)total, done == total ? "\n" : ""
    );
    fflush(stderr);
}

/* A signal only sets rawstor_cli_interrupted, which the run reads: the wait
 * goes on until the operation has stopped and given its plans up. */
static ssize_t wait_interruptible(RawstorCliOp* op, int res) {
    if (res < 0) {
        return res;
    }
    int noted = 0;
    while (!op->done) {
        if (rawstor_cli_interrupted && !noted) {
            fprintf(
                stderr, "Interrupted: stopping, giving up the chunks not yet "
                        "committed (Ctrl-C again to leave at once)\n"
            );
            noted = 1;
        }
        int wres = rawio_wait(op->queue);
        if (wres < 0 && wres != -EINTR) {
            return wres;
        }
    }
    return op->result;
}

int rawstor_cli_migrate(
    const char* target, const char* from, const char* to, unsigned int parallel,
    unsigned int attempts
) {
    char shown[4096];
    rawstor_cli_uri_display(target, shown, sizeof(shown));
    fprintf(stderr, "Migrating object %s off %s\n", shown, from);

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_target_migrate(
        op.queue, target, from, to, parallel, attempts,
        &rawstor_cli_interrupted, show_progress, rawstor_cli_op_cb, &op
    );
    ssize_t result = wait_interruptible(&op, sres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        fprintf(
            stderr, "rawstor_target_migrate() failed: %s\n",
            strerror((int)-result)
        );
        return rawstd_exitcode_for_errno((int)-result);
    }

    fprintf(stderr, "%zd chunk(s) migrated\n", result);

    return EXIT_SUCCESS;
}

int rawstor_cli_mirrors(
    const char* target, unsigned int width, unsigned int parallel,
    unsigned int attempts
) {
    char shown[4096];
    rawstor_cli_uri_display(target, shown, sizeof(shown));
    fprintf(
        stderr, "Giving object %s %u cop%s\n", shown, width,
        width == 1 ? "y" : "ies"
    );

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_target_mirrors(
        op.queue, target, width, parallel, attempts, &rawstor_cli_interrupted,
        show_progress, rawstor_cli_op_cb, &op
    );
    ssize_t result = wait_interruptible(&op, sres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        fprintf(
            stderr, "rawstor_target_mirrors() failed: %s\n",
            strerror((int)-result)
        );
        return rawstd_exitcode_for_errno((int)-result);
    }

    fprintf(stderr, "%zd chunk(s) changed\n", result);

    return EXIT_SUCCESS;
}
