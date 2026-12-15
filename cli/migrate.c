#include "migrate.h"

#include "rawio_sync.h"

#include <rawstor.h>

#include <rawstd/exitcode.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int rawstor_cli_migrate(
    const char* target, const char* from, const char* to, unsigned int parallel,
    unsigned int attempts
) {
    fprintf(stderr, "Migrating object %s off %s\n", target, from);

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_target_migrate(
        op.queue, target, from, to, parallel, attempts, rawstor_cli_op_cb, &op
    );
    ssize_t result = rawstor_cli_op_wait(&op, sres);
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
    fprintf(
        stderr, "Giving object %s %u cop%s\n", target, width,
        width == 1 ? "y" : "ies"
    );

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_target_mirrors(
        op.queue, target, width, parallel, attempts, rawstor_cli_op_cb, &op
    );
    ssize_t result = rawstor_cli_op_wait(&op, sres);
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
