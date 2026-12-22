#include "migrate.h"
#include "output.h"

#include "rawio_sync.h"

#include <rawstor.h>

#include <rawstd/exitcode.h>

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
static const char* const interrupted_notice =
    "Interrupted: stopping, giving up the chunks not yet committed (Ctrl-C "
    "again to leave at once)";

int rawstor_cli_migrate(
    const char* target, const char* from, const char* to, int dead
) {
    char shown[4096];
    rawstor_cli_uri_display(target, shown, sizeof(shown));
    char shown_from[4096];
    rawstor_cli_uri_display(from, shown_from, sizeof(shown_from));
    fprintf(
        stderr, "Migrating object %s off %s%s\n", shown, shown_from,
        dead ? " (dead)" : ""
    );

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_target_migrate(
        op.queue, target, from, to, dead, &rawstor_cli_interrupted,
        show_progress, rawstor_cli_op_cb, &op
    );
    ssize_t result =
        rawstor_cli_op_wait_interruptible(&op, sres, interrupted_notice);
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

/* One line an object, rewritten in place on a terminal. */
static void show_drain_progress(uint64_t done, uint64_t total, void* data) {
    (void)data;
    fprintf(
        stderr, "\r%llu/%llu object(s)%s", (unsigned long long)done,
        (unsigned long long)total, done == total ? "\n" : ""
    );
    fflush(stderr);
}

int rawstor_cli_drain(const char* location, const char* from, int dead) {
    char shown[4096];
    rawstor_cli_uri_display(from, shown, sizeof(shown));
    fprintf(stderr, "Draining %s%s\n", shown, dead ? " (dead)" : "");
    /* mds://<account>@host: the listing is the account's own. */
    const char* authority = strstr(location, "://");
    if (authority != NULL) {
        authority += 3;
        const size_t length = strcspn(authority, "/");
        const char* at = memchr(authority, '@', length);
        if (at != NULL) {
            fprintf(
                stderr, "Objects of account %.*s only\n",
                (int)strcspn(authority, ":@"), authority
            );
        }
    }

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_location_drain(
        op.queue, location, from, dead, &rawstor_cli_interrupted,
        show_drain_progress, rawstor_cli_op_cb, &op
    );
    ssize_t result =
        rawstor_cli_op_wait_interruptible(&op, sres, interrupted_notice);
    rawstor_cli_op_destroy(&op);
    if (result == -ENOENT) {
        fprintf(
            stderr,
            "%s is not a location of the topology (`rawstor location list "
            "MDS` prints them)\n",
            shown[0] != '\0' ? shown : "the location"
        );
        return rawstd_exitcode_for_errno(ENOENT);
    }
    if (result < 0) {
        fprintf(
            stderr, "rawstor_location_drain() failed: %s\n",
            strerror((int)-result)
        );
        return rawstd_exitcode_for_errno((int)-result);
    }

    fprintf(stderr, "%zd chunk(s) moved\n", result);

    return EXIT_SUCCESS;
}

int rawstor_cli_mirrors(const char* target, unsigned int width) {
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
        op.queue, target, width, &rawstor_cli_interrupted, show_progress,
        rawstor_cli_op_cb, &op
    );
    ssize_t result =
        rawstor_cli_op_wait_interruptible(&op, sres, interrupted_notice);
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
