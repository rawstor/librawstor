#include "resolve.h"

#include "output.h"
#include "rawio_sync.h"

#include <rawstor.h>

#include <rawstd/exitcode.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <time.h>
#include <unistd.h>

/* Same buffer-capacity convention as cli/show.c's own MAX_MIRRORS -- one
 * chunk's own mirror count, not the object's own chunk count. */
enum { MAX_MIRRORS = 256 };

/* /dev/urandom rather than arc4random() -- the latter isn't declared
 * until glibc 2.36, older than one of this project's own CI targets
 * (AlmaLinux 9, glibc 2.34), and isn't POSIX either; /dev/urandom exists
 * on both Linux and macOS with no feature-test-macro or glibc-version
 * concerns. Falls back to a PRNG seeded from time+pid if the device
 * can't be read (e.g. a chroot without /dev) -- fine here, since a
 * sync_id only needs to not collide in practice, not be
 * cryptographically unpredictable. Never returns 0 -- that's the
 * "legacy, never synced" sentinel (docs/mirroring.md), not a valid
 * sync_id for an object resolve just declared authoritative. */
static uint64_t random_sync_id(void) {
    uint64_t id = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t n = read(fd, &id, sizeof(id));
        close(fd);
        if (n != (ssize_t)sizeof(id)) {
            id = 0;
        }
    }
    while (id == 0) {
        static int seeded = 0;
        if (!seeded) {
            srandom((unsigned int)time(NULL) ^ (unsigned int)getpid());
            seeded = 1;
        }
        id = ((uint64_t)random() << 32) | (uint64_t)random();
    }
    return id;
}

static int history_contains(const uint64_t* history, size_t n, uint64_t id) {
    for (size_t i = 0; i < n; i++) {
        if (history[i] == id) {
            return 1;
        }
    }
    return 0;
}

static int is_winner(const size_t* winners, size_t num_winners, size_t idx) {
    for (size_t i = 0; i < num_winners; i++) {
        if (winners[i] == idx) {
            return 1;
        }
    }
    return 0;
}

/* Makes one member promise `ballot`: the register's prepare, with a ballot
 * the operator chose above every one the members reported. A member that
 * refuses has seen a higher one meanwhile -- a writer is running -- and the
 * resolve is to be repeated. Returns 0, or a negative errno. */
static int prepare_member(
    const char* target, size_t member, const struct RawstorObjectBallot* ballot
) {
    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        return res;
    }
    struct RawstorObjectMeta meta;
    int sres = rawstor_target_sync_prepare(
        op.queue, target, member, ballot, &meta, rawstor_cli_op_cb, &op
    );
    ssize_t result = rawstor_cli_op_wait(&op, sres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        return (int)result;
    }
    return result == 1 ? 0 : -EAGAIN;
}

/* Decides `config` on one member: the register's accept under `ballot`, the
 * one the member promised. A member that refuses has seen a higher ballot
 * meanwhile, and the resolve is to be repeated. Returns 0, or a negative
 * errno. */
/* `config` with the membership `own` records: the resolve changes the sync
 * set, never the membership, and every copy keeps its own `member` bits. */
static struct RawstorObjectConfig with_own_membership(
    struct RawstorObjectConfig config, const struct RawstorObjectConfig* own
) {
    memcpy(config.revision, own->revision, sizeof(config.revision));
    config.phase = own->phase;
    memcpy(config.plan_id, own->plan_id, sizeof(config.plan_id));
    config.plan_gen = own->plan_gen;
    config.source = own->source;
    config.target = own->target;
    return config;
}

static int accept_config(
    const char* target, size_t member, const struct RawstorObjectBallot* ballot,
    const struct RawstorObjectConfig* config
) {
    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        return res;
    }
    struct RawstorObjectBallot next = {0, 0};
    struct RawstorObjectMeta meta;
    int sres = rawstor_target_sync_accept(
        op.queue, target, member, ballot, &next, config, &meta,
        rawstor_cli_op_cb, &op
    );
    ssize_t result = rawstor_cli_op_wait(&op, sres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        return (int)result;
    }
    return result == 1 ? 0 : -EAGAIN;
}

/* Resolves exactly one chunk: `winners` are positions within that
 * chunk's own real member list -- rawstor_target_meta()'s own per-chunk
 * `result` order, the same one rawstor_target_sync_accept()'s own
 * `member_index` addresses (its own doc comment) -- so an index read
 * off one call names the same member in the other, for an ordinary
 * target and an mds:// one alike. */
static int resolve_chunk(
    const char* target, const size_t* winners, size_t num_winners,
    RawstorCliTable* table
) {
    uint64_t offset;
    int offset_res = rawstor_target_offset(target, &offset);
    if (offset_res < 0) {
        return rawstd_exitcode_for_errno(-offset_res);
    }
    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    struct RawstorObjectMeta metas[MAX_MIRRORS];
    int mres = rawstor_target_meta(
        op.queue, target, metas, MAX_MIRRORS, rawstor_cli_op_cb, &op
    );
    ssize_t result = rawstor_cli_op_wait(&op, mres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        fprintf(
            stderr, "rawstor_target_meta() failed: %s\n", strerror((int)-result)
        );
        return rawstd_exitcode_for_errno((int)-result);
    }
    if (result > MAX_MIRRORS) {
        fprintf(
            stderr,
            "rawstor object resolve: chunk[%llx] has %zd mirrors, more "
            "than this CLI can handle (%d)\n",
            (unsigned long long)offset, result, MAX_MIRRORS
        );
        return EXIT_FAILURE;
    }

    for (size_t i = 0; i < num_winners; i++) {
        if (winners[i] >= (size_t)result) {
            fprintf(
                stderr,
                "--winner %zu is out of range (chunk[%llx] has %zd "
                "mirrors)\n",
                winners[i], (unsigned long long)offset, result
            );
            return EX_USAGE;
        }
        if (metas[winners[i]].member_role == RAWSTOR_MEMBER_WITNESS) {
            fprintf(stderr, "A witness cannot be a data winner\n");
            return EX_USAGE;
        }
        if (metas[winners[i]].state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            fprintf(
                stderr,
                "chunk[%llx]: mirror[%zu] is unreachable; cannot resolve "
                "using it as a winner\n",
                (unsigned long long)offset, winners[i]
            );
            return EXIT_FAILURE;
        }
    }

    /* The mirrors must agree on the membership the resolve keeps. */
    for (ssize_t i = 0; i < result; i++) {
        if (metas[i].state != RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE &&
            !rawstor_object_same_membership(
                &metas[i].config, &metas[winners[0]].config, 0
            )) {
            fprintf(
                stderr,
                "chunk[%llx]: mirror[%zd] records another membership than "
                "mirror[%zu]; resolve cannot choose between them\n",
                (unsigned long long)offset, i, winners[0]
            );
            return rawstd_exitcode_for_errno(EOPNOTSUPP);
        }
    }

    /* The new sync_id must dominate every other reachable mirror's own
     * sync_id (docs/mirroring.md's dominance rule, Object::
     * _reconcile_sync_set() in src/object.cpp): its own ancestors in
     * sync_history must contain each of theirs, or the next open still sees
     * disjoint histories and refuses with -ENOTRECOVERABLE again. This includes
     * every OTHER winner's own current sync_id too, in case they were
     * declared jointly authoritative despite having diverged from each
     * other on paper (e.g. a manually-restored backup copied to more than
     * one member) -- only members left out of --winner get resynced. */
    uint64_t history[RAWSTOR_OBJECT_SYNC_HISTORY - 1] = {0};
    size_t history_len = 0;
    uint64_t max_epoch = 0;
    uint64_t max_ballot = 0;
    int dropped = 0;
    for (ssize_t i = 0; i < result; i++) {
        const struct RawstorObjectMeta* m = &metas[i];
        if (m->state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            continue;
        }
        if (m->config.epoch > max_epoch) {
            max_epoch = m->config.epoch;
        }
        if (m->promised.counter > max_ballot) {
            max_ballot = m->promised.counter;
        }
        if (m->accepted.counter > max_ballot) {
            max_ballot = m->accepted.counter;
        }
        if (is_winner(winners, num_winners, (size_t)i)) {
            continue;
        }
        if (m->config.sync_history[0] == 0 ||
            history_contains(history, history_len, m->config.sync_history[0])) {
            continue;
        }
        if (history_len < RAWSTOR_OBJECT_SYNC_HISTORY - 1) {
            history[history_len++] = m->config.sync_history[0];
        } else {
            dropped++;
        }
    }
    if (dropped > 0) {
        fprintf(
            stderr,
            "warning: chunk[%llx]: %d other mirror sync_id(s) didn't fit "
            "in the new sync_history (capacity %d); those mirrors "
            "will still resync, just not via a recorded ancestry\n",
            (unsigned long long)offset, dropped, RAWSTOR_OBJECT_SYNC_HISTORY - 1
        );
    }

    /* The winners in-sync, every other mirror excluded until its resync. */
    struct RawstorObjectConfig new_config;
    memset(&new_config, 0, sizeof(new_config));
    if (max_epoch >= UINT64_MAX - 1) {
        return rawstd_exitcode_for_errno(EOVERFLOW);
    }
    new_config.epoch = max_epoch + 1;
    new_config.sync_history[0] = random_sync_id();
    memcpy(&new_config.sync_history[1], history, sizeof(history));
    new_config.role = RAWSTOR_OBJECT_MEMBER_IN_SYNC;
    memcpy(
        new_config.user_data, metas[winners[0]].config.user_data,
        sizeof(new_config.user_data)
    );

    /* The operator is the register's only proposer for this one decision:
     * its ballot is above every one any mirror reported. Every reachable
     * mirror promises it before any of them is changed, so that no writer
     * can decide under a lower ballot between the changes below; one that
     * refuses has a writer running, and nothing has been touched yet. */
    if (max_ballot > UINT64_MAX - 2) {
        fprintf(
            stderr,
            "chunk[%llx]: the mirrors' ballots are exhausted; no ballot "
            "above them exists\n",
            (unsigned long long)offset
        );
        return rawstd_exitcode_for_errno(EOVERFLOW);
    }
    struct RawstorObjectBallot ballot;
    ballot.counter = max_ballot + 1;
    ballot.proposer = random_sync_id();
    for (ssize_t i = 0; i < result; ++i) {
        if (metas[i].state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            continue;
        }
        res = prepare_member(target, (size_t)i, &ballot);
        if (res < 0) {
            fprintf(
                stderr,
                "chunk[%llx]: mirror[%zd] did not promise the resolve's "
                "ballot: %s; nothing was changed\n",
                (unsigned long long)offset, i,
                res == -EAGAIN ? "a writer is running, repeat the resolve"
                               : strerror(-res)
            );
            return rawstd_exitcode_for_errno(-res);
        }
    }

    /* Exclude non-winners before establishing the operator's new branch.
     * Failure aborts: an old vote must not endorse an excluded member
     * after the operator's chosen winner is lost. */
    for (ssize_t i = 0; i < result; ++i) {
        if (is_winner(winners, num_winners, (size_t)i) ||
            metas[i].state == RAWSTOR_OBJECT_SYNC_STATE_UNREACHABLE) {
            continue;
        }
        struct RawstorObjectConfig excluded =
            with_own_membership(new_config, &metas[i].config);
        excluded.role = RAWSTOR_OBJECT_MEMBER_EXCLUDED;
        res = accept_config(target, (size_t)i, &ballot, &excluded);
        if (res < 0) {
            fprintf(
                stderr, "Cannot exclude member before resolve: %s\n",
                strerror(-res)
            );
            return rawstd_exitcode_for_errno(-res);
        }
    }

    /* The operator declares the winners consistent. Each accepts HEALING
     * first, then IN_SYNC at a higher epoch, clearing its own LOST mark. */
    struct RawstorObjectConfig heal_config = new_config;
    heal_config.sync_history[0] = metas[winners[0]].config.sync_history[0];
    if (heal_config.sync_history[0] == new_config.sync_history[0]) {
        heal_config.sync_history[0] = 0;
    }
    heal_config.resync_owner = ballot.proposer;
    heal_config.role = RAWSTOR_OBJECT_MEMBER_HEALING;
    new_config.epoch++;
    struct RawstorObjectBallot final_ballot = ballot;
    final_ballot.counter++;
    for (size_t i = 0; i < num_winners; i++) {
        const struct RawstorObjectConfig* own = &metas[winners[i]].config;
        struct RawstorObjectConfig heal = with_own_membership(heal_config, own);
        struct RawstorObjectConfig final_config =
            with_own_membership(new_config, own);
        res = accept_config(target, winners[i], &ballot, &heal);
        if (res >= 0) {
            res =
                accept_config(target, winners[i], &final_ballot, &final_config);
        }
        if (res < 0) {
            fprintf(
                stderr,
                "chunk[%llx]: mirror[%zu]: "
                "rawstor_target_sync_accept() failed: %s\n",
                (unsigned long long)offset, winners[i], strerror(-res)
            );
            return rawstd_exitcode_for_errno(-res);
        }

        /* sync_id in hex, as rawstor object slots and meta_encode()'s on-disk
         * encoding print it; epoch in decimal, as rawstor object slots prints
         * it. */
        char slot_buf[32];
        char old_sync_buf[32];
        char new_sync_buf[32];
        char old_epoch_buf[32];
        char new_epoch_buf[32];
        snprintf(slot_buf, sizeof(slot_buf), "%zu", winners[i]);
        snprintf(
            old_sync_buf, sizeof(old_sync_buf), "%llx",
            (unsigned long long)metas[winners[i]].config.sync_history[0]
        );
        snprintf(
            new_sync_buf, sizeof(new_sync_buf), "%llx",
            (unsigned long long)new_config.sync_history[0]
        );
        snprintf(
            old_epoch_buf, sizeof(old_epoch_buf), "%llu",
            (unsigned long long)metas[winners[i]].config.epoch
        );
        snprintf(
            new_epoch_buf, sizeof(new_epoch_buf), "%llu",
            (unsigned long long)new_config.epoch
        );
        RawstorCliCell cells[] = {
            rawstor_cli_cell_size(offset),
            rawstor_cli_cell_number(slot_buf, winners[i]),
            rawstor_cli_cell_string(old_sync_buf),
            rawstor_cli_cell_string(new_sync_buf),
            rawstor_cli_cell_number(
                old_epoch_buf, metas[winners[i]].config.epoch
            ),
            rawstor_cli_cell_number(new_epoch_buf, new_config.epoch),
        };
        if (rawstor_cli_table_add_row(table, cells) < 0) {
            fprintf(stderr, "Out of memory\n");
            return EXIT_FAILURE;
        }
    }
    fprintf(
        stderr,
        "chunk[%llx]: every other reachable mirror will resync on the "
        "next open.\n",
        (unsigned long long)offset
    );

    return EXIT_SUCCESS;
}

int rawstor_cli_resolve(
    const char* target, const size_t* winners, size_t num_winners,
    const RawstorCliOutput* output
) {
    /* One row per winner of every chunk resolved. */
    static const char* const columns[] = {
        "offset",  "slot",           "previous_sync_id",
        "sync_id", "previous_epoch", "epoch",
    };
    static const enum RawstorCliColumnType types[] = {
        RAWSTOR_CLI_COLUMN_SIZE,   RAWSTOR_CLI_COLUMN_NUMBER,
        RAWSTOR_CLI_COLUMN_STRING, RAWSTOR_CLI_COLUMN_STRING,
        RAWSTOR_CLI_COLUMN_NUMBER, RAWSTOR_CLI_COLUMN_NUMBER,
    };
    RawstorCliTable* table =
        rawstor_cli_table_create("resolved", columns, types, 6);
    if (table == NULL) {
        fprintf(stderr, "Out of memory\n");
        return EXIT_FAILURE;
    }
    /* Rejects a bad --column before any mirror is changed: the report would
     * be lost, and a retry would resolve the chunks again. */
    int check_ret = rawstor_cli_output_check(output, &table, 1);
    if (check_ret != 0) {
        rawstor_cli_table_delete(table);
        return check_ret;
    }

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        rawstor_cli_table_delete(table);
        return rawstd_exitcode_for_errno(-res);
    }

    struct RawstorObjectSpec spec;
    int sres =
        rawstor_target_spec(op.queue, target, &spec, rawstor_cli_op_cb, &op);
    ssize_t result = rawstor_cli_op_wait(&op, sres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        fprintf(
            stderr, "rawstor_target_spec() failed: %s\n", strerror((int)-result)
        );
        rawstor_cli_table_delete(table);
        return rawstd_exitcode_for_errno((int)-result);
    }

    res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        rawstor_cli_table_delete(table);
        return rawstd_exitcode_for_errno(-res);
    }
    RawstorStringList* chunks = NULL;
    ssize_t chunk_count = rawstor_cli_op_chunks(&op, target, &chunks);
    rawstor_cli_op_destroy(&op);
    if (chunk_count < 0) {
        fprintf(
            stderr, "rawstor_target_chunks() failed: %s\n",
            strerror((int)-chunk_count)
        );
        rawstor_cli_table_delete(table);
        return rawstd_exitcode_for_errno((int)-chunk_count);
    }

    int ret = EXIT_SUCCESS;
    size_t resolved = 0;
    for (const char** it = rawstor_string_list_iter(chunks); it != NULL;
         it = rawstor_string_list_next(it)) {
        ret = resolve_chunk(*it, winners, num_winners, table);
        if (ret != EXIT_SUCCESS) {
            break;
        }
        resolved++;
    }
    rawstor_string_list_delete(chunks);

    /* What was resolved before a failure is still worth reporting. */
    if (ret == EXIT_SUCCESS || resolved > 0) {
        int print_ret = rawstor_cli_output_print(output, &table, 1);
        if (ret == EXIT_SUCCESS) {
            ret = print_ret;
        }
    }
    rawstor_cli_table_delete(table);
    return ret;
}
