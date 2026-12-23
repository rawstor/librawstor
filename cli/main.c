#include "chunks.h"
#include "create.h"
#include "create_version.h"
#include "image.h"
#include "info.h"
#include "list.h"
#include "locations.h"
#include "migrate.h"
#include "output.h"
#include "pki.h"
#include "rawio_sync.h"
#include "remove.h"
#include "resize.h"
#include "resolve.h"
#include "show.h"
#include "slots.h"
#include "testio.h"

#include "config.h"

#include <rawstd/exitcode.h>
#include <rawstd/gcc.h>
#include <rawstd/target.h>
#include <rawstd/units.h>
#include <rawstd/uuid.h>

#include <rawstor.h>

#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>

#define DEFAULT_QUEUE_SIZE 4096

static struct RawstorOpts storage_opts = {};
static int storage_initialized = 0;

/* The unit chosen by a global option (one of "bkmgtpe"), 0 for the default;
 * every command that prints sizes starts its output options from it. */
static char global_unit = 0;

static void usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] <command> [command_options]\n"
        "\n"
        "options:\n"
        "  -h, --help            Show this help message and exit\n"
        "  -v, --version         Rawstor version\n"
        "  --insecure            Run without TLS: plaintext, and no peer is "
        "authenticated\n"
        "  -b, --bytes           Show sizes in bytes\n"
        "  -k, --kib             Show sizes in KiB\n"
        "  -m, --mib             Show sizes in MiB\n"
        "  -g, --gib             Show sizes in GiB\n"
        "  -t, --tib             Show sizes in TiB\n"
        "  -p, --pib             Show sizes in PiB\n"
        "  -e, --eib             Show sizes in EiB\n"
        "                        Without a unit option, sizes are shown in "
        "a compact\n"
        "                        unit (`location info` rounds to a "
        "human-readable "
        "one, a rounded\n"
        "                        value is prefixed with '~'). A unit "
        "applies to --format\n"
        "                        table and value; json always has bytes.\n"
        "                        Sizes are bytes without a unit suffix, "
        "here and in\n"
        "                        arguments such as --size.\n"
        "\n"
        "command:\n"
        "  location              Show information about a location\n"
        "  object                Work with rawstor objects\n"
        "  pki                   Issue the certificates TLS needs\n"
        "  testio                Test rawstor IO routines\n"
        "  version               Work with versions of an object\n"
        "\n"
        "shorthand:\n"
        "  copy(cp)              = object copy\n"
        "  create                = object create\n"
        "  info                  = location info\n"
        "  list(ls)              = object list\n"
        "  remove(rm)            = object remove\n"
        "  show                  = object show\n"
        "\n"
        "Run `rawstor <command> --help` to list a command's subcommands and "
        "`rawstor <command> <subcommand> --help` to show its usage.\n"
    );
};

static void object_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object <subcommand> "
        "[command_options]\n"
        "\n"
        "subcommand:\n"
        "  chunks                List an object's chunks\n"
        "  copy(cp)              Create an object as a copy of another "
        "object or version\n"
        "  create                Create rawstor object\n"
        "  export                Write an object to a file\n"
        "  import                Create an object from a file\n"
        "  list(ls)              List rawstor objects\n"
        "  migrate               Move an mds:// object off a location\n"
        "  mirrors               Change the number of copies of an mds:// "
        "object\n"
        "  remove(rm)            Remove rawstor object\n"
        "  resize                Grow an mds:// object\n"
        "  resolve               Resolve a mirrored object's split brain\n"
        "  show                  Show rawstor object\n"
        "  slots                 List the member slots of an object's "
        "chunks\n"
        "  transfer              Make another account the owner of an "
        "object\n"
        "\n"
        "An object is addressed as TARGET, a version of it as "
        "TARGET/VERSION_ID\n"
        "(see `rawstor version`); `rawstor object` takes only the "
        "former, except chunks\n"
        "and slots, which take either.\n"
        "\n"
        "Wherever a TARGET is expected, `LOCATION UUID` works too (the "
        "UUID is appended\n"
        "to every URI of LOCATION), and a bare UUID takes LOCATION from "
        "the\n"
        "RAWSTOR_LOCATION environment variable.\n"
        "\n"
        "Run `rawstor object <subcommand> --help` to show its usage.\n"
    );
}

static void version_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] version <subcommand> "
        "[command_options]\n"
        "\n"
        "subcommand:\n"
        "  create                Create a version of an object\n"
        "  export                Write a version to a file\n"
        "  list(ls)              List an object's versions\n"
        "  remove(rm)            Remove a version\n"
        "  show                  Show a version\n"
        "\n"
        "A version is addressed as TARGET/VERSION_ID, as printed by "
        "`rawstor version\n"
        "create` and `rawstor version list`; `show` and `remove` take only "
        "such a target.\n"
        "\n"
        "Run `rawstor version <subcommand> --help` to show its usage.\n"
    );
}

/* 1 when `target` names an object, 0 when it is only a location, -errno when
 * that cannot be told. */
static int names_object(const char* target) {
    char uuid[64];
    char version_id[64];
    int res = rawstor_cli_target_ids(
        target, uuid, sizeof(uuid), version_id, sizeof(version_id)
    );
    if (res == -EINVAL) {
        return 0;
    }
    return res < 0 ? res : 1;
}

/* What a command may be given: the address of an object, or of a version of
 * it (TARGET/VERSION_ID). */
enum TargetType {
    TARGET_OBJECT,
    TARGET_VERSION,
};

/* Rejects a TARGET of the other type before anything is done to it. */
static int check_target_type(const char* target, enum TargetType type) {
    char uuid[64];
    char version_id[64];
    int res = rawstor_cli_target_ids(
        target, uuid, sizeof(uuid), version_id, sizeof(version_id)
    );
    if (res < 0) {
        fprintf(stderr, "Invalid target: %s: %s\n", target, strerror(-res));
        return res == -EINVAL ? EX_USAGE : EX_OSERR;
    }
    int is_version = version_id[0] != '\0';
    if (type == TARGET_OBJECT && is_version) {
        fprintf(
            stderr,
            "%s names a version, not an object; use `rawstor version`\n", target
        );
        return EX_USAGE;
    }
    if (type == TARGET_VERSION && !is_version) {
        fprintf(
            stderr,
            "%s names an object, not a version (TARGET/VERSION_ID); use "
            "`rawstor object`\n",
            target
        );
        return EX_USAGE;
    }
    return 0;
}

static void version(void) {
    fprintf(stdout, "Rawstor CLI " PACKAGE_VERSION "\n");
}

volatile int rawstor_cli_interrupted = 0;
/* Set by the commands that stop cleanly on the first signal. */
static volatile int stop_on_second_signal = 0;

static void sact_handler(int RAWSTD_UNUSED s) {
    /* A handler may run on any thread, two at once. */
    int signals =
        __atomic_add_fetch(&rawstor_cli_interrupted, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&stop_on_second_signal, __ATOMIC_RELAXED) &&
        signals > 1) {
        _exit(128 + SIGINT);
    }
}

/* Called by storage commands after parsing and validating their arguments. */
static int initialize_storage(void) {
    struct sigaction sact = {.sa_handler = sact_handler};
    sigemptyset(&sact.sa_mask);
    if (sigaction(SIGINT, &sact, NULL) == -1) {
        int errsv = errno;
        errno = 0;
        fprintf(
            stderr, "Failed to register SIGINT handler: %s\n", strerror(errsv)
        );
        return rawstd_exitcode_for_errno(errsv);
    }
    if (sigaction(SIGTERM, &sact, NULL) == -1) {
        int errsv = errno;
        errno = 0;
        fprintf(
            stderr, "Failed to register SIGTERM handler: %s\n", strerror(errsv)
        );
        return rawstd_exitcode_for_errno(errsv);
    }

    int res = rawstor_initialize(&storage_opts);
    if (res) {
        fprintf(stderr, "rawstor_initialize() failed: %s\n", strerror(-res));
        // rawstor_initialize() fails with EINVAL only on invalid
        // configuration.
        return res == -EINVAL ? EX_CONFIG : rawstd_exitcode_for_errno(-res);
    }

    storage_initialized = 1;
    return EXIT_SUCCESS;
}

static char* resolved_target = NULL;

/* Takes the TARGET positional argument at optind into *target: a target as
 * is, `LOCATION UUID` (consumes two arguments), or a bare `UUID` resolved
 * against RAWSTOR_LOCATION. Returns 0, or EX_USAGE. */
static int take_target(int argc, char** argv, char** target) {
    int consumed = 0;
    char* resolved = rawstd_target_resolve(
        argv[optind], optind + 1 < argc ? argv[optind + 1] : NULL, &consumed
    );
    if (resolved == NULL) {
        if (errno == ENOENT) {
            fprintf(
                stderr,
                "%s is an object id: location required (set "
                "RAWSTOR_LOCATION or pass LOCATION UUID)\n",
                argv[optind]
            );
        } else {
            fprintf(stderr, "Failed to resolve target: %s\n", strerror(errno));
        }
        return EX_USAGE;
    }
    free(resolved_target);
    resolved_target = resolved;
    *target = resolved;
    optind += consumed;
    return 0;
}

/* The object policy options `create` and `import` share: --mirrors,
 * --failure-domain and --stripe-width, each NULL when not given. Returns 0,
 * or EX_USAGE after saying what is wrong. */
static int parse_policy(
    const char* mirrors_arg, const char* failure_domain_arg,
    const char* stripe_width_arg, unsigned int* mirrors,
    unsigned int* failure_domain, uint64_t* stripe_width
) {
    {
        char* endptr = NULL;
        errno = 0;
        unsigned long parsed_mirrors = strtoul(mirrors_arg, &endptr, 10);
        if (errno != 0 || endptr == mirrors_arg || *endptr != '\0') {
            fprintf(stderr, "Invalid mirrors value: %s\n", mirrors_arg);
            return EX_USAGE;
        }
        if (parsed_mirrors == 0) {
            fprintf(stderr, "mirrors must be greater than 0\n");
            return EX_USAGE;
        }
        if (parsed_mirrors > UINT8_MAX) {
            fprintf(stderr, "mirrors value too large: %s\n", mirrors_arg);
            return EX_USAGE;
        }
        *mirrors = (unsigned int)parsed_mirrors;
    }

    *failure_domain = RAWSTOR_OBJ_DOMAIN_DEFAULT;
    if (failure_domain_arg != NULL) {
        if (strcmp(failure_domain_arg, "dc") == 0) {
            *failure_domain = RAWSTOR_OBJ_DOMAIN_DC;
        } else if (strcmp(failure_domain_arg, "row") == 0) {
            *failure_domain = RAWSTOR_OBJ_DOMAIN_ROW;
        } else if (strcmp(failure_domain_arg, "rack") == 0) {
            *failure_domain = RAWSTOR_OBJ_DOMAIN_RACK;
        } else if (strcmp(failure_domain_arg, "server") == 0) {
            *failure_domain = RAWSTOR_OBJ_DOMAIN_SERVER;
        } else if (strcmp(failure_domain_arg, "ost") == 0) {
            *failure_domain = RAWSTOR_OBJ_DOMAIN_OST;
        } else {
            fprintf(
                stderr, "Invalid failure-domain value: %s\n", failure_domain_arg
            );
            return EX_USAGE;
        }
    }

    *stripe_width = 0;
    if (stripe_width_arg != NULL) {
        char* endptr = NULL;
        errno = 0;
        unsigned long long parsed_stripe_width =
            strtoull(stripe_width_arg, &endptr, 10);
        if (errno != 0 || endptr == stripe_width_arg || *endptr != '\0') {
            fprintf(
                stderr, "Invalid stripe-width value: %s\n", stripe_width_arg
            );
            return EX_USAGE;
        }
        *stripe_width = (uint64_t)parsed_stripe_width;
    }

    return 0;
}

static void command_create_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object create LOCATION [-u UUID] "
        "[command_options]\n"
        "       rawstor [options] object create -t TARGET [command_options]\n"
        "\n"
        "create by location (backend list, optional UUID):\n"
        "  LOCATION              Comma-separated list of rawstor backend "
        "locations.\n"
        "                        If omitted, falls back to the "
        "RAWSTOR_LOCATION environment variable.\n"
        "                        If -u is omitted, a random UUIDv7 is "
        "generated.\n"
        "                        The account LOCATION names as user "
        "information\n"
        "                        (mds://account@host) owns the object, and "
        "the default\n"
        "                        account when it names none.\n"
        "  -u, --uuid UUID       Explicit UUID for the object (only valid "
        "when creating by location).\n"
        "\n"
        "create by target (pre-formatted targets with embedded UUID):\n"
        "  -t, --target TARGET   Comma-separated list of rawstor backend "
        "targets.\n"
        "                        Each target must include the UUID, e.g. "
        "ost://host/uuid.\n"
        "\n"
        "With N data copies and N+1 locations, the last is a witness "
        "(even N only).\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and exit\n"
        "  -m, --mirrors N       Number of mirrors (copies per chunk, "
        "0 < N <= 255).\n"
        "                        Required. Normally the entry count of a "
        "comma-separated\n"
        "                        LOCATION/TARGET; recorded on every copy as "
        "is.\n"
        "  -s, --size SIZE       Object size in bytes, or with a unit "
        "suffix (K, M, G,\n"
        "                        T, P, E). Examples: 4096, 10G, 5M, 2T.\n"
        "  --chunk-size SIZE     Chunk size like --size, power of "
        "two;\n"
        "                        SIZE must be a multiple of it.\n"
        "                        With LOCATION: splits the object into "
        "size /\n"
        "                        chunk-size chunks, each mirrored across "
        "every entry.\n"
        "                        With TARGET: sizes the chunks the target "
        "already names.\n"
        "                        Required for mds://.\n"
        "                        Default: one chunk spans the whole "
        "object.\n"
        "\n"
        "chunk placement (mds:// only -- docs/mds.md; an error otherwise):\n"
        "  --failure-domain LEVEL  Placement failure domain: dc, row, "
        "rack,\n"
        "                        server (default), ost.\n"
        "  --stripe-width K      0 = spread every chunk across the "
        "cluster\n"
        "                        (default), 1 = object-local, K = spread "
        "across K\n"
        "                        OSTs.\n"
        "\n"
        "output (stdout; progress goes to stderr):\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
};

static int command_create(int argc, char** argv) {
    const char* optstring = "hm:s:t:u:";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"mirrors", required_argument, NULL, 'm'},
        {"size", required_argument, NULL, 's'},
        {"target", required_argument, NULL, 't'},
        {"uuid", required_argument, NULL, 'u'},
        {"chunk-size", required_argument, NULL, 'C'},
        {"failure-domain", required_argument, NULL, 'F'},
        {"stripe-width", required_argument, NULL, 'K'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    const char* location_arg = NULL;
    const char* mirrors_arg = NULL;
    const char* size_arg = NULL;
    const char* target_arg = NULL;
    const char* uuid_arg = NULL;
    const char* chunk_size_arg = NULL;
    const char* failure_domain_arg = NULL;
    const char* stripe_width_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_create_usage();
            return EXIT_SUCCESS;

        case 'm':
            mirrors_arg = optarg;
            break;

        case 's':
            size_arg = optarg;
            break;

        case 't':
            target_arg = optarg;
            break;

        case 'u':
            uuid_arg = optarg;
            break;

        case 'C':
            chunk_size_arg = optarg;
            break;

        case 'F':
            failure_domain_arg = optarg;
            break;

        case 'K':
            stripe_width_arg = optarg;
            break;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (target_arg == NULL && optind < argc) {
        location_arg = argv[optind];
        optind++;
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (location_arg == NULL && target_arg == NULL) {
        location_arg = getenv("RAWSTOR_LOCATION");
    }

    if (size_arg == NULL) {
        fprintf(stderr, "size required\n");
        return EX_USAGE;
    }

    if (mirrors_arg == NULL) {
        fprintf(stderr, "mirrors required\n");
        return EX_USAGE;
    }

    if (location_arg != NULL && target_arg != NULL) {
        fprintf(stderr, "location and target are mutually exclusive\n");
        return EX_USAGE;
    }

    if (target_arg != NULL && uuid_arg != NULL) {
        fprintf(stderr, "Unexpected argument: uuid\n");
        return EX_USAGE;
    }

    if (uuid_arg != NULL && location_arg == NULL) {
        fprintf(stderr, "uuid argument requires location\n");
        return EX_USAGE;
    }

    if (location_arg == NULL && target_arg == NULL) {
        fprintf(stderr, "location or target required\n");
        return EX_USAGE;
    }

    // Placement is the MDS's own job: no other backend has anything to
    // apply these to, so asking for them there is a mistake, not a no-op.
    const char* dest = target_arg != NULL ? target_arg : location_arg;
    if ((failure_domain_arg != NULL || stripe_width_arg != NULL) &&
        strncmp(dest, "mds://", strlen("mds://")) != 0) {
        fprintf(
            stderr, "--failure-domain/--stripe-width are only valid for "
                    "mds://\n"
        );
        return EX_USAGE;
    }

    uint64_t size = 0;
    int res = rawstd_size_to_bytes(size_arg, &size);
    if (res < 0) {
        fprintf(
            stderr, "Failed to parse units: %s\nError: %s\n", size_arg,
            strerror(-res)
        );
        return EX_USAGE;
    }

    uint64_t chunk_size = 0;
    if (chunk_size_arg != NULL) {
        int cres = rawstd_size_to_bytes(chunk_size_arg, &chunk_size);
        if (cres < 0) {
            fprintf(
                stderr, "Failed to parse units: %s\nError: %s\n",
                chunk_size_arg, strerror(-cres)
            );
            return EX_USAGE;
        }
    }

    unsigned int mirrors;
    unsigned int failure_domain;
    uint64_t stripe_width;
    int policy = parse_policy(
        mirrors_arg, failure_domain_arg, stripe_width_arg, &mirrors,
        &failure_domain, &stripe_width
    );
    if (policy != 0) {
        return policy;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    if (target_arg != NULL) {
        return rawstor_cli_create(
            target_arg, size, chunk_size, mirrors, failure_domain, stripe_width,
            &output_arg
        );
    } else {
        return rawstor_cli_create_at(
            location_arg, uuid_arg, size, chunk_size, mirrors, failure_domain,
            stripe_width, &output_arg
        );
    }
}

static void command_export_usage(enum TargetType type) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] %s export TARGET FILE\n"
        "\n"
        "Writes %s to FILE (created or truncated). A regular file is "
        "written\n"
        "sparse: blocks that read as zero become holes. A block device "
        "gets every\n"
        "block.\n"
        "\n"
        "Nothing coordinates with other users of the object: the live "
        "version of\n"
        "an object some client has open is read as the storage holds it. "
        "Export a\n"
        "version (`rawstor version export`) for a consistent point.\n"
        "\n"
        "Ctrl-C stops the export, leaving FILE incomplete. Ctrl-C again "
        "leaves at once.\n"
        "\n"
        "  TARGET                %s\n"
        "  FILE                  Destination file.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and exit\n"
        "  -f, --force           Read from the reachable mirror members even "
        "below\n"
        "                        quorum, as they are: the result may miss "
        "writes an\n"
        "                        unreachable member took.\n",
        type == TARGET_VERSION ? "version" : "object",
        type == TARGET_VERSION ? "a version of an object" : "an object",
        type == TARGET_VERSION ? "A target naming a bound version, "
                                 "TARGET/VERSION_ID."
                               : "The object."
    );
}

static int command_export(int argc, char** argv, enum TargetType type) {
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"force", no_argument, NULL, 'f'},
        {},
    };

    int force = 0;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, "hf", longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_export_usage(type);
            return EXIT_SUCCESS;

        case 'f':
            force = 1;
            break;

        default:
            return EX_USAGE;
        }
    }

    char* target = NULL;
    if (optind < argc) {
        int tres = take_target(argc, argv, &target);
        if (tres != 0) {
            return tres;
        }
    }
    if (target == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }
    if (optind >= argc) {
        fprintf(stderr, "file required\n");
        return EX_USAGE;
    }
    const char* path = argv[optind++];
    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    int checked = check_target_type(target, type);
    if (checked != 0) {
        return checked;
    }

    __atomic_store_n(&stop_on_second_signal, 1, __ATOMIC_RELAXED);
    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_export(target, path, force);
}

/* `object import TARGET FILE` and `object copy SOURCE TARGET` create an
 * object from a file or from another object (version); they share every
 * option. */
enum ImageSourceType {
    IMAGE_FROM_FILE,
    IMAGE_FROM_OBJECT,
};

/* How `object import` and `object copy` name the object they create: the same
 * ways as `object create`. */
#define NEW_OBJECT_USAGE                                                       \
    "create the new object by location (optional UUID):\n"                     \
    "  LOCATION              Comma-separated list of rawstor backend "         \
    "locations.\n"                                                             \
    "                        If omitted, falls back to the RAWSTOR_LOCATION "  \
    "environment variable.\n"                                                  \
    "                        If -u is omitted, a random UUIDv7 is "            \
    "generated.\n"                                                             \
    "  -u, --uuid UUID       Explicit UUID for the object (only valid when "   \
    "creating by location).\n"                                                 \
    "\n"                                                                       \
    "create the new object by target (pre-formatted, with embedded UUID):\n"   \
    "  -t, --target TARGET   Comma-separated list of rawstor backend "         \
    "targets,\n"                                                               \
    "                        each including the UUID, e.g. ost://host/uuid.\n" \
    "\n"

static void command_image_create_usage(enum ImageSourceType type) {
    if (type == IMAGE_FROM_FILE) {
        fprintf(
            stdout,
            "Rawstor CLI " PACKAGE_VERSION "\n"
            "\n"
            "usage: rawstor [options] object import [LOCATION] FILE [-u "
            "UUID] -m N [command_options]\n"
            "       rawstor [options] object import -t TARGET FILE -m N "
            "[command_options]\n"
            "\n"
            "Creates a new object and fills it from a file. If anything "
            "fails once the\n"
            "object exists, or Ctrl-C stops the command, it is removed "
            "again. Ctrl-C\n"
            "again leaves at once.\n"
            "\n"
            "  FILE                  Source: a regular file or a block "
            "device.\n"
            "\n" NEW_OBJECT_USAGE
        );
    } else {
        fprintf(
            stdout,
            "Rawstor CLI " PACKAGE_VERSION "\n"
            "\n"
            "usage: rawstor [options] object copy(cp) SOURCE [LOCATION] "
            "[-u UUID] -m N [command_options]\n"
            "       rawstor [options] object copy(cp) SOURCE -t TARGET -m N "
            "[command_options]\n"
            "\n"
            "Creates a new object as a copy of another object or of one of "
            "its versions.\n"
            "If anything fails once the new object exists, or Ctrl-C stops "
            "the command,\n"
            "it is removed again. Ctrl-C again leaves at once.\n"
            "\n"
            "  SOURCE                An object, or a version of one "
            "(TARGET/VERSION_ID). It may\n"
            "                        live on another location or backend. "
            "Copy a version for a\n"
            "                        consistent point of an object in use: "
            "the live version is\n"
            "                        read as the storage holds it, and "
            "nothing coordinates with\n"
            "                        clients that have it open.\n"
            "SOURCE is spelled as a target, as `LOCATION UUID`, or as a "
            "bare UUID under\n"
            "RAWSTOR_LOCATION.\n"
            "\n" NEW_OBJECT_USAGE
        );
    }
    fprintf(
        stdout,
        "command options:\n"
        "  -h, --help            Show this help message and exit\n"
        "  -m, --mirrors N       Number of mirrors (copies per chunk, "
        "0 < N <= 255).\n"
        "                        Required; nothing is inherited from the "
        "source.\n"
        "  -s, --size SIZE       Object size in bytes, or with a unit "
        "suffix (K, M, G,\n"
        "                        T, P, E). Default: the size of the "
        "source. A larger\n"
        "                        size pads with zeros; a smaller one is an "
        "error.\n"
        "  --chunk-size SIZE     Chunk size like --size, power of two. "
        "Required for\n"
        "                        mds://, whose objects are whole chunks: "
        "a size left to\n"
        "                        the source is rounded up to it (zeros), an "
        "explicit --size\n"
        "                        must be a multiple of it.\n"
        "\n"
        "chunk placement (mds:// only -- docs/mds.md; an error otherwise):\n"
        "  --failure-domain LEVEL  dc, row, rack, server (default), ost.\n"
        "  --stripe-width K      0 = spread across the cluster (default), "
        "1 = object-local,\n"
        "                        K = spread across K OSTs.\n"
        "\n"
        "output (stdout; progress goes to stderr):\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
}

static int
command_image_create(int argc, char** argv, enum ImageSourceType type) {
    const char* optstring = "hm:s:t:u:";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"mirrors", required_argument, NULL, 'm'},
        {"size", required_argument, NULL, 's'},
        {"target", required_argument, NULL, 't'},
        {"uuid", required_argument, NULL, 'u'},
        {"chunk-size", required_argument, NULL, 'C'},
        {"failure-domain", required_argument, NULL, 'F'},
        {"stripe-width", required_argument, NULL, 'K'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    const char* mirrors_arg = NULL;
    const char* size_arg = NULL;
    const char* target_arg = NULL;
    const char* uuid_arg = NULL;
    const char* chunk_size_arg = NULL;
    const char* failure_domain_arg = NULL;
    const char* stripe_width_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_image_create_usage(type);
            return EXIT_SUCCESS;

        case 't':
            target_arg = optarg;
            break;

        case 'u':
            uuid_arg = optarg;
            break;

        case 'm':
            mirrors_arg = optarg;
            break;

        case 's':
            size_arg = optarg;
            break;

        case 'C':
            chunk_size_arg = optarg;
            break;

        case 'F':
            failure_domain_arg = optarg;
            break;

        case 'K':
            stripe_width_arg = optarg;
            break;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    /* import: [TARGET] FILE. copy: SOURCE [TARGET], in the order of cp(1).
     * Without a TARGET -- or with only a LOCATION -- the new object gets a
     * generated id, under RAWSTOR_LOCATION when no location is named. */
    char* source = NULL;
    char* target = NULL;
    const char* location = NULL;
    const char* file = NULL;
    int ret = EX_USAGE;
    int end = argc;
    if (type == IMAGE_FROM_OBJECT) {
        if (optind >= argc) {
            fprintf(stderr, "source required\n");
            return EX_USAGE;
        }
        char* resolved = NULL;
        int tres = take_target(argc, argv, &resolved);
        if (tres != 0) {
            return tres;
        }
        /* take_target() keeps one resolved target at a time. */
        source = strdup(resolved);
        if (source == NULL) {
            fprintf(stderr, "Out of memory\n");
            return EXIT_FAILURE;
        }
    } else {
        if (optind >= argc) {
            fprintf(stderr, "file required\n");
            return EX_USAGE;
        }
        end = argc - 1;
        file = argv[end];
    }
    if (optind < end) {
        int tres = take_target(end, argv, &target);
        if (tres != 0) {
            ret = tres;
            goto done;
        }
    }
    if (optind < end) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        goto done;
    }
    /* The same ways to name the new object as `object create`: -t TARGET, or
     * a LOCATION (RAWSTOR_LOCATION when none is given) with an optional
     * -u UUID; a generated UUID when there is none. A target spelled as a
     * positional argument works too. */
    if (target_arg != NULL) {
        if (target != NULL) {
            fprintf(stderr, "location and target are mutually exclusive\n");
            goto done;
        }
        if (uuid_arg != NULL) {
            fprintf(stderr, "Unexpected argument: uuid\n");
            goto done;
        }
        target = (char*)target_arg;
    }

    int named = target != NULL ? names_object(target) : 0;
    if (named < 0) {
        fprintf(stderr, "%s: %s\n", target, strerror(-named));
        ret = EX_OSERR;
        goto done;
    }
    if (target_arg != NULL && !named) {
        fprintf(stderr, "target must include the UUID: %s\n", target_arg);
        goto done;
    }
    if (!named) {
        /* A location -- the one given, or RAWSTOR_LOCATION -- and an id
         * generated unless -u names one. */
        location = target != NULL ? target : getenv("RAWSTOR_LOCATION");
        if (location == NULL || location[0] == '\0') {
            fprintf(
                stderr, "location required (set RAWSTOR_LOCATION or pass "
                        "LOCATION)\n"
            );
            goto done;
        }
        target = NULL;
        if (uuid_arg != NULL) {
            struct RawstdUUID id;
            if (rawstd_uuid_from_string(&id, uuid_arg) < 0 ||
                rawstd_uuid_is_nil(&id)) {
                fprintf(stderr, "Invalid uuid: %s\n", uuid_arg);
                goto done;
            }
        }
    } else if (uuid_arg != NULL) {
        fprintf(stderr, "uuid argument requires location\n");
        goto done;
    }
    if (mirrors_arg == NULL) {
        fprintf(stderr, "mirrors required\n");
        goto done;
    }

    /* The new object is `target`, or one at `location`. */
    const char* dest = target != NULL ? target : location;
    if ((failure_domain_arg != NULL || stripe_width_arg != NULL) &&
        strncmp(dest, "mds://", strlen("mds://")) != 0) {
        fprintf(
            stderr, "--failure-domain/--stripe-width are only valid for "
                    "mds://\n"
        );
        goto done;
    }

    if (target != NULL) {
        int checked = check_target_type(target, TARGET_OBJECT);
        if (checked != 0) {
            ret = checked;
            goto done;
        }
    }

    uint64_t size = 0;
    if (size_arg != NULL) {
        int res = rawstd_size_to_bytes(size_arg, &size);
        if (res < 0) {
            fprintf(
                stderr, "Failed to parse units: %s\nError: %s\n", size_arg,
                strerror(-res)
            );
            goto done;
        }
    }

    uint64_t chunk_size = 0;
    if (chunk_size_arg != NULL) {
        int cres = rawstd_size_to_bytes(chunk_size_arg, &chunk_size);
        if (cres < 0) {
            fprintf(
                stderr, "Failed to parse units: %s\nError: %s\n",
                chunk_size_arg, strerror(-cres)
            );
            goto done;
        }
    }

    unsigned int mirrors;
    unsigned int failure_domain;
    uint64_t stripe_width;
    int policy = parse_policy(
        mirrors_arg, failure_domain_arg, stripe_width_arg, &mirrors,
        &failure_domain, &stripe_width
    );
    if (policy != 0) {
        ret = policy;
        goto done;
    }

    __atomic_store_n(&stop_on_second_signal, 1, __ATOMIC_RELAXED);
    ret = initialize_storage();
    if (ret != EXIT_SUCCESS) {
        goto done;
    }

    ret = rawstor_cli_import(
        target, location, uuid_arg, file, source, size, chunk_size, mirrors,
        failure_domain, stripe_width, &output_arg
    );

done:
    free(source);
    return ret;
}

static int command_import(int argc, char** argv) {
    return command_image_create(argc, argv, IMAGE_FROM_FILE);
}

static int command_copy(int argc, char** argv) {
    return command_image_create(argc, argv, IMAGE_FROM_OBJECT);
}

static void command_remove_usage(enum TargetType type) {
    if (type == TARGET_VERSION) {
        fprintf(
            stdout,
            "Rawstor CLI " PACKAGE_VERSION "\n"
            "\n"
            "usage: rawstor [options] version remove(rm) TARGET "
            "[command_options]\n"
            "\n"
            "  TARGET                A target naming a bound version, as "
            "printed by\n"
            "                        `rawstor version create`, e.g. "
            "ost://host:port/<uuid>/<version_id>.\n"
            "                        For an mds:// TARGET, the MDS "
            "unregisters it first\n"
            "                        (no new readers); the per-member "
            "destroy is\n"
            "                        best-effort on whichever members still "
            "resolve.\n"
            "\n"
            "command options:\n"
            "  -h, --help            Show this help message and exit\n"
        );
        return;
    }
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object remove(rm) TARGET "
        "[command_options]\n"
        "\n"
        "  TARGET                A target naming an object. A version "
        "(TARGET/VERSION_ID)\n"
        "                        is removed by `rawstor version remove`.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and exit\n"
    );
};

static int command_remove(int argc, char** argv, enum TargetType type) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {},
    };

    char* target_arg = NULL;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_remove_usage(type);
            return EXIT_SUCCESS;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int checked = check_target_type(target_arg, type);
    if (checked != 0) {
        return checked;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_remove(target_arg, type == TARGET_VERSION);
}

static int positional_args(int argc, char** argv, char** args, int max) {
    int n = 0;
    while (optind < argc) {
        if (n == max) {
            fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
            return EX_USAGE;
        }
        args[n++] = argv[optind++];
    }
    return 0;
}

/* The location to use: `arg`, or RAWSTOR_LOCATION. */
static const char* location_or_default(const char* arg) {
    if (arg == NULL) {
        arg = getenv("RAWSTOR_LOCATION");
    }
    if (arg == NULL) {
        fprintf(stderr, "location required\n");
    }
    return arg;
}

static void command_migrate_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object migrate TARGET --from LOCATION "
        "[command_options]\n"
        "\n"
        "Moves the slots of an mds:// object off a location, chunk by chunk,\n"
        "while the object stays open and writable. The command can be run "
        "again\n"
        "after it was killed: it takes up what the first run left.\n"
        "\n"
        "  TARGET                An mds://host:port/<id> target.\n"
        "  --from LOCATION       URI of the location the object leaves, as "
        "`rawstor\n"
        "                        location list` prints it.\n"
        "\n"
        "command options:\n"
        "  --to LOCATION         URI of the location it goes to; placed by "
        "the MDS\n"
        "                        if omitted.\n"
        "  --dead                The --from location is gone for good: its "
        "copies are\n"
        "                        never asked, read or released, and a chunk "
        "whose\n"
        "                        other members are not a majority of its "
        "voters is\n"
        "                        left as it is and reported.\n"
        "\n"
        "Ctrl-C stops the run: no chunk is started, the chunks not yet "
        "committed are\n"
        "given up and the others finished; a chunk that cannot be is logged "
        "and left\n"
        "for another run. Ctrl-C again leaves at once.\n"
        "  -h, --help            Show this help message and exit\n"
    );
};

static int command_migrate(int argc, char** argv) {
    enum { opt_from = 1000, opt_to, opt_dead };
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"from", required_argument, NULL, opt_from},
        {"to", required_argument, NULL, opt_to},
        {"dead", no_argument, NULL, opt_dead},
        {},
    };

    char* target_arg = NULL;
    const char* from_arg = NULL;
    const char* to_arg = NULL;
    int dead = 0;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_migrate_usage();
            return EXIT_SUCCESS;

        case opt_from:
            from_arg = optarg;
            break;

        case opt_to:
            to_arg = optarg;
            break;

        case opt_dead:
            dead = 1;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    if (from_arg == NULL) {
        fprintf(stderr, "--from required\n");
        return EX_USAGE;
    }

    __atomic_store_n(&stop_on_second_signal, 1, __ATOMIC_RELAXED);
    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_migrate(target_arg, from_arg, to_arg, dead);
}

static void command_mirrors_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object mirrors TARGET WIDTH "
        "[command_options]\n"
        "\n"
        "Gives every chunk of an mds:// object WIDTH data copies, chunk by "
        "chunk,\n"
        "while the object stays open and writable. The witness follows "
        "the\n"
        "parity of the width. A run that fails or is stopped with chunks "
        "still to be\n"
        "changed gives the change up, so the object keeps the width it "
        "had.\n"
        "\n"
        "  TARGET                An mds://host:port/<id> target.\n"
        "  WIDTH                 The number of data copies (1 to 255).\n"
        "\n"
        "Ctrl-C stops the run: no chunk is started, the chunks not yet "
        "committed are\n"
        "given up and the others finished; a chunk that cannot be is logged "
        "and left\n"
        "for another run. Ctrl-C again leaves at once.\n"
        "  -h, --help            Show this help message and exit\n"
    );
};

static int command_mirrors(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {},
    };

    char* target_arg = NULL;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_mirrors_usage();
            return EXIT_SUCCESS;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    if (optind >= argc) {
        fprintf(stderr, "width required\n");
        return EX_USAGE;
    }
    char* end = NULL;
    unsigned long width = strtoul(argv[optind], &end, 10);
    /* strtoul() takes a sign, and wraps a negative number around. */
    if (!isdigit((unsigned char)*argv[optind]) || *end != '\0' || width == 0 ||
        width > 255) {
        fprintf(stderr, "Invalid width: %s\n", argv[optind]);
        return EX_USAGE;
    }
    optind++;

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    __atomic_store_n(&stop_on_second_signal, 1, __ATOMIC_RELAXED);
    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_mirrors(target_arg, (unsigned int)width);
}

static void command_resize_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object resize TARGET -s SIZE "
        "[command_options]\n"
        "\n"
        "Grows an mds:// object to a new logical size (grow-only -- "
        "shrinking\n"
        "is not supported). Reserves placement for any newly needed "
        "chunks on\n"
        "the MDS, then creates them on their OSTs; existing chunks and "
        "their\n"
        "data are untouched.\n"
        "\n"
        "  TARGET                An mds://host:port/<id> target.\n"
        "  -s, --size SIZE       New size in bytes, or with a unit suffix "
        "(K, M, G,\n"
        "                        T, P, E); must be >= the object's current "
        "size\n"
        "                        and a multiple of its chunk size.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and exit\n"
    );
};

static int command_resize(int argc, char** argv) {
    const char* optstring = "hs:";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"size", required_argument, NULL, 's'},
        {},
    };

    char* target_arg = NULL;
    const char* size_arg = NULL;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_resize_usage();
            return EXIT_SUCCESS;

        case 's':
            size_arg = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    if (size_arg == NULL) {
        fprintf(stderr, "size required\n");
        return EX_USAGE;
    }

    uint64_t new_size = 0;
    int res = rawstd_size_to_bytes(size_arg, &new_size);
    if (res < 0) {
        fprintf(
            stderr, "Failed to parse units: %s\nError: %s\n", size_arg,
            strerror(-res)
        );
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_resize(target_arg, new_size);
}

static void command_transfer_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object transfer TARGET ACCOUNT\n"
        "\n"
        "Makes ACCOUNT the owner of the object: its record on every copy "
        "of every\n"
        "chunk, and in the MDS for an mds:// object. If a copy is "
        "unreachable,\n"
        "run the command again to finish the transfer.\n"
        "\n"
        "  TARGET                The object.\n"
        "  ACCOUNT                The UUID of the new owner.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and exit\n"
    );
}

static int command_transfer(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {},
    };

    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_transfer_usage();
            return EXIT_SUCCESS;

        default:
            return EX_USAGE;
        }
    }

    char* target_arg = NULL;
    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }
    char* args[1] = {NULL};
    if (positional_args(argc, argv, args, 1) != 0) {
        return EX_USAGE;
    }
    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }
    if (args[0] == NULL) {
        fprintf(stderr, "account required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    const char* account = args[0];
    fprintf(stderr, "Transferring object to account %s\n", account);

    RawstorCliOp op;
    int res = rawstor_cli_op_init(&op);
    if (res < 0) {
        fprintf(stderr, "Failed to create queue: %s\n", strerror(-res));
        return rawstd_exitcode_for_errno(-res);
    }

    int sres = rawstor_target_transfer(
        op.queue, target_arg, account, rawstor_cli_op_cb, &op
    );
    ssize_t result = rawstor_cli_op_wait(&op, sres);
    rawstor_cli_op_destroy(&op);
    if (result < 0) {
        fprintf(
            stderr, "rawstor_target_transfer() failed: %s\n",
            strerror((int)-result)
        );
        return rawstd_exitcode_for_errno((int)-result);
    }

    fprintf(stderr, "Object transferred\n");
    return EXIT_SUCCESS;
}

/* Getopt code of `object list --held-by`. */
enum { OPT_HELD_BY = 1100 };

static void command_list_usage(void) {
    fprintf(
        stdout, "Rawstor CLI " PACKAGE_VERSION "\n"
                "\n"
                "usage: rawstor [options] object list(ls) LOCATION "
                "[command_options]\n"
                "\n"
                "  LOCATION              Comma-separated list of rawstor "
                "backend locations.\n"
                "                        If omitted, falls back to the "
                "RAWSTOR_LOCATION environment variable.\n"
                "                        The account LOCATION names as user "
                "information\n"
                "                        (mds://account@host) limits the "
                "listing to its\n"
                "                        objects; without one, every object "
                "is listed.\n"
                "\n"
                "command options:\n"
                "  -h, --help            Show this help message and "
                "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
                "  --held-by LOCATION    List only the objects that have a "
                "slot or a version\n"
                "                        member on LOCATION, a location of "
                "the topology of the\n"
                "                        MDS (`rawstor location list MDS` "
                "prints them): what it\n"
                "                        still holds. LOCATION names an "
                "mds://.\n"
    );
}

static int command_list(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {"held-by", required_argument, NULL, OPT_HELD_BY},
        {},
    };

    char* location_arg = NULL;
    const char* held_by_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_list_usage();
            return EXIT_SUCCESS;

        case OPT_HELD_BY:
            held_by_arg = optarg;
            break;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        location_arg = argv[optind];
        optind++;
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (location_arg == NULL) {
        location_arg = getenv("RAWSTOR_LOCATION");
    }

    if (location_arg == NULL) {
        fprintf(stderr, "location required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_list(location_arg, held_by_arg, &output_arg);
}

static void command_info_usage(void) {
    fprintf(
        stdout, "Rawstor CLI " PACKAGE_VERSION "\n"
                "\n"
                "usage: rawstor [options] location info LOCATION "
                "[command_options]\n"
                "\n"
                "  LOCATION              Comma-separated list of rawstor "
                "backend locations.\n"
                "                        If omitted, falls back to the "
                "RAWSTOR_LOCATION environment variable.\n"
                "\n"
                "command options:\n"
                "  -h, --help            Show this help message and "
                "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
                "  -l, --logical         Also show \"used (logical)\": the "
                "sum of each\n"
                "                        object's own declared size, "
                "alongside (not instead\n"
                "                        of) the usual physical \"used\" "
                "(the two can diverge,\n"
                "                        e.g. for sparse objects). "
                "available/total/use%% are\n"
                "                        unaffected -- still derived from "
                "physical \"used\".\n"
                "\n"
                "Sizes are shown in a human-readable unit, a rounded value "
                "prefixed with '~',\n"
                "or in the unit chosen by a global option "
                "(`rawstor -g location info ...`).\n"
    );
}

static int command_info(int argc, char** argv) {
    const char* optstring = "hl";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"logical", no_argument, NULL, 'l'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* location_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    int logical_arg = 0;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_info_usage();
            return EXIT_SUCCESS;

        case 'l':
            logical_arg = 1;
            break;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        location_arg = argv[optind];
        optind++;
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (location_arg == NULL) {
        location_arg = getenv("RAWSTOR_LOCATION");
    }

    if (location_arg == NULL) {
        fprintf(stderr, "location required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_info(location_arg, logical_arg, &output_arg);
}

static void command_show_usage(enum TargetType type) {
    if (type == TARGET_VERSION) {
        fprintf(
            stdout,
            "Rawstor CLI " PACKAGE_VERSION "\n"
            "\n"
            "usage: rawstor [options] version show TARGET "
            "[command_options]\n"
            "\n"
            "  TARGET                A target naming a bound version, as "
            "printed by\n"
            "                        `rawstor version create` or `rawstor "
            "version list`, e.g.\n"
            "                        ost://host:port/<uuid>/<version_id>. "
            "`rawstor object chunks`\n"
            "                        and `rawstor object slots` show its "
            "chunks and their\n"
            "                        member slots.\n"
            "\n"
            "command options:\n"
            "  -h, --help            Show this help message and "
            "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
        );
        return;
    }
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object show TARGET [command_options]\n"
        "\n"
        "  TARGET                A target naming an object. A version "
        "(TARGET/VERSION_ID)\n"
        "                        is shown by `rawstor version show`. "
        "`rawstor object chunks`\n"
        "                        and `rawstor object slots` show its "
        "chunks and their\n"
        "                        member slots.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and "
        "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
};

static int command_show(int argc, char** argv, enum TargetType type) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* target_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_show_usage(type);
            return EXIT_SUCCESS;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int checked = check_target_type(target_arg, type);
    if (checked != 0) {
        return checked;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_show(target_arg, &output_arg);
}

static void command_resolve_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] object resolve TARGET --winner=N[,N...] "
        "[command_options]\n"
        "\n"
        "Declares one or more mirrors authoritative after a split brain "
        "(docs/\n"
        "mirroring.md, case F9): every --winner gets the same new sync_id, "
        "which\n"
        "supersedes every OTHER reachable mirror's own sync_id, so those "
        "get a\n"
        "full online resync from a winner on the next open. Winners "
        "themselves are\n"
        "never resynced from each other -- list more than one only when "
        "you already\n"
        "know they hold the same data (e.g. a backup manually restored to "
        "more than\n"
        "one member). Only use this after confirming every --winner "
        "actually holds\n"
        "the data you want to keep -- every other mirror's own unique "
        "writes are\n"
        "discarded.\n"
        "\n"
        "  TARGET                 Comma-separated list of rawstor backend "
        "targets.\n"
        "  --winner N[,N...]      The targeted chunk's own N-th mirror(s) "
        "(0-based,\n"
        "                        same order `rawstor object slots` lists "
        "them):\n"
        "                        the copies to keep.\n"
        "\n"
        "command options:\n"
        "  Use a chunk_target from `rawstor object chunks`; an object target "
        "resolves "
        "all chunks.\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
};

static int command_resolve(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"winner", required_argument, NULL, 'w'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* target_arg = NULL;
    const char* winner_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_resolve_usage();
            return EXIT_SUCCESS;

        case 'w':
            winner_arg = optarg;
            break;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    if (winner_arg == NULL) {
        fprintf(stderr, "--winner required\n");
        return EX_USAGE;
    }

    /* Same buffer-capacity convention as cli/resolve.c's own
     * MAX_MIRRORS. */
    size_t winners[256];
    size_t num_winners = 0;

    char* winner_arg_copy = strdup(winner_arg);
    if (winner_arg_copy == NULL) {
        fprintf(stderr, "Out of memory\n");
        return EXIT_FAILURE;
    }
    char* saveptr = NULL;
    char* tok = strtok_r(winner_arg_copy, ",", &saveptr);
    while (tok != NULL) {
        if (num_winners >= sizeof(winners) / sizeof(winners[0])) {
            fprintf(
                stderr, "--winner: too many mirrors, more than this CLI can "
                        "handle\n"
            );
            free(winner_arg_copy);
            return EX_USAGE;
        }
        char* endptr = NULL;
        errno = 0;
        unsigned long idx = strtoul(tok, &endptr, 10);
        if (errno != 0 || endptr == tok || *endptr != '\0') {
            fprintf(stderr, "Invalid --winner value: %s\n", tok);
            free(winner_arg_copy);
            return EX_USAGE;
        }
        winners[num_winners++] = (size_t)idx;
        tok = strtok_r(NULL, ",", &saveptr);
    }
    free(winner_arg_copy);

    if (num_winners == 0) {
        fprintf(stderr, "--winner required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_resolve(target_arg, winners, num_winners, &output_arg);
}

static void command_create_version_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] version create TARGET [-u UUID] "
        "[command_options]\n"
        "\n"
        "Creates a version of an object, at whichever version TARGET and "
        "-u\n"
        "resolve to (docs/concepts.md, \"Version\"): the resulting\n"
        "TARGET/VERSION_ID is printed to stdout on success (status "
        "messages go\n"
        "to stderr). Not supported on an object with file:// or "
        "classic-LVM\n"
        "chunk members (-ENOTSUP, no fallback copies).\n"
        "\n"
        "  TARGET                A target, e.g. "
        "mds://host:port/<id> or\n"
        "                        ost://host:port/<id>, or one already\n"
        "                        naming its own bound version "
        "(TARGET/VERSION_ID,\n"
        "                        as printed back by a previous version create) "
        "-- that\n"
        "                        version is then the one created, and -u "
        "is not\n"
        "                        accepted.\n"
        "  -u, --uuid UUID       Explicit UUID for the new version (only "
        "valid\n"
        "                        when TARGET is plain). If omitted, a "
        "random\n"
        "                        UUIDv7 is generated.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and "
        "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
};

static int command_create_version(int argc, char** argv) {
    const char* optstring = "hu:";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"uuid", required_argument, NULL, 'u'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* target_arg = NULL;
    const char* uuid_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_create_version_usage();
            return EXIT_SUCCESS;

        case 'u':
            uuid_arg = optarg;
            break;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_create_version(target_arg, uuid_arg, &output_arg);
}

static void command_list_versions_usage(void) {
    fprintf(
        stdout, "Rawstor CLI " PACKAGE_VERSION "\n"
                "\n"
                "usage: rawstor [options] version list(ls) TARGET "
                "[command_options]\n"
                "\n"
                "  TARGET                The object whose versions to list; "
                "each one is\n"
                "                        a row with its own target string, "
                "oldest first.\n"
                "\n"
                "command options:\n"
                "  -h, --help            Show this help message and "
                "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
}

static int command_list_versions(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* target_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_list_versions_usage();
            return EXIT_SUCCESS;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_list_versions(target_arg, &output_arg);
}

static void command_chunks_usage(void) {
    fprintf(
        stdout, "Rawstor CLI " PACKAGE_VERSION "\n"
                "\n"
                "usage: rawstor [options] object chunks TARGET "
                "[command_options]\n"
                "\n"
                "  TARGET                The object whose chunks to list, "
                "one row per chunk\n"
                "                        in offset order: its byte offset, "
                "chunk_target,\n"
                "                        size, mirrors (data "
                "copies) and slots\n"
                "                        (members, a witness included). "
                "chunk_target can be\n"
                "                        passed to the commands taking a "
                "chunk.\n"
                "\n"
                "command options:\n"
                "  -h, --help            Show this help message and "
                "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
}

static int command_chunks(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* target_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_chunks_usage();
            return EXIT_SUCCESS;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_chunks(target_arg, &output_arg);
}

static void command_slots_usage(void) {
    fprintf(
        stdout, "Rawstor CLI " PACKAGE_VERSION "\n"
                "\n"
                "usage: rawstor [options] object slots TARGET "
                "[command_options]\n"
                "\n"
                "  TARGET                The object whose chunks' member "
                "slots to list, one\n"
                "                        row per slot: the chunk it belongs "
                "to (offset, chunk_target),\n"
                "                        its slot index\n"
                "                        (the N of `resolve --winner=N`) and "
                "slot_target, and\n"
                "                        what its own record holds: member "
                "(data or witness),\n"
                "                        size, state, role, writers, epoch, "
                "sync_id,\n"
                "                        resync_owner and the promised and "
                "accepted ballots.\n"
                "                        An unreachable slot has state "
                "UNREACHABLE and nothing else.\n"
                "\n"
                "command options:\n"
                "  -h, --help            Show this help message and "
                "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
}

static int command_slots(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    char* target_arg = NULL;
    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_slots_usage();
            return EXIT_SUCCESS;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_slots(target_arg, &output_arg);
}

static void command_testio_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] testio TARGET [command_options]\n"
        "\n"
        "command options:\n"
        "  --queue-size SIZE     RawIO queue size (default: %u)\n"
        "  -b, --block-size SIZE Block size in bytes, or with a unit suffix "
        "(K, M, G, T,\n"
        "                        P, E).\n"
        "  -c, --count COUNT     How many blocks are we going to be\n"
        "                        reading/writing in bytes\n"
        "  -d, --io-depth DEPTH  IO depth\n"
        "  -h, --help            Show this help message and exit\n"
        "  --sync                Every write is durable on completion "
        "(RWF_DSYNC-equivalent)\n"
        "  --vector-mode         Use readv/writev\n",
        DEFAULT_QUEUE_SIZE
    );
};

static int command_testio(int argc, char** argv) {
    const char* optstring = "b:c:d:h";
    struct option longopts[] = {
        {"queue-size", required_argument, NULL, 'q'},
        {"block-size", required_argument, NULL, 'b'},
        {"count", required_argument, NULL, 'c'},
        {"help", no_argument, NULL, 'h'},
        {"io-depth", required_argument, NULL, 'd'},
        {"sync", no_argument, NULL, 's'},
        {"vector-mode", no_argument, NULL, 'v'},
        {},
    };

    char* queue_size_arg = NULL;
    char* block_size_arg = NULL;
    char* count_arg = NULL;
    char* io_depth_arg = NULL;
    char* target_arg = NULL;
    int vector_mode = 0;
    int sync = 0;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'q':
            queue_size_arg = optarg;
            break;

        case 'b':
            block_size_arg = optarg;
            break;

        case 'c':
            count_arg = optarg;
            break;

        case 'd':
            io_depth_arg = optarg;
            break;

        case 'h':
            command_testio_usage();
            return EXIT_SUCCESS;

        case 's':
            sync = 1;
            break;

        case 'v':
            vector_mode = 1;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind < argc) {
        int tres = take_target(argc, argv, &target_arg);
        if (tres != 0) {
            return tres;
        }
    }

    if (optind < argc) {
        fprintf(stderr, "Unexpected argument: %s\n", argv[optind]);
        return EX_USAGE;
    }

    unsigned int queue_size = DEFAULT_QUEUE_SIZE;
    if (queue_size_arg != NULL) {
        if (sscanf(queue_size_arg, "%u", &queue_size) != 1) {
            fprintf(stderr, "queue-size argument must be unsigned integer\n");
            return EX_USAGE;
        }
    }

    if (block_size_arg == NULL) {
        fprintf(stderr, "block-size required\n");
        return EX_USAGE;
    }

    uint64_t block_size = 0;
    int res = rawstd_size_to_bytes(block_size_arg, &block_size);
    if (res < 0) {
        fprintf(
            stderr, "Failed to parse units: %s\nError: %s\n", block_size_arg,
            strerror(-res)
        );
        return EX_USAGE;
    }

    if (count_arg == NULL) {
        fprintf(stderr, "count required\n");
        return EX_USAGE;
    }

    unsigned int count = 0;
    if (sscanf(count_arg, "%u", &count) != 1) {
        fprintf(stderr, "count argument must be unsigned integer\n");
        return EX_USAGE;
    }

    if (io_depth_arg == NULL) {
        fprintf(stderr, "io-depth required\n");
        return EX_USAGE;
    }

    unsigned int io_depth = 0;
    if (sscanf(io_depth_arg, "%u", &io_depth) != 1) {
        fprintf(stderr, "io-depth argument must be unsigned integer\n");
        return EX_USAGE;
    }

    if (target_arg == NULL) {
        fprintf(stderr, "target required\n");
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_testio(
        queue_size, target_arg, block_size, count, io_depth, vector_mode, sync
    );
}

static void command_location_list_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] location list(ls) LOCATION\n"
        "\n"
        "Lists the locations of the topology of the MDS at LOCATION: the "
        "places an\n"
        "object's chunks can live, one URI per line.\n"
        "\n"
        "  LOCATION              An mds:// location. If omitted, falls back "
        "to the\n"
        "                        RAWSTOR_LOCATION environment variable.\n"
        "\n"
        "command options:\n"
        "  -h, --help            Show this help message and "
        "exit\n" RAWSTOR_CLI_OUTPUT_USAGE
    );
}

static int command_location_list(int argc, char** argv) {
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"format", required_argument, NULL, RAWSTOR_CLI_OPT_FORMAT},
        {"column", required_argument, NULL, RAWSTOR_CLI_OPT_COLUMN},
        {},
    };

    RawstorCliOutput output_arg = {.unit = global_unit};
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_location_list_usage();
            return EXIT_SUCCESS;

        case RAWSTOR_CLI_OPT_FORMAT:
            if (rawstor_cli_output_set_format(&output_arg, optarg) != 0) {
                fprintf(
                    stderr, "Unknown format: %s (table, json or value)\n",
                    optarg
                );
                return EX_USAGE;
            }
            break;

        case RAWSTOR_CLI_OPT_COLUMN:
            output_arg.columns = optarg;
            break;

        default:
            return EX_USAGE;
        }
    }

    char* args[1] = {NULL};
    int res = positional_args(argc, argv, args, 1);
    if (res != 0) {
        return res;
    }
    const char* location = location_or_default(args[0]);
    if (location == NULL) {
        return EX_USAGE;
    }

    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_location_list(location, &output_arg);
}

static void command_location_drain_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] location drain MDS LOCATION "
        "[command_options]\n"
        "\n"
        "Moves every slot off a location of the topology of the MDS, object "
        "by\n"
        "object, while the objects stay open and writable. The command can "
        "be run\n"
        "again after it was killed: it takes up what the first run left. "
        "Give the\n"
        "location weight 0 first, or the MDS may place chunks back on it.\n"
        "\n"
        "  MDS                   An mds:// location. If omitted, falls back "
        "to the\n"
        "                        RAWSTOR_LOCATION environment variable. One "
        "that\n"
        "                        names an account moves that account's "
        "objects\n"
        "                        only.\n"
        "  LOCATION              The entry to empty: its URI as `rawstor "
        "location\n"
        "                        list` prints it.\n"
        "\n"
        "command options:\n"
        "  --dead                The location is gone for good: its copies are "
        "never\n"
        "                        asked, read or released, and a chunk whose "
        "other\n"
        "                        members are not a majority of its voters is "
        "left\n"
        "                        as it is and reported.\n"
        "\n"
        "Ctrl-C stops the run: no object is started, the chunks not yet "
        "committed are\n"
        "given up and the others finished. Ctrl-C again leaves at once.\n"
        "  -h, --help            Show this help message and exit\n"
    );
}

static int command_location_drain(int argc, char** argv) {
    enum { opt_dead = 1000 };
    const char* optstring = "h";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"dead", no_argument, NULL, opt_dead},
        {},
    };

    int dead = 0;
    optind = 0;
    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1) {
            break;
        }

        switch (c) {
        case 'h':
            command_location_drain_usage();
            return EXIT_SUCCESS;

        case opt_dead:
            dead = 1;
            break;

        default:
            return EX_USAGE;
        }
    }

    char* args[2] = {NULL, NULL};
    int res = positional_args(argc, argv, args, 2);
    if (res != 0) {
        return res;
    }
    /* One argument is the entry, the MDS then comes from the environment. */
    const char* mds = args[1] != NULL ? args[0] : NULL;
    const char* from = args[1] != NULL ? args[1] : args[0];
    if (from == NULL) {
        fprintf(stderr, "location required\n");
        return EX_USAGE;
    }
    mds = location_or_default(mds);
    if (mds == NULL) {
        return EX_USAGE;
    }

    __atomic_store_n(&stop_on_second_signal, 1, __ATOMIC_RELAXED);
    int status = initialize_storage();
    if (status != EXIT_SUCCESS) {
        return status;
    }

    return rawstor_cli_drain(mds, from, dead);
}

static void location_usage(void) {
    fprintf(
        stdout,
        "Rawstor CLI " PACKAGE_VERSION "\n"
        "\n"
        "usage: rawstor [options] location <subcommand> "
        "[command_options]\n"
        "\n"
        "subcommand:\n"
        "  drain                 Move every slot off a location of an MDS "
        "topology\n"
        "  info                  Show used, available and total space of "
        "a location\n"
        "  list(ls)              List the locations of an MDS topology\n"
        "\n"
        "Run `rawstor location <subcommand> --help` to show its usage.\n"
    );
}

static int run_location(int argc, char** argv) {
    if (argc < 2) {
        location_usage();
        return EX_USAGE;
    }
    const char* sub = argv[1];
    if (strcmp(sub, "-h") == 0 || strcmp(sub, "--help") == 0 ||
        strcmp(sub, "help") == 0) {
        location_usage();
        return EXIT_SUCCESS;
    }
    argc--;
    argv++;
    if (strcmp(sub, "drain") == 0) {
        return command_location_drain(argc, argv);
    } else if (strcmp(sub, "info") == 0) {
        return command_info(argc, argv);
    } else if (strcmp(sub, "list") == 0 || strcmp(sub, "ls") == 0) {
        return command_location_list(argc, argv);
    }
    fprintf(stderr, "Unexpected location subcommand: %s\n", sub);
    return EX_USAGE;
}

static int run_object(int argc, char** argv) {
    if (argc < 2) {
        object_usage();
        return EX_USAGE;
    }
    const char* sub = argv[1];
    if (strcmp(sub, "-h") == 0 || strcmp(sub, "--help") == 0 ||
        strcmp(sub, "help") == 0) {
        object_usage();
        return EXIT_SUCCESS;
    }
    argc--;
    argv++;
    if (strcmp(sub, "chunks") == 0) {
        return command_chunks(argc, argv);
    } else if (strcmp(sub, "create") == 0) {
        return command_create(argc, argv);
    } else if (strcmp(sub, "copy") == 0 || strcmp(sub, "cp") == 0) {
        return command_copy(argc, argv);
    } else if (strcmp(sub, "export") == 0) {
        return command_export(argc, argv, TARGET_OBJECT);
    } else if (strcmp(sub, "import") == 0) {
        return command_import(argc, argv);
    } else if (strcmp(sub, "list") == 0 || strcmp(sub, "ls") == 0) {
        return command_list(argc, argv);
    } else if (strcmp(sub, "migrate") == 0) {
        return command_migrate(argc, argv);
    } else if (strcmp(sub, "mirrors") == 0) {
        return command_mirrors(argc, argv);
    } else if (strcmp(sub, "remove") == 0 || strcmp(sub, "rm") == 0) {
        return command_remove(argc, argv, TARGET_OBJECT);
    } else if (strcmp(sub, "resize") == 0) {
        return command_resize(argc, argv);
    } else if (strcmp(sub, "resolve") == 0) {
        return command_resolve(argc, argv);
    } else if (strcmp(sub, "show") == 0) {
        return command_show(argc, argv, TARGET_OBJECT);
    } else if (strcmp(sub, "slots") == 0) {
        return command_slots(argc, argv);
    } else if (strcmp(sub, "transfer") == 0) {
        return command_transfer(argc, argv);
    }
    fprintf(stderr, "Unexpected object subcommand: %s\n", sub);
    return EX_USAGE;
}

static int run_version(int argc, char** argv) {
    if (argc < 2) {
        version_usage();
        return EX_USAGE;
    }
    const char* sub = argv[1];
    if (strcmp(sub, "-h") == 0 || strcmp(sub, "--help") == 0 ||
        strcmp(sub, "help") == 0) {
        version_usage();
        return EXIT_SUCCESS;
    }
    argc--;
    argv++;
    if (strcmp(sub, "create") == 0) {
        return command_create_version(argc, argv);
    } else if (strcmp(sub, "export") == 0) {
        return command_export(argc, argv, TARGET_VERSION);
    } else if (strcmp(sub, "list") == 0 || strcmp(sub, "ls") == 0) {
        return command_list_versions(argc, argv);
    } else if (strcmp(sub, "remove") == 0 || strcmp(sub, "rm") == 0) {
        return command_remove(argc, argv, TARGET_VERSION);
    } else if (strcmp(sub, "show") == 0) {
        return command_show(argc, argv, TARGET_VERSION);
    }
    fprintf(stderr, "Unexpected version subcommand: %s\n", sub);
    return EX_USAGE;
}

static int run_command(int argc, char** argv) {
    const char* command = argv[0];
    // The CA makes the certificates TLS needs, so it cannot need TLS itself.
    if (strcmp(command, "pki") == 0) {
        return rawstor_cli_pki(argc, argv);
    }

    if (strcmp(command, "location") == 0) {
        return run_location(argc, argv);
    } else if (strcmp(command, "object") == 0) {
        return run_object(argc, argv);
    } else if (strcmp(command, "create") == 0) {
        return command_create(argc, argv);
    } else if (strcmp(command, "copy") == 0 || strcmp(command, "cp") == 0) {
        return command_copy(argc, argv);
    } else if (strcmp(command, "list") == 0 || strcmp(command, "ls") == 0) {
        return command_list(argc, argv);
    } else if (strcmp(command, "remove") == 0 || strcmp(command, "rm") == 0) {
        return command_remove(argc, argv, TARGET_OBJECT);
    } else if (strcmp(command, "show") == 0) {
        return command_show(argc, argv, TARGET_OBJECT);
    } else if (strcmp(command, "info") == 0) {
        return command_info(argc, argv);
    } else if (strcmp(command, "testio") == 0) {
        return command_testio(argc, argv);
    } else if (strcmp(command, "version") == 0) {
        return run_version(argc, argv);
    }
    fprintf(stderr, "Unexpected command: %s\n", command);
    return EX_USAGE;
}

int main(int argc, char** argv) {
    const char* optstring = "+hvbkmgtpe";
    struct option longopts[] = {
        {"help", no_argument, NULL, 'h'},
        {"version", no_argument, NULL, 'v'},
        {"bytes", no_argument, NULL, 'b'},
        {"kib", no_argument, NULL, 'k'},
        {"mib", no_argument, NULL, 'm'},
        {"gib", no_argument, NULL, 'g'},
        {"tib", no_argument, NULL, 't'},
        {"pib", no_argument, NULL, 'p'},
        {"eib", no_argument, NULL, 'e'},
        {"insecure", no_argument, NULL, RAWSTOR_CLI_OPT_INSECURE},
        {},
    };

    while (1) {
        int c = getopt_long(argc, argv, optstring, longopts, NULL);
        if (c == -1)
            break;

        switch (c) {
        case 'h':
            usage();
            return EXIT_SUCCESS;

        case 'v':
            version();
            return EXIT_SUCCESS;

        case 'b':
        case 'k':
        case 'm':
        case 'g':
        case 't':
        case 'p':
        case 'e':
            if (global_unit != 0) {
                fprintf(stderr, "Unit options are mutually exclusive\n");
                return EX_USAGE;
            }
            global_unit = (char)c;
            break;

        case RAWSTOR_CLI_OPT_INSECURE:
            storage_opts.insecure = 1;
            break;

        default:
            return EX_USAGE;
        }
    }

    if (optind > argc - 1) {
        usage();
        return EX_USAGE;
    }

    int ret = run_command(argc - optind, &argv[optind]);
    if (storage_initialized) {
        rawstor_terminate();
    }

    return ret;
}
